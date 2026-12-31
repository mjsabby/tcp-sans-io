//! Deterministic discrete-event simulation: two real [`Tcb`]s talking over a
//! seeded, rate-limited, delayed, lossy and reordering link.
//!
//! Unlike the scripted-peer tests, these measure *efficiency*, guarding the
//! loss-recovery machinery against regressions that still "complete":
//! retransmissions must track real drops (no spurious storms), goodput must
//! stay near the Reno/Mathis bound, and RTO must remain a last resort. Run
//! with `--nocapture` to see each scenario's summary line.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_precision_loss
)]

extern crate std;

use core::cmp::Reverse;
use core::mem::MaybeUninit;
use std::boxed::Box;
use std::collections::{BinaryHeap, VecDeque};
use std::println;
use std::vec::Vec;

use crate::offload_tests::cut;
use crate::rtx_queue::RTX_QUEUE_CAP;
use crate::tcb::{events, Endpoint, Tcb, TcbConfig, TcbStats};
use crate::tx_ring::TX_RING_CAP;
use crate::State;
use crate::{BUF_CAP, MAX_PACKET};

const A_IP: [u8; 4] = [10, 0, 0, 2];
const B_IP: [u8; 4] = [10, 0, 0, 1];
const SMSS: f64 = 1448.0;

/// A 64 KiB ring with the queue sizes recommended for it.
const BUF_64K: usize = 64 * 1024;
const RTX_64K: usize = crate::rtx_cap_for(BUF_64K);
const TXQ_64K: usize = crate::tx_slots_for(BUF_64K);

/// xorshift64* — deterministic, dependency-free.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn chance_ppm(&mut self, ppm: u32) -> bool {
        ppm > 0 && self.next() % 1_000_000 < u64::from(ppm)
    }
}

#[derive(Clone, Copy)]
struct LinkCfg {
    delay_us: u64,
    /// Bottleneck rate in bit/s (0 = unlimited).
    rate_bps: u64,
    /// Bottleneck queue in packets (tail drop).
    queue_pkts: usize,
    loss_ppm: u32,
    reorder_ppm: u32,
    reorder_extra_us: u64,
    /// Drop payload-carrying packets whose link-entry index is in `[lo, hi)`.
    drop_data: (u64, u64),
}

impl LinkCfg {
    const fn new(delay_ms: u64, rate_mbit: u64, queue_pkts: usize) -> Self {
        Self {
            delay_us: delay_ms * 1000,
            rate_bps: rate_mbit * 1_000_000,
            queue_pkts,
            loss_ppm: 0,
            reorder_ppm: 0,
            reorder_extra_us: 0,
            drop_data: (0, 0),
        }
    }
    const fn loss(mut self, ppm: u32) -> Self {
        self.loss_ppm = ppm;
        self
    }
    const fn reorder(mut self, ppm: u32, extra_ms: u64) -> Self {
        self.reorder_ppm = ppm;
        self.reorder_extra_us = extra_ms * 1000;
        self
    }
    const fn drop_data(mut self, lo: u64, hi: u64) -> Self {
        self.drop_data = (lo, hi);
        self
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq)]
struct LinkStats {
    data_in: u64,
    data_dropped: u64,
    queue_drops: u64,
    random_drops: u64,
    delivered: u64,
}

struct Link {
    cfg: LinkCfg,
    rng: Rng,
    busy_until: u64,
    departures: VecDeque<u64>,
    flight: BinaryHeap<Reverse<(u64, u64, Vec<u8>)>>,
    order: u64,
    stats: LinkStats,
    /// The NIC in front of it does TCP segmentation offload.
    offload: bool,
    /// That NIC is often busy, so the host cannot give it all there is.
    busy: bool,
}

fn payload_len(pkt: &[u8]) -> usize {
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let doff = usize::from(pkt[ihl + 12] >> 4) * 4;
    total - ihl - doff
}

impl Link {
    fn new(cfg: LinkCfg, seed: u64) -> Self {
        Self {
            cfg,
            rng: Rng(seed | 1),
            busy_until: 0,
            departures: VecDeque::new(),
            flight: BinaryHeap::new(),
            order: 0,
            stats: LinkStats::default(),
            offload: false,
            busy: false,
        }
    }

    fn send(&mut self, now: u64, pkt: Vec<u8>) {
        let data = payload_len(&pkt) > 0;
        if data {
            let idx = self.stats.data_in;
            self.stats.data_in += 1;
            if (self.cfg.drop_data.0..self.cfg.drop_data.1).contains(&idx) {
                self.stats.data_dropped += 1;
                return;
            }
        }
        if self.rng.chance_ppm(self.cfg.loss_ppm) {
            self.stats.random_drops += 1;
            self.stats.data_dropped += u64::from(data);
            return;
        }
        let mut depart = now;
        if self.cfg.rate_bps > 0 {
            while self.departures.front().is_some_and(|&d| d <= now) {
                self.departures.pop_front();
            }
            if self.departures.len() >= self.cfg.queue_pkts {
                self.stats.queue_drops += 1;
                self.stats.data_dropped += u64::from(data);
                return;
            }
            let bits = pkt.len() as u64 * 8;
            let tx_us = (bits * 1_000_000).div_ceil(self.cfg.rate_bps);
            self.busy_until = self.busy_until.max(now) + tx_us;
            self.departures.push_back(self.busy_until);
            depart = self.busy_until;
        }
        let mut at = depart + self.cfg.delay_us;
        if self.rng.chance_ppm(self.cfg.reorder_ppm) {
            at += self.cfg.reorder_extra_us;
        }
        self.order += 1;
        self.flight.push(Reverse((at, self.order, pkt)));
    }

    fn next_delivery(&self) -> Option<u64> {
        self.flight.peek().map(|Reverse((t, _, _))| *t)
    }

    fn pop_due(&mut self, now: u64) -> Option<Vec<u8>> {
        if self.next_delivery()? > now {
            return None;
        }
        self.stats.delivered += 1;
        self.flight.pop().map(|Reverse((_, _, p))| p)
    }
}

fn pattern(stream: u8, i: usize) -> u8 {
    ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8 ^ stream
}

struct Flow {
    stream: u8,
    total: usize,
    sent: usize,
    recvd: usize,
    /// Writer sends this many bytes per write and flushes each at once,
    /// Nagle off (None = 16 KiB writes, flushed by the next tick).
    write_size: Option<usize>,
    /// Most segments the writer had in flight.
    peak_rtx: usize,
    /// Reader uses `recv_peek` and `recv_consume` instead of `recv`.
    in_place: bool,
    /// Reader drains at most this many bytes per ms (None = immediately).
    read_rate: Option<usize>,
    read_budget: usize,
    last_read_ms: u64,
    done_us: Option<u64>,
}

impl Flow {
    fn new(stream: u8, total: usize) -> Self {
        Self {
            stream,
            total,
            sent: 0,
            recvd: 0,
            write_size: None,
            peak_rtx: 0,
            in_place: false,
            read_rate: None,
            read_budget: 0,
            last_read_ms: 0,
            done_us: None,
        }
    }

    fn pump_send<const B: usize, const R: usize, const X: usize>(&mut self, t: &mut Tcb<B, R, X>) {
        let mut chunk = [0u8; 16 * 1024];
        while self.sent < self.total {
            let n = chunk.len().min(self.total - self.sent);
            for (k, b) in chunk[..n].iter_mut().enumerate() {
                *b = pattern(self.stream, self.sent + k);
            }
            match t.send(&chunk[..n]) {
                Ok(w) if w > 0 => self.sent += w,
                _ => break,
            }
        }
    }

    /// The Nagle-off writer: up to `2 * R` writes per step, each flushed by
    /// a `tick`, so a fast writer can fill the retransmission queue.
    fn pump_tiny<const B: usize, const R: usize, const X: usize>(
        &mut self,
        t: &mut Tcb<B, R, X>,
        size: usize,
        link: &mut Link,
        now_us: u64,
    ) {
        for _ in 0..2 * R {
            let n = size.min(self.total - self.sent);
            let chunk: Vec<u8> = (0..n)
                .map(|k| pattern(self.stream, self.sent + k))
                .collect();
            match t.send(&chunk) {
                Ok(w) if w > 0 => self.sent += w,
                _ => break,
            }
            t.set_now(now_us / 1000);
            t.tick().unwrap();
            drain_into(t, link, now_us);
            t.debug_validate_invariants().unwrap();
            self.peak_rtx = self.peak_rtx.max(t.rtx_len());
        }
    }

    fn pump_recv<const B: usize, const R: usize, const X: usize>(
        &mut self,
        t: &mut Tcb<B, R, X>,
        now_us: u64,
    ) {
        let now_ms = now_us / 1000;
        if let Some(rate) = self.read_rate {
            let dt = usize::try_from(now_ms - self.last_read_ms).unwrap();
            self.read_budget = (self.read_budget + dt * rate).min(64 * 1024);
            self.last_read_ms = now_ms;
        }
        let mut buf = [0u8; 16 * 1024];
        loop {
            let cap = match self.read_rate {
                Some(_) => buf.len().min(self.read_budget),
                None => buf.len(),
            };
            if cap == 0 {
                break;
            }
            let got = if self.in_place {
                t.recv_peek().map(|(a, b)| {
                    let n = cap.min(a.len() + b.len());
                    for (to, from) in buf[..n].iter_mut().zip(a.iter().chain(b)) {
                        *to = *from;
                    }
                    n
                })
            } else {
                t.recv(&mut buf[..cap])
            };
            if self.in_place {
                t.recv_consume(got.unwrap_or(0)).unwrap();
            }
            match got {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for (k, &b) in buf[..n].iter().enumerate() {
                        assert_eq!(b, pattern(self.stream, self.recvd + k), "corrupt stream");
                    }
                    self.recvd += n;
                    if self.read_rate.is_some() {
                        self.read_budget -= n;
                    }
                }
            }
        }
        assert!(self.recvd <= self.total, "received more than was sent");
        if self.recvd == self.total && self.done_us.is_none() {
            self.done_us = Some(now_us);
        }
    }
}

pub(crate) fn boxed_tcb<const B: usize, const R: usize, const X: usize>(
    cfg: TcbConfig,
) -> Box<Tcb<B, R, X>> {
    let mut slot: Box<MaybeUninit<Tcb<B, R, X>>> = Box::new_uninit();
    // SAFETY: `init_in_place` fully initialises the storage on success.
    unsafe {
        Tcb::init_in_place(slot.as_mut_ptr(), cfg).unwrap();
        slot.assume_init()
    }
}

/// Two `Tcb<B, R, X>`s over a pair of links.
struct SimOf<const B: usize, const R: usize, const X: usize> {
    now_us: u64,
    a: Box<Tcb<B, R, X>>,
    b: Box<Tcb<B, R, X>>,
    ab: Link,
    ba: Link,
    f_ab: Flow,
    f_ba: Flow,
    start_us: u64,
    /// Change the sizes of the rings at random.
    #[cfg(feature = "heap-buffers")]
    resize: Option<Rng>,
}

/// Default-sized TCBs.
type Sim = SimOf<BUF_CAP, RTX_QUEUE_CAP, TX_RING_CAP>;

fn drain_into<const B: usize, const R: usize, const X: usize>(
    t: &mut Tcb<B, R, X>,
    link: &mut Link,
    now_us: u64,
) {
    if link.offload {
        while !(link.busy && link.rng.chance_ppm(300_000)) {
            let Some(packets) = t.extract_datagram_with(|d| cut(&d)) else {
                break;
            };
            for p in packets {
                link.send(now_us, p);
            }
        }
        return;
    }
    let mut buf = [0u8; MAX_PACKET];
    while let Ok(n) = t.extract_packet(&mut buf) {
        if n == 0 {
            break;
        }
        link.send(now_us, buf[..n].to_vec());
    }
}

impl<const B: usize, const R: usize, const X: usize> SimOf<B, R, X> {
    fn new(fwd: LinkCfg, rev: LinkCfg, seed: u64, ab_bytes: usize, ba_bytes: usize) -> Self {
        Self::with_iss(
            fwd,
            rev,
            seed,
            ab_bytes,
            ba_bytes,
            (0x1234_5678, 0x8765_4321),
        )
    }

    fn with_iss(
        fwd: LinkCfg,
        rev: LinkCfg,
        seed: u64,
        ab_bytes: usize,
        ba_bytes: usize,
        iss: (u32, u32),
    ) -> Self {
        let tcbs = Self::configs(iss).map(boxed_tcb);
        Self::with_tcbs(fwd, rev, seed, ab_bytes, ba_bytes, tcbs)
    }

    /// For the client and the server.
    fn configs(iss: (u32, u32)) -> [TcbConfig; 2] {
        let a = TcbConfig {
            local: Endpoint {
                ip: A_IP,
                port: 40_000,
            },
            remote: Endpoint { ip: B_IP, port: 80 },
            iss: iss.0,
            initial_rto_ms: 1000,
        };
        let b = TcbConfig {
            local: Endpoint { ip: B_IP, port: 80 },
            remote: Endpoint {
                ip: [0; 4],
                port: 0,
            },
            iss: iss.1,
            initial_rto_ms: 1000,
        };
        [a, b]
    }

    fn with_tcbs(
        fwd: LinkCfg,
        rev: LinkCfg,
        seed: u64,
        ab_bytes: usize,
        ba_bytes: usize,
        [a, mut b]: [Box<Tcb<B, R, X>>; 2],
    ) -> Self {
        b.set_now(0);
        b.set_secret(&[0x42; 16]);
        b.listen().unwrap();
        let mut s = Self {
            now_us: 0,
            a,
            b,
            ab: Link::new(fwd, seed),
            ba: Link::new(rev, seed.rotate_left(17) ^ 0xA5A5),
            f_ab: Flow::new(0x00, ab_bytes),
            f_ba: Flow::new(0x5A, ba_bytes),
            start_us: 0,
            #[cfg(feature = "heap-buffers")]
            resize: None,
        };
        s.a.set_now(0);
        s.a.connect().unwrap();
        drain_into(&mut s.a, &mut s.ab, 0);
        s
    }

    /// Both sides get a NIC with TCP segmentation offload.
    fn offload(&mut self, busy: bool) {
        for (t, link) in [(&mut self.a, &mut self.ab), (&mut self.b, &mut self.ba)] {
            t.set_tx_csum_offload(true);
            t.set_tx_segmentation_offload(65_535);
            (link.offload, link.busy) = (true, busy);
        }
    }

    fn tick_all(&mut self) {
        let ms = self.now_us / 1000;
        for (t, link) in [(&mut self.a, &mut self.ab), (&mut self.b, &mut self.ba)] {
            t.set_now(ms);
            t.tick().unwrap();
            drain_into(t, link, self.now_us);
            t.debug_validate_invariants().unwrap();
            if let Some(d) = t.debug_next_deadline() {
                assert!(
                    d > ms,
                    "armed deadline {d} not in the future after tick at {ms}"
                );
            }
        }
    }

    fn deliver_due(&mut self) -> bool {
        let ms = self.now_us / 1000;
        let mut any = false;
        while let Some(p) = self.ab.pop_due(self.now_us) {
            self.b.set_now(ms);
            self.b.inject_packet(&p).unwrap();
            drain_into(&mut self.b, &mut self.ba, self.now_us);
            any = true;
        }
        while let Some(p) = self.ba.pop_due(self.now_us) {
            self.a.set_now(ms);
            self.a.inject_packet(&p).unwrap();
            drain_into(&mut self.a, &mut self.ab, self.now_us);
            any = true;
        }
        any
    }

    fn app(&mut self) {
        if self.a.state() == State::Established && self.start_us == 0 {
            self.start_us = self.now_us;
        }
        for (f, t, link) in [
            (&mut self.f_ab, &mut self.a, &mut self.ab),
            (&mut self.f_ba, &mut self.b, &mut self.ba),
        ] {
            match f.write_size {
                Some(size) => f.pump_tiny(t, size, link, self.now_us),
                None => f.pump_send(t),
            }
        }
        self.f_ab.pump_recv(&mut self.b, self.now_us);
        self.f_ba.pump_recv(&mut self.a, self.now_us);
        #[cfg(feature = "heap-buffers")]
        if let Some(rng) = &mut self.resize {
            for t in [&mut self.a, &mut self.b] {
                if rng.chance_ppm(100_000) {
                    // Refused if it is too small for what is queued.
                    let (old, new) = (t.send_capacity(), 1024 << (rng.next() % 11));
                    let done = t.resize_send(new).is_ok();
                    assert_eq!(t.send_capacity(), if done { new } else { old });
                }
                if rng.chance_ppm(10_000) {
                    let _ = t.grow_recv(2 * t.recv_capacity());
                }
            }
        }
    }

    /// Advance until `done` holds; false on deadlock or `limit_us`.
    fn run(&mut self, limit_us: u64, done: impl Fn(&Self) -> bool) -> bool {
        for _ in 0..20_000_000u64 {
            self.app();
            self.tick_all();
            if done(self) {
                return true;
            }
            if self.deliver_due() {
                continue;
            }
            let tcb = [self.a.next_deadline(), self.b.next_deadline()]
                .into_iter()
                .flatten()
                .min()
                .map(|d| d * 1000);
            let reader = [&self.f_ab, &self.f_ba]
                .iter()
                .any(|f| f.read_rate.is_some() && f.recvd < f.total)
                .then_some(self.now_us + 1000);
            let nic = [(&self.a, &self.ab), (&self.b, &self.ba)]
                .iter()
                .any(|(t, link)| link.busy && t.poll() & events::TX_PENDING != 0)
                .then_some(self.now_us + 100);
            let Some(next) = [
                tcb,
                self.ab.next_delivery(),
                self.ba.next_delivery(),
                reader,
                nic,
            ]
            .into_iter()
            .flatten()
            .min() else {
                return false;
            };
            if next > limit_us {
                return false;
            }
            self.now_us = next.max(self.now_us);
        }
        panic!("simulation did not converge");
    }

    fn run_transfer(&mut self, limit_us: u64) -> Outcome {
        let ok = self.run(limit_us, |s| {
            s.f_ab.done_us.is_some() && s.f_ba.done_us.is_some()
        });
        assert!(
            ok,
            "transfer stalled at {} ms: a {:?} {}/{} b {:?} {}/{}\nA {:?}\nB {:?}",
            self.now_us / 1000,
            self.a.state(),
            self.f_ab.recvd,
            self.f_ab.total,
            self.b.state(),
            self.f_ba.recvd,
            self.f_ba.total,
            self.a.stats(),
            self.b.stats()
        );
        let end = self.f_ab.done_us.unwrap().max(self.f_ba.done_us.unwrap());
        // Let in-flight segments land so late spurious retransmissions are
        // counted by the receiver.
        let quiet = |t: &Tcb<B, R, X>| {
            let d = t.debug_snapshot();
            d.snd_una == d.snd_nxt && d.tx_len == 0
        };
        let limit = self.now_us + 60_000_000;
        assert!(self.run(limit, |s| {
            quiet(&s.a) && quiet(&s.b) && s.ab.flight.is_empty() && s.ba.flight.is_empty()
        }));
        Outcome {
            secs: (end - self.start_us) as f64 / 1e6,
            a: self.a.stats(),
            b: self.b.stats(),
            fwd: self.ab.stats,
            rev: self.ba.stats,
        }
    }

    /// Both sides close; the four-way handshake must finish under the same
    /// impairments.
    fn close_both(&mut self) {
        self.a.close().unwrap();
        self.b.close().unwrap();
        let closed = |t: &Tcb<B, R, X>| matches!(t.state(), State::TimeWait | State::Closed);
        let limit = self.now_us + 120_000_000;
        assert!(
            self.run(limit, |s| closed(&s.a) && closed(&s.b)),
            "close stalled: a {:?} b {:?}",
            self.a.state(),
            self.b.state()
        );
        assert_eq!(self.a.poll() & events::ERROR, 0);
        assert_eq!(self.b.poll() & events::ERROR, 0);
    }
}

#[derive(Debug, PartialEq)]
struct Outcome {
    secs: f64,
    a: TcbStats,
    b: TcbStats,
    fwd: LinkStats,
    rev: LinkStats,
}

impl Outcome {
    fn goodput(&self, bytes: usize) -> f64 {
        bytes as f64 / self.secs
    }
    fn report(&self, name: &str, bytes: usize) {
        println!(
            "{name}: {:.2} MB/s in {:.3}s | A retx {} rto {} tlp {} fr {} dsack {} | \
             B dup {} B | fwd data {} drop {} (q {} rnd {}) | rev drop {}",
            self.goodput(bytes) / 1e6,
            self.secs,
            self.a.segs_retrans,
            self.a.rto_count,
            self.a.tlp_count,
            self.a.fast_recoveries,
            self.a.dsacks_received,
            self.b.dup_bytes_received,
            self.fwd.data_in,
            self.fwd.data_dropped,
            self.fwd.queue_drops,
            self.fwd.random_drops,
            self.rev.queue_drops + self.rev.random_drops,
        );
    }
    /// Every retransmission (either direction) repaired a real drop or was a
    /// tail-loss probe, and receivers saw no more duplicates than probes.
    fn assert_no_spurious_storm(&self, slack: u64) {
        for (name, tx, rx, link) in [
            ("A", &self.a, &self.b, &self.fwd),
            ("B", &self.b, &self.a, &self.rev),
        ] {
            let probes = u64::from(tx.tlp_count);
            assert!(
                tx.segs_retrans <= link.data_dropped + probes + slack,
                "{name}: spurious retransmissions: {} retransmitted for {} drops (+{probes} TLP)",
                tx.segs_retrans,
                link.data_dropped,
            );
            let dup_segs = rx.dup_bytes_received as f64 / SMSS;
            assert!(
                dup_segs <= (probes + slack) as f64,
                "{name}: receiver saw {dup_segs:.0} duplicate segments"
            );
        }
    }
}

/// Reno steady-state bound: MSS/RTT · sqrt(3/2) / sqrt(p).
fn mathis(rtt_s: f64, p: f64) -> f64 {
    SMSS / rtt_s * (1.5f64 / p).sqrt()
}

const MIB: usize = 1024 * 1024;

#[test]
fn clean_bottleneck_is_filled_without_spurious_retransmits() {
    clean_bottleneck::<BUF_CAP, RTX_QUEUE_CAP, TX_RING_CAP>(10);
}

/// 64 KiB rings fill a path whose bandwidth-delay product they hold, with
/// an 8-slot egress ring.
#[test]
fn clean_bottleneck_is_filled_without_spurious_retransmits_64k() {
    clean_bottleneck::<BUF_64K, RTX_64K, TXQ_64K>(2);
}

fn clean_bottleneck<const B: usize, const R: usize, const X: usize>(delay_ms: u64) {
    let fwd = LinkCfg::new(delay_ms, 50, 64);
    let rev = LinkCfg::new(delay_ms, 50, 64);
    let bytes = 8 * MIB;
    let mut s = SimOf::<B, R, X>::new(fwd, rev, 1, bytes, 0);
    let o = s.run_transfer(60_000_000);
    o.report(
        &std::format!(
            "clean 50Mbit/{}ms q64, {} KiB rings",
            2 * delay_ms,
            B / 1024
        ),
        bytes,
    );
    let line = 50e6 / 8.0 * SMSS / 1500.0;
    assert!(o.goodput(bytes) >= 0.85 * line, "underfilled link");
    assert_eq!(
        o.a.rto_count, 0,
        "slow-start overshoot must be repaired without RTO"
    );
    o.assert_no_spurious_storm(0);
    s.close_both();
}

#[test]
fn random_loss_goodput_tracks_mathis() {
    for (seed, ppm, rtt_ms) in [(7u64, 10_000u32, 20u64), (8, 10_000, 50), (9, 1_000, 20)] {
        let fwd = LinkCfg::new(rtt_ms / 2, 100, 1000).loss(ppm);
        let rev = LinkCfg::new(rtt_ms / 2, 100, 1000);
        let bytes = 4 * MIB;
        let mut s = Sim::new(fwd, rev, seed, bytes, 0);
        let o = s.run_transfer(600_000_000);
        o.report(
            &std::format!("loss {}% rtt {rtt_ms}ms", f64::from(ppm) / 1e4),
            bytes,
        );
        let p = f64::from(ppm) / 1e6;
        let bound = mathis(rtt_ms as f64 / 1e3, p);
        assert!(
            o.goodput(bytes) >= 0.7 * bound,
            "goodput {:.0} B/s below 0.7x Mathis {:.0} B/s",
            o.goodput(bytes),
            bound
        );
        assert!(
            u64::from(o.a.rto_count) * 10 <= o.fwd.data_dropped.max(10),
            "RTO is not a last resort: {} RTOs for {} drops",
            o.a.rto_count,
            o.fwd.data_dropped
        );
        o.assert_no_spurious_storm(0);
        s.close_both();
    }
}

#[test]
fn burst_loss_in_one_window_is_repaired_in_a_round_trip() {
    burst_loss_is_repaired_by_sack::<BUF_CAP, RTX_QUEUE_CAP, TX_RING_CAP>();
}

/// With 64 KiB rings the 40-packet burst is most of a window, and its
/// retransmissions queue behind an 8-slot egress ring.
#[test]
fn burst_loss_is_repaired_by_sack_64k() {
    burst_loss_is_repaired_by_sack::<BUF_64K, RTX_64K, TXQ_64K>();
}

fn burst_loss_is_repaired_by_sack<const B: usize, const R: usize, const X: usize>() {
    let fwd = LinkCfg::new(10, 100, 1000).drop_data(300, 340);
    let rev = LinkCfg::new(10, 100, 1000);
    let bytes = 4 * MIB;
    let mut s = SimOf::<B, R, X>::new(fwd, rev, 3, bytes, 0);
    let o = s.run_transfer(60_000_000);
    o.report(
        &std::format!("burst 40 pkts, {} KiB rings", B / 1024),
        bytes,
    );
    assert_eq!(o.a.rto_count, 0, "a SACKed burst must not need RTO");
    assert_eq!(o.a.fast_recoveries, 1);
    o.assert_no_spurious_storm(0);
}

#[test]
fn tail_loss_is_repaired_by_tlp_not_rto() {
    // Ten segments (the initial window); the last three vanish.
    let fwd = LinkCfg::new(10, 100, 1000).drop_data(7, 10);
    let rev = LinkCfg::new(10, 100, 1000);
    let bytes = 10 * 1448;
    let mut s = Sim::new(fwd, rev, 4, bytes, 0);
    let o = s.run_transfer(10_000_000);
    o.report("tail loss", bytes);
    assert_eq!(o.a.rto_count, 0);
    assert!(o.a.tlp_count >= 1);
    // Handshake RTT 20 ms: PTO ≈ 2·SRTT after the last ACK, then one round
    // trip for the probe's SACK and one for the RACK repair. An RTO-based
    // repair would need at least the 200 ms floor on top.
    assert!(o.secs < 0.200, "tail repaired in {:.3}s", o.secs);
    o.assert_no_spurious_storm(0);
}

#[test]
fn reordering_is_learned_and_tolerated() {
    let fwd = LinkCfg::new(10, 50, 1000).reorder(20_000, 4);
    let rev = LinkCfg::new(10, 50, 1000);
    let bytes = 8 * MIB;
    let mut s = Sim::new(fwd, rev, 5, bytes, 0);
    let o = s.run_transfer(60_000_000);
    o.report("reorder 2% +4ms", bytes);
    let line = 50e6 / 8.0 * SMSS / 1500.0;
    assert!(o.goodput(bytes) >= 0.6 * line);
    // Early reordering may cost a few spurious retransmits before D-SACK
    // teaches RACK to widen its window; it must not persist.
    let spurious = o.b.dup_bytes_received as f64 / SMSS;
    assert!(spurious <= 5.0, "{spurious:.0} spurious retransmissions");
    assert!(o.a.dsacks_received > 0 || spurious == 0.0);
    assert_eq!(o.a.rto_count, 0);
}

#[test]
fn ack_loss_does_not_trigger_retransmission() {
    let fwd = LinkCfg::new(10, 50, 1000);
    let rev = LinkCfg::new(10, 50, 1000).loss(200_000);
    let bytes = 4 * MIB;
    let mut s = Sim::new(fwd, rev, 6, bytes, 0);
    let o = s.run_transfer(60_000_000);
    o.report("20% ACK loss", bytes);
    let line = 50e6 / 8.0 * SMSS / 1500.0;
    assert!(o.goodput(bytes) >= 0.7 * line);
    o.assert_no_spurious_storm(0);
    s.close_both();
}

#[test]
fn bidirectional_lossy_transfer_and_close() {
    let fwd = LinkCfg::new(15, 20, 200).loss(10_000);
    let rev = LinkCfg::new(15, 20, 200).loss(10_000);
    let mut s = Sim::new(fwd, rev, 10, 2 * MIB, 2 * MIB);
    let o = s.run_transfer(600_000_000);
    o.report("bidir 1% both ways", 4 * MIB);
    for st in [o.a, o.b] {
        assert!(u64::from(st.rto_count) * 10 <= st.segs_retrans.max(10));
    }
    o.assert_no_spurious_storm(0);
    s.close_both();
}

#[test]
fn slow_reader_flow_controls_without_retransmission() {
    let fwd = LinkCfg::new(10, 100, 1000);
    let rev = LinkCfg::new(10, 100, 1000);
    let bytes = 2 * MIB;
    let mut s = Sim::new(fwd, rev, 11, bytes, 0);
    s.f_ab.read_rate = Some(500); // 500 KB/s
    let o = s.run_transfer(60_000_000);
    o.report("slow reader 500KB/s", bytes);
    assert_eq!(o.a.segs_retrans, 0, "flow control must not look like loss");
    assert!(o.goodput(bytes) >= 0.9 * 500_000.0);
    s.close_both();
}

#[test]
fn chaos_seeds_complete_with_integrity() {
    chaos_seeds_complete::<BUF_CAP, RTX_QUEUE_CAP, TX_RING_CAP>();
}

#[test]
fn chaos_seeds_complete_with_integrity_64k() {
    chaos_seeds_complete::<BUF_64K, RTX_64K, TXQ_64K>();
}

fn chaos_seeds_complete<const B: usize, const R: usize, const X: usize>() {
    // Loss, reordering and ACK loss in both directions, sequence numbers
    // wrapping mid-transfer, small queue. Every seed must complete, deliver
    // intact data and close cleanly.
    for seed in 100..106u64 {
        let link = LinkCfg::new(8, 30, 40).loss(20_000).reorder(30_000, 3);
        let iss = (u32::MAX - 300_000, u32::MAX - 200_000);
        let mut s = SimOf::<B, R, X>::with_iss(link, link, seed, 768 * 1024, 512 * 1024, iss);
        let o = s.run_transfer(900_000_000);
        o.report(
            &std::format!("chaos seed {seed}, {} KiB rings", B / 1024),
            1280 * 1024,
        );
        assert!(o.a.rto_count + o.b.rto_count <= 6, "RTO-driven recovery");
        s.close_both();
    }
}

/// The same with rings that start small and change their size all the time,
/// whatever is stored, parked or in flight.
#[cfg(feature = "heap-buffers")]
#[test]
fn chaos_seeds_complete_while_rings_are_resized() {
    for seed in 200..212u64 {
        let link = LinkCfg::new(8, 30, 40).loss(20_000).reorder(30_000, 3);
        let iss = (u32::MAX - 300_000, u32::MAX - 200_000);
        let tcbs = Sim::configs(iss).map(|c| Tcb::new_boxed(c, 1024, 4096).unwrap());
        let mut s = Sim::with_tcbs(link, link, seed, 768 * 1024, 512 * 1024, tcbs);
        s.resize = Some(Rng(seed));
        (s.f_ab.in_place, s.f_ba.in_place) = (seed % 2 == 0, seed % 3 == 0);
        let o = s.run_transfer(900_000_000);
        o.report(&std::format!("chaos seed {seed}, resized"), 1280 * 1024);
        let [a, b] = [&s.a, &s.b].map(|t| t.recv_capacity());
        assert!(a.min(b) > 4096, "grown to {a} and {b}");
        s.close_both();
    }
}

/// TCP segmentation offload changes nothing on the wire. The same packets
/// leave at the same time, so the same ones are lost.
#[test]
fn segmentation_offload_changes_no_transfer() {
    // With so many slots, the egress ring never holds a packet back.
    type Sim = SimOf<BUF_CAP, RTX_QUEUE_CAP, 1024>;
    for seed in 300..306u64 {
        let link = LinkCfg::new(8, 30, 40).loss(5_000).reorder(30_000, 3);
        let iss = (u32::MAX - 300_000, u32::MAX - 200_000);
        let [without, with] = [false, true].map(|offload| {
            let mut s = Sim::with_iss(link, link, seed, 2 * MIB, MIB, iss);
            if offload {
                s.offload(false);
            }
            let o = s.run_transfer(900_000_000);
            s.close_both();
            (o, s.now_us)
        });
        assert_eq!(with, without);
    }
}

/// The host is slow to extract, whatever happens meanwhile.
#[test]
fn chaos_seeds_complete_with_segmentation_offload_and_a_busy_nic() {
    for seed in 310..316u64 {
        let link = LinkCfg::new(8, 30, 40).loss(20_000).reorder(30_000, 3);
        let iss = (u32::MAX - 300_000, u32::MAX - 200_000);
        let (ab, ba) = (768 * 1024, 512 * 1024);
        let mut s = SimOf::<BUF_64K, RTX_64K, TXQ_64K>::with_iss(link, link, seed, ab, ba, iss);
        s.offload(true);
        let o = s.run_transfer(900_000_000);
        o.report(&std::format!("chaos seed {seed}, busy NIC"), ab + ba);
        assert!(o.a.rto_count + o.b.rto_count <= 6, "RTO-driven recovery");
        s.close_both();
    }
}

/// A small receive ring holds the sender back by its window, never by
/// dropping what it has sent, and no longer once the ring has grown. A small
/// send ring does the same. How the reader reads makes no difference.
#[cfg(feature = "heap-buffers")]
#[test]
fn small_rings_limit_the_speed_until_they_grow() {
    const BYTES: usize = 512 * 1024;
    const SMALL: usize = 8 * 1024;
    let link = LinkCfg::new(10, 100, 1000);
    for (send, recv) in [(BUF_CAP, SMALL), (SMALL, BUF_CAP)] {
        let run = |grow: bool, in_place: bool| {
            let tcbs = Sim::configs((1, 2)).map(|c| Tcb::new_boxed(c, send, recv).unwrap());
            let mut s = Sim::with_tcbs(link, link, 12, BYTES, 0, tcbs);
            s.f_ab.in_place = in_place;
            if grow {
                assert!(s.run(60_000_000, |s| s.f_ab.recvd > 8 * SMALL));
                s.a.resize_send(BUF_CAP).unwrap();
                s.b.grow_recv(BUF_CAP).unwrap();
            }
            let o = s.run_transfer(60_000_000);
            o.report(&std::format!("rings {send}/{recv}, grow {grow}"), BYTES);
            assert_eq!(o.a.segs_retrans, 0);
            s.close_both();
            assert_eq!(s.b.recv_peek(), Err(crate::TcpError::ConnectionClosed));
            o.secs
        };
        let (small, grown) = (run(false, false), run(true, false));
        // At most the ring per round trip of 20 ms.
        assert!(small > (BYTES / SMALL) as f64 * 0.02 && grown < small / 2.0);
        assert_eq!((run(false, true), run(true, true)), (small, grown));
    }
}

/// Nagle-off traffic (7-byte writes, each flushed at once) fills the
/// retransmission queue long before the window or cwnd. New data then waits
/// for a free record and leaves coalesced; under loss and reordering the
/// stream still arrives intact and both sides close.
#[test]
fn tiny_writes_fill_the_retransmission_queue_without_stalling() {
    tiny_writes_fill_the_retransmission_queue::<BUF_CAP, RTX_QUEUE_CAP, TX_RING_CAP>();
}

#[test]
fn tiny_writes_fill_the_retransmission_queue_without_stalling_64k() {
    tiny_writes_fill_the_retransmission_queue::<BUF_64K, RTX_64K, TXQ_64K>();
}

fn tiny_writes_fill_the_retransmission_queue<const B: usize, const R: usize, const X: usize>() {
    // Segments 20..24 of the first, tiny-segment burst are lost too, so
    // recovery runs while the queue is full.
    let link = LinkCfg::new(5, 20, 100)
        .loss(10_000)
        .reorder(10_000, 2)
        .drop_data(20, 24);
    let mut s = SimOf::<B, R, X>::new(link, link, 12, 64 * 1024, 256 * 1024);
    s.f_ab.write_size = Some(7);
    let o = s.run_transfer(600_000_000);
    o.report(&std::format!("tiny writes, {R}-segment queue"), 320 * 1024);
    assert_eq!(s.f_ab.peak_rtx, R, "the writer filled its queue");
    s.close_both();
}
