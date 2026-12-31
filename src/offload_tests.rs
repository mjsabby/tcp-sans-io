//! TCP segmentation offload ([`Tcb::set_tx_segmentation_offload`]).
//!
//! A large datagram is only a shorter way to say the same: cut into segments,
//! it has to give, byte for byte, the packets that a TCB without the offload
//! emits. So the main test here gives the same random inputs to two TCBs, one
//! with and one without, and compares what comes out. `sim_tests` does the
//! same with whole transfers over a lossy link.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use crate::sim_tests::{boxed_tcb, Rng};
use crate::tcb::{events, Datagram, Endpoint, Tcb, TcbConfig};
use crate::wire::{self, ecn, flags, SackBlocks, TcpOptions};
use crate::{State, BUF_CAP, MAX_PACKET};

const ME: Endpoint = Endpoint {
    ip: [10, 0, 0, 2],
    port: 40_000,
};
const PEER: Endpoint = Endpoint {
    ip: [10, 0, 0, 1],
    port: 80,
};
const ISS: u32 = 0xFFFF_0000; // wraps after 64 KiB
const PEER_ISS: u32 = 5000;

type Conn<const X: usize> = Box<Tcb<BUF_CAP, 1024, X>>;

// ---------------------------------------------------------------------------
// The NIC
// ---------------------------------------------------------------------------

/// RFC 1071 sum, not complemented, one byte pair at a time.
fn sum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    for pair in parts.concat().chunks(2) {
        sum += (u64::from(pair[0]) << 8) | u64::from(*pair.get(1).unwrap_or(&0));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn pseudo_header_sum(packet: &[u8]) -> u16 {
    let len = u16::try_from(packet.len() - 20).unwrap().to_be_bytes();
    sum(&[&packet[12..20], &[0, 6], &len])
}

/// Complete the TCP checksum, which was left to the NIC.
fn complete(mut packet: Vec<u8>) -> Vec<u8> {
    assert_eq!(sum(&[&packet[..20]]), 0xFFFF, "IPv4 header checksum");
    let field = u16::from_be_bytes([packet[36], packet[37]]);
    assert_eq!(field, pseudo_header_sum(&packet));
    let check = !sum(&[&packet[20..]]);
    packet[36..38].copy_from_slice(&check.to_be_bytes());
    packet
}

/// Cut a datagram into the packets that go out. A NIC leaves PSH on the last
/// segment only, as it should. Here it stays on all of them, as without the
/// offload.
pub(crate) fn cut(d: &Datagram<'_>) -> Vec<Vec<u8>> {
    let payload = [d.payload.0, d.payload.1].concat();
    let whole = [d.headers, &payload].concat();
    assert_eq!(d.headers.len(), 20 + usize::from(whole[32] >> 4) * 4);
    let whole_len = u16::from_be_bytes([whole[2], whole[3]]);
    assert_eq!(usize::from(whole_len), whole.len());
    let whole = complete(whole);
    if d.segment_size == 0 {
        assert!(whole.len() <= MAX_PACKET && d.payload.1.is_empty());
        return vec![whole];
    }
    assert!(payload.len() > d.segment_size, "a large one has several");
    assert_eq!(whole[33] & flags::CWR, 0, "CWR is for one segment only");
    let id = u16::from_be_bytes([whole[4], whole[5]]);
    let seq = u32::from_be_bytes([whole[24], whole[25], whole[26], whole[27]]);
    let mut out = Vec::new();
    for (i, data) in payload.chunks(d.segment_size).enumerate() {
        let start = i * d.segment_size;
        let mut p = [d.headers, data].concat();
        let len = u16::try_from(p.len()).unwrap();
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
        p[24..28].copy_from_slice(&seq.wrapping_add(start as u32).to_be_bytes());
        if start + data.len() < payload.len() {
            p[33] &= !flags::FIN;
        }
        p[10..12].fill(0);
        let check = !sum(&[&p[..20]]);
        p[10..12].copy_from_slice(&check.to_be_bytes());
        let pseudo = pseudo_header_sum(&p);
        p[36..38].copy_from_slice(&pseudo.to_be_bytes());
        out.push(complete(p));
    }
    out
}

// ---------------------------------------------------------------------------
// The peer
// ---------------------------------------------------------------------------

/// What the peer offers in its SYN-ACK.
#[derive(Clone, Copy)]
struct Offer {
    mss: u16,
    ts: bool,
    sack: bool,
    ecn: bool,
}

const ALL: Offer = Offer {
    mss: 1460,
    ts: true,
    sack: true,
    ecn: true,
};

/// A packet from the peer.
#[derive(Clone, Copy)]
struct Incoming {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: TcpOptions,
    len: usize,
    ecn: u8,
}

impl Incoming {
    fn build(&self) -> Vec<u8> {
        let mut out = [0; MAX_PACKET];
        let n = wire::emit(
            &mut out,
            PEER.ip,
            ME.ip,
            PEER.port,
            ME.port,
            self.seq,
            self.ack,
            self.flags,
            self.window,
            &self.options,
            &vec![7; self.len],
            1,
            self.ecn,
        );
        out[..n.unwrap()].to_vec()
    }
}

/// An acknowledgment of everything sent so far, with a window of 4 MiB.
fn ack_all<const X: usize>(t: &Conn<X>) -> Incoming {
    let s = t.debug_snapshot();
    let mut options = TcpOptions::NONE;
    options.ts = Some((s.now_ms as u32, s.now_ms as u32));
    Incoming {
        seq: s.rcv_nxt,
        ack: s.snd_nxt,
        flags: flags::ACK,
        window: u16::MAX,
        options,
        len: 0,
        ecn: 0,
    }
}

fn connected<const X: usize>(offer: Offer) -> Conn<X> {
    let mut t = boxed_tcb::<BUF_CAP, 1024, X>(TcbConfig {
        local: ME,
        remote: PEER,
        iss: ISS,
        initial_rto_ms: 1000,
    });
    t.set_now(1000);
    t.connect().unwrap();
    t.extract_packet_with(|_| ()).unwrap();
    let mut syn_ack = Incoming {
        seq: PEER_ISS,
        flags: flags::SYN | flags::ACK | if offer.ecn { flags::ECE } else { 0 },
        ..ack_all(&t)
    };
    syn_ack.options = TcpOptions {
        mss: Some(offer.mss),
        wscale: Some(6),
        sack_permitted: offer.sack,
        ts: syn_ack.options.ts.filter(|_| offer.ts),
        sack: SackBlocks::EMPTY,
    };
    t.inject_packet(&syn_ack.build()).unwrap();
    t.extract_packet_with(|_| ()).unwrap();
    assert_eq!(t.state(), State::Established);
    t.inject_packet(&ack_all(&t).build()).unwrap(); // scales its window
    t
}

/// Byte `i` of the stream we send.
fn byte(i: usize) -> u8 {
    (i * 7 + i / 251) as u8
}
fn data(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(byte).collect()
}

// ---------------------------------------------------------------------------
// Whatever happens
// ---------------------------------------------------------------------------

/// A host with a TCB that uses the offload.
struct Host<const X: usize> {
    large: Conn<X>,
    /// A TCB without the offload. It gets the same inputs and has to give
    /// the same packets. `None` if the host is slow to extract them: a large
    /// datagram has the ACK, window and time of when it is extracted, other
    /// packets have those of when they were staged.
    plain: Option<Conn<X>>,
    rng: Rng,
    now: u64,
    written: usize,
    /// How many large datagrams there were, and of how many segments.
    datagrams: usize,
    segments: usize,
}

impl<const X: usize> Host<X> {
    fn new(offer: Offer, max: usize, slow: bool, seed: u64) -> Self {
        let mut large = connected(offer);
        large.set_tx_csum_offload(true);
        large.set_tx_segmentation_offload(max);
        Self {
            large,
            plain: (!slow).then(|| connected(offer)),
            rng: Rng(seed),
            now: 1000,
            written: 0,
            datagrams: 0,
            segments: 0,
        }
    }

    /// Do the same to both. It has to have the same result.
    fn both<R: PartialEq + core::fmt::Debug>(
        &mut self,
        f: impl Fn(&mut Tcb<BUF_CAP, 1024, X>) -> R,
    ) -> R {
        let r = f(&mut self.large);
        if let Some(plain) = &mut self.plain {
            assert_eq!(f(plain), r);
        }
        r
    }

    fn up_to(&mut self, n: usize) -> usize {
        self.rng.next() as usize % (n + 1)
    }
    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        let i = self.up_to(all.len() - 1);
        all[i]
    }

    /// Extract one datagram, now and then without the offload.
    fn extract(&mut self) -> Option<Vec<Vec<u8>>> {
        let pending = self.large.poll() & events::TX_PENDING != 0;
        let s = self.large.debug_snapshot();
        let got = if self.up_to(15) == 0 {
            let one = |p: &[u8]| vec![complete(p.to_vec())];
            self.large.extract_packet_with(one)
        } else {
            self.large.extract_datagram_with(|d| {
                if d.segment_size > 0 {
                    let len = d.payload.0.len() + d.payload.1.len();
                    self.datagrams += 1;
                    self.segments += len.div_ceil(d.segment_size);
                    // As far as the window is known now, not when it was due.
                    let end = s.snd_nxt.wrapping_add(len as u32);
                    assert!(end.wrapping_sub(s.snd_una) <= s.snd_wnd);
                }
                cut(&d)
            })
        };
        assert_eq!(pending, got.is_some());
        for p in got.iter().flatten() {
            let p = wire::parse(p).unwrap();
            let at = p.seq.wrapping_sub(ISS + 1) as usize;
            assert!(p.payload.iter().zip(at..).all(|(&b, i)| b == byte(i)));
        }
        got
    }

    /// Extract what there is, or some of it if the host is slow.
    fn drain(&mut self) {
        if self.plain.is_none() {
            for _ in 0..self.up_to(3) {
                self.extract();
            }
            self.large.debug_validate_invariants().unwrap();
            return;
        }
        // A full ring may have held packets back, hence the ticks.
        let mut large = Vec::new();
        while let Some(packets) = self.extract() {
            large.extend(packets);
            if self.large.poll() & events::TX_PENDING == 0 {
                self.large.tick().unwrap();
            }
        }
        let t = self.plain.as_mut().unwrap();
        for (i, large) in large.iter().enumerate() {
            let plain = t.extract_packet_with(<[u8]>::to_vec).unwrap();
            if t.poll() & events::TX_PENDING == 0 {
                t.tick().unwrap();
            }
            let show = |p| std::format!("{:.500?}", wire::parse(p));
            assert!(
                plain == *large,
                "packet {i}:\n{}\n{}",
                show(&plain),
                show(large)
            );
        }
        assert_eq!(t.poll() & events::TX_PENDING, 0);
        self.both(|t| {
            t.debug_validate_invariants().unwrap();
            t.debug_check_liveness().unwrap();
            let snapshot = std::format!("{:?}", t.debug_snapshot());
            (t.stats(), t.next_deadline(), t.rtx_len(), snapshot)
        });
    }

    /// Any packet that the peer might send, or somebody in its name.
    fn incoming(&mut self, offer: Offer) -> Incoming {
        let mut p = ack_all(&self.large);
        p.options.ts = p.options.ts.filter(|_| offer.ts);
        let s = self.large.debug_snapshot();
        let mss = self.large.stats().mss;
        let flight = s.snd_nxt.wrapping_sub(s.snd_una);
        // Half of the time for everything, else for some of it.
        let acked = match self.up_to(9) {
            0..=4 => flight,
            5..=6 => self.up_to(flight as usize) as u32,
            7..=8 => self.up_to(flight as usize) as u32 / mss * mss,
            _ => 0,
        };
        p.ack = s.snd_una.wrapping_add(acked);
        let beyond = flight - acked;
        if offer.sack && beyond > 0 && self.up_to(1) == 0 {
            for _ in 0..=self.up_to(2) {
                let unit = self.one_of(&[1, mss]);
                let [a, b] = [(); 2].map(|()| self.up_to(beyond as usize) as u32 / unit * unit);
                if a != b {
                    let [l, r] = [a.min(b), a.max(b)].map(|n| p.ack.wrapping_add(n));
                    p.options.sack.push(l, r);
                }
            }
        }
        if self.up_to(9) == 0 {
            p.flags |= flags::ECE;
        }
        p.window = self.one_of(&[0, 10, 1000, u16::MAX, u16::MAX, u16::MAX, u16::MAX]);
        p.ecn = self.one_of(&[ecn::NOT_ECT, ecn::ECT_0, ecn::CE]);
        // Data in order, again, or beyond a gap.
        p.len = self.one_of(&[0, 0, 0, 1, 700, 1400]);
        p.seq = self.one_of(&[p.seq, p.seq, p.seq - 700, p.seq + 1400]);
        p
    }

    fn step(&mut self, offer: Offer) {
        match self.up_to(49) {
            0..=9 => {
                let n = self.up_to(200_000);
                let n = self.one_of(&[1, 100, 2896, n, 65_536, 200_000]);
                let bytes = data(self.written, n);
                self.written += self.both(|t| t.send(&bytes)).unwrap_or(0);
            }
            10..=29 => {
                let p = self.incoming(offer).build();
                let _ = self.both(|t| t.inject_packet(&p)); // fails once closed
            }
            30..=37 => {
                self.now += self.one_of(&[1, 1, 5, 40, 250, 1100, 11_000]);
                let now = self.now;
                self.both(|t| t.set_now(now));
            }
            38..=40 => {
                let n = self.up_to(4000);
                self.both(|t| t.recv(&mut vec![0; n])).ok();
            }
            41..=44 => {
                let paused = self.up_to(3) == 0;
                self.both(|t| t.set_egress_paused(paused));
            }
            45..=47 => {
                let mtu = self.one_of(&[1500, 1500, 1400, 1000]);
                self.both(|t| t.update_pmtu(mtu));
            }
            _ => {
                // The path is dead for a while. TCP suspects its MTU.
                for _ in 0..self.up_to(5) {
                    self.now += 11_000;
                    let now = self.now;
                    self.both(|t| t.set_now(now));
                    self.both(Tcb::tick).unwrap();
                    self.drain();
                }
            }
        }
        self.both(Tcb::tick).unwrap();
        self.drain();
    }

    /// A whole connection. Returns how many large datagrams there were, and
    /// of how many segments.
    fn run(seed: u64, slow: bool) -> (usize, usize) {
        let mut rng = Rng(seed);
        let mut pick = |all: &[usize]| all[rng.next() as usize % all.len()];
        let offer = Offer {
            mss: pick(&[1460, 1460, 1200, 536, 64]) as u16,
            ts: pick(&[0, 1, 1, 1]) > 0,
            sack: pick(&[0, 1, 1, 1]) > 0,
            ecn: pick(&[0, 1]) > 0,
        };
        let max = pick(&[65_535, 65_535, 65_501, 9000, 3000]);
        let mut h = Self::new(offer, max, slow, seed);
        for _ in 0..400 {
            h.step(offer);
        }
        h.both(|t| match seed % 3 {
            0 => t.close(),
            1 => t.shutdown_write(),
            _ => Ok(()),
        })
        .unwrap();
        h.drain();
        for _ in 0..100 {
            h.step(offer);
        }
        h.both(|t| t.set_egress_paused(false));
        h.both(Tcb::abort).unwrap();
        h.drain();
        (h.datagrams, h.segments)
    }

    fn runs(seeds: core::ops::Range<u64>, slow: bool) {
        let all = seeds.map(|seed| Self::run(seed, slow));
        let (datagrams, segments) = all.fold((0, 0), |(a, b), (c, d)| (a + c, b + d));
        std::println!("{datagrams} large datagrams of {segments} segments, {X} slots");
        assert!(datagrams > 1000 && segments > 5 * datagrams);
    }
}

#[test]
fn packets_are_the_same_as_without_the_offload() {
    Host::<32>::runs(1..100, false);
}

#[test]
fn packets_are_the_same_as_without_the_offload_8_slots() {
    Host::<8>::runs(100..200, false);
}

#[test]
fn a_slow_host_gets_nothing_wrong_or_stale() {
    Host::<8>::runs(200..300, true);
}

// ---------------------------------------------------------------------------
// One by one
// ---------------------------------------------------------------------------

fn offloading(max: usize) -> Conn<32> {
    let mut t = connected(ALL);
    t.set_tx_csum_offload(true);
    t.set_tx_segmentation_offload(max);
    t
}

/// Raise `cwnd` to at least `bytes`, with nothing left in flight.
fn open_window(t: &mut Conn<32>, bytes: u32) {
    while t.stats().cwnd < bytes || t.debug_snapshot().send_ring_len > 0 {
        if t.stats().cwnd < bytes {
            let _ = t.send(&[0; BUF_CAP / 2]);
        }
        t.tick().unwrap();
        while t.extract_datagram_with(|_| ()).is_some() {
            t.tick().unwrap(); // a full ring may have held packets back
        }
        t.inject_packet(&ack_all(t).build()).unwrap();
    }
}

/// What the tests below want to know about a datagram.
#[derive(Debug, PartialEq, Eq)]
struct Got {
    seq: u32,
    flags: u8,
    segment_size: usize,
    payload: Vec<u8>,
}

fn next(t: &mut Conn<32>) -> Option<Got> {
    t.extract_datagram_with(|d| {
        cut(&d);
        Got {
            seq: u32::from_be_bytes(d.headers[24..28].try_into().unwrap()),
            flags: d.headers[33],
            segment_size: d.segment_size,
            payload: [d.payload.0, d.payload.1].concat(),
        }
    })
}

const DATA: u8 = flags::ACK | flags::PSH;

#[test]
fn new_data_makes_one_large_datagram() {
    let mut t = offloading(65_535);
    open_window(&mut t, 200_000);
    let start = t.debug_snapshot().snd_nxt;
    let before = t.stats().segs_out;
    let bytes = data(0, 65_000);
    t.send(&bytes).unwrap();
    t.tick().unwrap();
    // It is announced, but not built until it is extracted, and no timer
    // but the slow ones runs for it.
    assert_ne!(t.poll() & events::TX_PENDING, 0);
    assert_eq!(t.debug_snapshot().snd_nxt, start);
    assert!(t.next_deadline().is_none_or(|at| at > 1000 + 60_000));
    let got = next(&mut t).unwrap();
    assert_eq!((got.seq, got.flags, got.segment_size), (start, DATA, 1448));
    assert!(got.payload == bytes, "the last segment may be shorter");
    assert_eq!(next(&mut t), None);
    assert_eq!(t.poll() & events::TX_PENDING, 0);
    // Everything else sees single segments.
    let segments = 65_000usize.div_ceil(1448);
    assert_eq!(t.stats().segs_out - before, segments as u64);
    assert_eq!(t.rtx_len(), segments);
    // What fits into one goes out as ever.
    for n in [1, 1448] {
        t.send(&bytes[..n]).unwrap();
        t.tick().unwrap();
        let got = next(&mut t).unwrap();
        assert_eq!((got.payload.len(), got.segment_size), (n, 0));
        assert_eq!(next(&mut t), None);
    }
}

#[test]
fn a_datagram_is_no_larger_than_the_host_can_take() {
    // Headers with timestamps take 52 bytes.
    for (max, segments) in [
        (usize::MAX, 45),
        (65_501, 45),
        (9000, 6),
        (2948, 2),
        (2947, 1),
        (1500, 1),
        (0, 1),
    ] {
        let mut t = offloading(max);
        open_window(&mut t, 300_000);
        t.send(&data(0, 200_000)).unwrap();
        let mut left = 200_000;
        while left > 65_535 {
            t.tick().unwrap();
            let got = next(&mut t).unwrap();
            assert_eq!(got.payload.len(), segments * 1448, "max {max}");
            assert_eq!(got.segment_size, if segments > 1 { 1448 } else { 0 });
            left -= got.payload.len();
        }
    }
}

/// Every segment takes a record, in case it has to be sent again.
#[test]
fn a_datagram_has_no_more_segments_than_there_are_free_records() {
    let mut t = offloading(65_535);
    open_window(&mut t, 300_000);
    for _ in 0..1000 {
        t.send(&[0]).unwrap();
        t.tick().unwrap();
        assert_eq!(next(&mut t).unwrap().payload.len(), 1);
    }
    t.send(&data(0, 200_000)).unwrap();
    t.tick().unwrap();
    assert_eq!(next(&mut t).unwrap().payload.len(), 24 * 1448);
    assert_eq!(next(&mut t), None);
    assert_eq!(t.rtx_len(), 1024);
}

/// The payload is lent from the send ring, which wraps.
#[test]
fn payload_that_wraps_around_the_ring_comes_in_two_slices() {
    let mut t = offloading(65_535);
    open_window(&mut t, 300_000);
    let mut two = 0;
    for i in 0..2 * BUF_CAP / 60_000 {
        let bytes = data(i, 60_000);
        t.send(&bytes).unwrap();
        t.tick().unwrap();
        let wraps = t.extract_datagram_with(|d| {
            assert!([d.payload.0, d.payload.1].concat() == bytes);
            !d.payload.1.is_empty()
        });
        two += usize::from(wraps.unwrap());
        t.inject_packet(&ack_all(&t).build()).unwrap();
    }
    assert!((1..=2).contains(&two), "{two}");
}

/// Of a large datagram, only the segments that were lost are sent again.
#[test]
fn losses_are_repaired_segment_by_segment() {
    let mut t = offloading(65_535);
    open_window(&mut t, 200_000);
    let start = t.debug_snapshot().snd_nxt;
    let at = |i: u32| start.wrapping_add(i * 1448);
    t.send(&data(0, 20 * 1448)).unwrap();
    t.tick().unwrap();
    assert_eq!(next(&mut t).unwrap().payload.len(), 20 * 1448);
    // Segments 3 and 7 are missing.
    t.set_now(1020);
    let mut p = ack_all(&t);
    p.ack = at(3);
    p.options.sack.push(at(4), at(7));
    p.options.sack.push(at(8), at(20));
    t.inject_packet(&p.build()).unwrap();
    t.set_now(1040); // long enough for RACK
    t.tick().unwrap();
    for i in [3, 7] {
        let got = next(&mut t).unwrap();
        assert_eq!((got.seq, got.segment_size), (at(i), 0));
        assert!(got.payload == data(i as usize * 1448, 1448));
    }
    assert_eq!(next(&mut t), None);
}

#[test]
fn an_owed_ack_rides_on_the_large_datagram() {
    let mut t = offloading(65_535);
    t.send(&data(0, 10_000)).unwrap();
    t.tick().unwrap();
    // Two segments arrive before it is extracted, so an ACK is due as well.
    for _ in 0..2 {
        let mut p = ack_all(&t);
        p.len = 1000;
        t.inject_packet(&p.build()).unwrap();
    }
    let ack = t.extract_datagram_with(|d| {
        assert_eq!(d.segment_size, 1448);
        u32::from_be_bytes(d.headers[28..32].try_into().unwrap())
    });
    assert_eq!(ack, Some(PEER_ISS + 1 + 2000));
    assert_eq!(next(&mut t), None);
}

/// A FIN goes out with the last of the data. When everything is lost and sent
/// again piece by piece, it is again only on the last segment.
#[test]
fn fin_ends_the_large_datagram() {
    let mut t = offloading(65_535);
    let mut p = ack_all(&t);
    let end = p.ack.wrapping_add(10_000);
    t.send(&data(0, 10_000)).unwrap();
    t.close().unwrap();
    let got = next(&mut t).unwrap();
    assert_eq!((got.seq, got.payload.len()), (p.ack, 10_000));
    assert_eq!(got.flags, DATA | flags::FIN);
    assert_eq!(next(&mut t), None);
    while p.ack != end.wrapping_add(1) {
        t.set_now(t.next_deadline().unwrap());
        t.tick().unwrap();
        while let Some(got) = next(&mut t) {
            let to = got.seq.wrapping_add(got.payload.len() as u32);
            assert_eq!(got.flags & flags::FIN != 0, to == end);
            if got.seq == p.ack {
                p.ack = to.wrapping_add(u32::from(to == end));
            }
        }
        assert_eq!(t.state(), State::FinWait1);
        t.inject_packet(&p.build()).unwrap();
        t.debug_validate_invariants().unwrap();
    }
    assert_eq!(t.state(), State::FinWait2);
}

/// Whoever cuts a datagram has to compute checksums anyway, so its own is
/// left to them. That of others is only if the host has asked for it.
#[test]
fn only_large_datagrams_imply_checksum_offload() {
    let mut t = connected::<32>(ALL);
    t.set_tx_segmentation_offload(65_535);
    t.send(&data(0, 10_000)).unwrap();
    t.tick().unwrap();
    assert_eq!(next(&mut t).unwrap().segment_size, 1448);
    t.send(&data(0, 100)).unwrap();
    t.tick().unwrap();
    let valid = t.extract_packet_with(|p| wire::parse(p).is_ok());
    assert_eq!(valid, Some(true));
}

/// CWR says once that the window was reduced (RFC 3168 §6.1.2), so it goes
/// out on a segment of its own.
#[test]
fn cwr_is_on_a_single_segment() {
    let mut t = offloading(65_535);
    open_window(&mut t, 200_000);
    t.send(&data(0, 50_000)).unwrap();
    t.tick().unwrap();
    while next(&mut t).is_some() {}
    let mut p = ack_all(&t);
    p.ack = p.ack.wrapping_sub(1448);
    p.flags |= flags::ECE;
    t.inject_packet(&p.build()).unwrap();
    t.inject_packet(&ack_all(&t).build()).unwrap();
    t.send(&data(0, 50_000)).unwrap();
    t.tick().unwrap();
    let got = next(&mut t).unwrap();
    assert_eq!((got.flags, got.segment_size), (DATA | flags::CWR, 0));
    let got = next(&mut t).unwrap();
    assert_eq!((got.flags, got.segment_size), (DATA, 1448));
}

/// A large datagram that is due has not been sent: the RST of an abort takes
/// its place in the stream, and pausing egress holds it back.
#[test]
fn what_is_due_can_still_be_taken_back() {
    let mut t = offloading(65_535);
    let start = t.debug_snapshot().snd_nxt;
    t.send(&data(0, 10_000)).unwrap();
    t.tick().unwrap();
    t.set_egress_paused(true);
    assert_eq!(t.poll() & events::TX_PENDING, 0);
    assert_eq!(next(&mut t), None);
    t.set_egress_paused(false);
    t.tick().unwrap();
    assert_ne!(t.poll() & events::TX_PENDING, 0);
    t.abort().unwrap();
    let got = next(&mut t).unwrap();
    assert_eq!((got.seq, got.flags), (start, flags::RST | flags::ACK));
    assert_eq!(next(&mut t), None);
}

/// A host that extracts in the old way, or turns the offload off again, gets
/// single segments. Nothing gets stuck.
#[test]
fn hosts_without_the_offload_get_segments() {
    let bytes = data(0, 10_000);
    for off in [false, true] {
        let mut t = offloading(65_535);
        t.send(&bytes).unwrap();
        t.tick().unwrap();
        assert_ne!(t.poll() & events::TX_PENDING, 0);
        let mut got = Vec::new();
        if off {
            t.set_tx_segmentation_offload(0);
            while let Some(p) = next(&mut t) {
                assert_eq!(p.segment_size, 0);
                got.extend(p.payload);
            }
        } else {
            let mut p = [0; MAX_PACKET];
            loop {
                let n = t.extract_packet(&mut p).unwrap();
                if n == 0 {
                    break;
                }
                let p = complete(p[..n].to_vec());
                got.extend_from_slice(wire::parse(&p).unwrap().payload);
            }
        }
        assert!(got == bytes);
        t.send(&bytes).unwrap();
        t.tick().unwrap();
        let size = next(&mut t).unwrap().segment_size;
        assert_eq!(size, if off { 0 } else { 1448 }, "both ways are fine");
    }
}
