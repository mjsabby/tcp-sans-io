//! Transmission Control Block (TCB) and the sans-I/O state machine.
//!
//! `Tcb` owns one connection's RFC 9293 sequence variables, its fixed-size
//! send and receive rings, the loss-recovery machinery (per-segment
//! retransmission queue, RACK-TLP, PRR-Reno), and every timer. It does no
//! I/O: inputs are a host-supplied monotonic clock (`now_ms`), inbound IPv4
//! datagrams and application bytes; outputs are outbound datagrams staged in
//! an egress ring and application bytes.
//!
//! The implementation is split by concern:
//!
//! * `input`  — segment acceptance and the per-state receive logic,
//! * `ack`    — acknowledgment processing, SACK/D-SACK, RACK, recovery,
//! * `output` — transmission (new data, retransmissions, FIN, probes),
//! * `timers` — `tick()`: RTO, TLP, RACK reorder, persist, keepalive, …,
//! * `cookie` — SYN cookies, keyed hashing, timestamp offsets.

mod ack;
mod backlog;
mod cookie;
mod input;
mod output;
#[cfg(test)]
mod tests;
mod timers;

use crate::congestion::{self, Reno};
use crate::error::TcpError;
use crate::ooo::OooList;
use crate::rack::Rack;
use crate::ring::Ring;
use crate::rtx_queue::{RtxQueue, RTX_QUEUE_CAP};
use crate::state::State;
use crate::tx_ring::{TxRing, TX_RING_CAP};
use crate::wire;
use crate::BUF_CAP;

/// 4-tuple endpoint identifying one side of a connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: [u8; 4],
    pub port: u16,
}

/// User-supplied parameters at connection creation.
#[derive(Copy, Clone, Debug)]
pub struct TcbConfig {
    pub local: Endpoint,
    pub remote: Endpoint,
    /// Initial Send Sequence number. Hosts should pass a high-entropy value
    /// (RFC 6528) — the stack itself has no RNG.
    pub iss: u32,
    /// Initial RTO in milliseconds (RFC 6298 recommends 1000).
    pub initial_rto_ms: u32,
}

/// Bit-flags returned by [`Tcb::poll`] so async runtimes can wake the right
/// task. Stable values — part of the FFI contract.
pub mod events {
    pub const READABLE: u32 = 1 << 0;
    pub const WRITABLE: u32 = 1 << 1;
    pub const ESTABLISHED: u32 = 1 << 2;
    pub const PEER_CLOSED: u32 = 1 << 3;
    pub const CLOSED: u32 = 1 << 4;
    pub const TX_PENDING: u32 = 1 << 5;
    pub const ERROR: u32 = 1 << 6;
    /// TCB is in `LISTEN`, ready to accept the next inbound SYN.
    pub const LISTENING: u32 = 1 << 7;
    /// Half-open: a SYN was accepted and the SYN-ACK is in flight; the
    /// matching ACK has not yet arrived.
    pub const HALF_OPEN: u32 = 1 << 8;
}

/// 2*MSL — RFC 793 specifies 2 minutes; 60 s as Linux (`TCP_TIMEWAIT_LEN`).
const TIME_WAIT_MS: u64 = 60_000;
/// Longest a TCB may stay in `TIME_WAIT`. A retransmitted FIN restarts the
/// 2·MSL timer (RFC 9293 §3.10.7.4), but never past this cap after entry, so
/// a peer re-sending its FIN cannot hold the (≈2 MiB) TCB indefinitely.
const TIME_WAIT_MAX_MS: u64 = 2 * TIME_WAIT_MS;
const RTO_MAX_MS: u32 = 60_000;
const RTO_MIN_MS: u32 = 200;
/// The data RTO when there is no RTT sample to compute one from (a SYN or
/// SYN-ACK resent without timestamps, a cookie): Linux
/// `TCP_TIMEOUT_FALLBACK`, RFC 6298 §5.7.
const RTO_FALLBACK_MS: u32 = 3_000;
/// Delayed-ACK quantum (Linux default is 40 ms; RFC 5681 caps at 500 ms).
const DELAYED_ACK_MS: u64 = 40;
/// Peer MSS assumed when the SYN carries no MSS option (RFC 9293 §3.7.1).
const DEFAULT_PEER_MSS: u16 = 536;
/// Smallest peer MSS honoured. A peer may legitimately ask for tiny
/// segments, but each costs a full header and a retransmission-queue slot;
/// the floor bounds that per-byte amplification (Linux `tcp_min_snd_mss`).
const MIN_PEER_MSS: u16 = 64;
/// Accepted IPv4 MTU range for [`Tcb::set_mtu`] / [`Tcb::update_pmtu`].
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = crate::MAX_PACKET as u16;
/// IPv4 + TCP fixed headers.
const HDR_LEN: u16 = 40;
/// Minimum TLP probe timeout (RFC 8985 §7.2).
const TLP_MIN_PTO_MS: u64 = 10;
/// Worst-case delayed-ACK time added to the PTO when one segment is in
/// flight (RFC 8985 `WCDelAckT`).
const TLP_WC_DELACK_MS: u64 = 200;
/// SYN-ACK retransmissions in `SYN_RCVD` before reverting to `LISTEN`.
const MAX_SYN_RCVD_RETRIES: u8 = 5;
/// SYN retransmissions in `SYN_SENT` before giving up (Linux `tcp_syn_retries`).
const MAX_SYN_RETRIES: u8 = 6;
/// RFC 9293 §3.8.3 "R2": consecutive retransmission timeouts (or unanswered
/// zero-window probes) before the connection aborts. Timeouts restart on an
/// ACK of new data, probes on any acceptable ACK. No RST is sent: the peer
/// is presumed gone.
const MAX_RETRANSMITS: u8 = 10;
/// Default RFC 9293 §3.8.3 USER TIMEOUT: maximum time without *meaningful*
/// forward progress (at least one full segment acknowledged) while send work
/// is outstanding. Sub-segment trickles and zero-window persist do not
/// count as progress, which bounds slow-reader / "Sockstress" pinning; any
/// acknowledgment does when less than a segment was waiting for one (an
/// application may write less than a segment in that time).
const DEFAULT_USER_TIMEOUT_MS: u32 = 300_000;
/// Default keepalive (RFC 9293 §3.8.4) for fully idle connections.
const DEFAULT_KEEPALIVE_IDLE_MS: u32 = 600_000;
const DEFAULT_KEEPALIVE_INTVL_MS: u32 = 60_000;
const DEFAULT_KEEPALIVE_COUNT: u8 = 4;
/// Default FIN_WAIT_2 timeout (Linux `tcp_fin_timeout`): after our FIN is
/// acknowledged, the peer has this long to send its own FIN before the
/// connection is reset. Only the application reading received data restarts
/// it; the peer's data alone does not, so a trickling peer cannot pin a TCB
/// the host has already closed.
const DEFAULT_FIN_WAIT2_TIMEOUT_MS: u32 = 60_000;
/// Minimum spacing of responses to unacceptable / suspicious segments
/// (RFC 5961 §7 challenge ACKs, out-of-window dup ACKs, RSTs to stray
/// ACKs). Per connection, as Linux `tcp_invalid_ratelimit`; prevents ACK
/// storms and reflection at line rate.
const OOW_RATELIMIT_MS: u64 = 500;
/// RFC 7323 §5.5: `TS.Recent` older than 24 days is no longer trusted.
const PAWS_IDLE_MS: u64 = 24 * 24 * 60 * 60 * 1000;
/// Path-MTU black-hole detection (RFC 4821 spirit, Linux `tcp_mtu_probing`):
/// after this many consecutive RTOs of an over-sized segment, clamp the MSS.
const BLACKHOLE_RTO_STEP1: u8 = 3;
const BLACKHOLE_RTO_STEP2: u8 = 5;
const BLACKHOLE_MSS1: u16 = 1024;
const BLACKHOLE_MSS2: u16 = DEFAULT_PEER_MSS;
/// After a black-hole clamp, one segment at the next larger size probes the
/// path (RFC 4821 spirit): the first probe goes this long after the clamp, a
/// failed probe doubles the interval up to `PMTU_PROBE_MAX_MS`. A clamp
/// caused by a plain outage is therefore undone within seconds.
const PMTU_PROBE_MIN_MS: u32 = 10_000;
const PMTU_PROBE_MAX_MS: u32 = 600_000;

/// Window Scale shift count (RFC 7323 §2) we advertise, derived from the
/// receive-ring capacity: the minimal scale that lets us advertise the
/// whole ring (`buf >> shift` must fit the 16-bit window field).
const fn local_ws_shift(buf: usize) -> u8 {
    let mut shift = 0u8;
    while (buf >> shift) > u16::MAX as usize && shift < 14 {
        shift += 1;
    }
    shift
}

/// A timer deadline whose all-zero bit pattern means "disarmed" (so a
/// zero-filled `Tcb` is valid — see [`Tcb::init_in_place`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Deadline(u64);

impl Deadline {
    pub(crate) const OFF: Self = Self(0);
    #[inline]
    pub(crate) fn at(t: u64) -> Self {
        Self(t.saturating_add(1))
    }
    #[inline]
    pub(crate) fn get(self) -> Option<u64> {
        self.0.checked_sub(1)
    }
    #[inline]
    pub(crate) fn is_armed(self) -> bool {
        self.0 != 0
    }
    #[inline]
    pub(crate) fn due(self, now: u64) -> bool {
        matches!(self.get(), Some(d) if now >= d)
    }
}

/// An outbound datagram, lent by [`Tcb::extract_datagram_with`].
#[derive(Copy, Clone, Debug)]
pub struct Datagram<'a> {
    /// The IPv4 and TCP headers, right in front of the payload.
    pub headers: &'a [u8],
    /// The payload. The second slice is empty unless it wraps around the end
    /// of the send ring.
    pub payload: (&'a [u8], &'a [u8]),
    /// If not 0, the datagram is a large one, to be cut into segments with
    /// so many bytes of payload each (virtio-net's `gso_size`); the last one
    /// may have less. Each gets a copy of the headers with its own length,
    /// sequence number, IP ID (counting up from this one) and checksums. FIN
    /// and PSH are for the last one only. The TCP checksum field is as after
    /// [`Tcb::set_tx_csum_offload`], for the length of the whole datagram.
    pub segment_size: usize,
}

impl<'a> Datagram<'a> {
    /// One that goes out as it is.
    fn small(packet: &'a [u8]) -> Self {
        let tcp_words = packet.get(32).map_or(0, |b| usize::from(b >> 4));
        let (headers, payload) = packet
            .split_at_checked(20 + 4 * tcp_words)
            .unwrap_or((packet, &[]));
        Self {
            headers,
            payload: (payload, &[]),
            segment_size: 0,
        }
    }
}

/// Compact internal-state snapshot intended only for diagnostic logging.
/// Layout is C-compatible so it can be exposed to FFI consumers.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct DebugSnapshot {
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub snd_wnd: u32,
    pub rcv_nxt: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub rto_ms: u32,
    pub rto_deadline: u64,
    pub now_ms: u64,
    pub send_ring_len: u32,
    pub recv_ring_len: u32,
    pub oo_start: u32,
    pub oo_len: u32,
    pub tx_len: u32,
    pub pending_ack: bool,
    pub dup_ack_count: u8,
    pub state: u8,
}

/// Per-connection counters for observability and benchmarking (comparable
/// to Linux `TCP_INFO`). C-compatible; exposed through `tcp_get_stats`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TcbStats {
    /// Segments emitted (all kinds).
    pub segs_out: u64,
    /// Segments accepted for processing (passed the 4-tuple filter).
    pub segs_in: u64,
    /// Payload bytes transmitted, including retransmissions.
    pub bytes_sent: u64,
    /// Payload bytes retransmitted.
    pub bytes_retrans: u64,
    /// In-order payload bytes delivered into the receive ring.
    pub bytes_received: u64,
    /// Duplicate payload bytes received (already held).
    pub dup_bytes_received: u64,
    /// Data segments retransmitted (RACK, dup-ACK, RTO or TLP).
    pub segs_retrans: u64,
    /// ACKs carrying a D-SACK block (a spurious retransmission by us).
    pub dsacks_received: u64,
    /// Fast-recovery episodes entered.
    pub fast_recoveries: u32,
    /// Retransmission timeouts.
    pub rto_count: u32,
    /// Tail loss probes sent.
    pub tlp_count: u32,
    /// Out-of-order segments dropped because the range tracker was full.
    pub ooo_drops: u32,
    /// Responses suppressed by the out-of-window rate limiter.
    pub oow_suppressed: u32,
    pub srtt_ms: u32,
    pub rttvar_ms: u32,
    pub min_rtt_ms: u32,
    pub rto_ms: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    /// RFC 6675 bytes in flight.
    pub pipe: u32,
    /// Current maximum payload bytes per segment.
    pub mss: u32,
    pub snd_wnd: u32,
    pub rcv_wnd: u32,
    /// `congestion::CaState` discriminant.
    pub ca_state: u8,
    pub state: u8,
    pub _reserved: [u8; 2],
}

// The C header mirrors `TcbStats` byte for byte.
const _: () = assert!(core::mem::size_of::<TcbStats>() == 128);

/// Per-connection state.
///
/// `BUF` is the capacity of each of the send and receive rings (the largest
/// one, if they are allocated: see `Tcb::new_boxed`), `RTX` the most
/// segments in flight (the retransmission queue) and `TXQ` the most
/// packets staged for [`Tcb::extract_packet`] (the egress ring). The
/// defaults are sized for the default 1 MiB rings; a TCB with smaller rings
/// needs proportionally less of the other two, which
/// [`rtx_cap_for`](crate::rtx_cap_for) and [`tx_slots_for`](crate::tx_slots_for)
/// recommend: `Tcb<65536, { rtx_cap_for(65536) }, { tx_slots_for(65536) }>`.
pub struct Tcb<
    const BUF: usize = BUF_CAP,
    const RTX: usize = RTX_QUEUE_CAP,
    const TXQ: usize = TX_RING_CAP,
> {
    state: State,
    local: Endpoint,
    remote: Endpoint,

    // ---- Send sequence space (RFC 9293 §3.3.1). `snd_nxt` is the highest
    // sequence number sent + 1 and is never rewound: retransmissions are
    // driven from the retransmission queue.
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    /// Largest window the peer has ever advertised (RFC 5961 §5 MAX.SND.WND;
    /// also the sender-SWS reference, RFC 9293 §3.8.6.2.1).
    max_snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    iss: u32,
    /// Host-provided ISS from the config (restored on reset).
    cfg_iss: u32,
    /// `cfg_iss` has started an active open (see [`Tcb::connect`]).
    iss_used: bool,

    // ---- Receive sequence space.
    rcv_nxt: u32,
    rcv_wnd: u32,
    irs: u32,
    /// Right edge (`ack + window`) last advertised; never moves left.
    rcv_adv_edge: u32,
    /// ACK value of the last segment we sent (RFC 7323 `Last.ACK.sent`).
    last_ack_sent: u32,

    // ---- Negotiated options.
    mtu: u16,
    local_mss: u16,
    peer_mss: u16,
    /// Path-MTU cap on the MSS (lowered by `update_pmtu` / black-hole).
    pmtu_mss: u16,
    /// MSS cap in force before a black-hole clamp (0: no clamp to undo).
    pmtu_restore_mss: u16,
    /// MSS cap the in-flight probe segment was sized for.
    pmtu_probe_mss: u16,
    /// A probe segment `[pmtu_probe_start, pmtu_probe_end)` is in flight.
    pmtu_probe_inflight: bool,
    pmtu_probe_start: u32,
    pmtu_probe_end: u32,
    /// Earliest time (ms) the next probe may be sent.
    pmtu_probe_at: u64,
    /// Current probe interval (ms).
    pmtu_probe_backoff_ms: u32,
    ts_enabled: bool,
    ts_recent: u32,
    ts_recent_stamp: u64,
    /// Per-connection timestamp offset (RFC 7323 §5.4): TSval = clock + off.
    ts_offset: u32,
    /// Both sides offered Window Scale (RFC 7323 §2.2); scaling applies
    /// in both directions (possibly with a zero shift).
    ws_ok: bool,
    snd_wscale: u8,
    rcv_wscale: u8,
    sack_enabled: bool,
    ecn_enabled: bool,
    ce_observed: bool,
    send_cwr_pending: bool,

    // ---- Loss recovery.
    rtx: RtxQueue<RTX>,
    rack: Rack,
    rack_deadline: Deadline,
    tlp_deadline: Deadline,
    tlp_end_seq: Option<u32>,
    tlp_is_retrans: bool,
    /// Duplicate-ACK counter (RFC 6582 NewReno; RFC 6675 DupThresh fallback
    /// when a SACK connection receives block-less duplicate ACKs).
    dup_acks: u8,
    /// Without SACK, each duplicate ACK is assumed to have delivered one
    /// segment (RFC 6937 §3 / Linux "reno SACK"): bytes counted that way,
    /// subtracted from `pipe` until the cumulative ACK covers them.
    reno_sacked: u32,
    /// Segments reported duplicate by the D-SACKs believed so far (cf. Linux
    /// `dsack_dups`); never more than `stats.segs_retrans`.
    dsack_segs: u64,
    cc: Reno,
    /// Sender was cwnd-limited in the current round (gates cwnd growth).
    cwnd_limited: bool,
    cwnd_limited_seq: u32,
    /// Highest `pipe` observed this round (slow-start cwnd-limited test).
    pipe_hiwat: u32,
    /// Time of the last new-data transmission (idle restart, RFC 5681 §4.1).
    last_data_send_ms: u64,
    /// Time of the SYN / SYN-ACK transmission (handshake RTT sample).
    syn_xmit_ms: u64,
    syn_retransmitted: bool,
    /// Our SYN (or SYN-ACK) occupies sequence number ISS and is not yet
    /// acknowledged. Tracked explicitly: `SND.UNA == ISS` alone cannot tell,
    /// because SND.UNA returns to ISS after every 2^32 bytes sent.
    syn_unacked: bool,
    /// Sequence space acknowledged since ISS (SYN, data and FIN), like
    /// Linux's `bytes_acked`: an acceptable ACK never reaches below it.
    snd_acked: u64,

    // ---- Buffers.
    send_ring: Ring<BUF>,
    /// Bytes of `send_ring`'s free space lent out by `send_reserve` (0: no
    /// loan), and the connection (`conn_gen`) they were lent for.
    send_lent: usize,
    send_lent_conn: u32,
    /// Bumped for every new connection (`reset_connection_state`).
    conn_gen: u32,
    recv_ring: Ring<BUF>,
    /// Out-of-order ranges parked in `recv_ring`'s free space.
    ooo: OooList,
    /// The peer's FIN while it lies beyond `RCV.NXT`. RFC 9293 processes
    /// segments in SEG.SEQ order, so it takes effect only once `RCV.NXT`
    /// reaches it, and data processed ahead of it that covers its sequence
    /// number overrides it (see `input.rs`).
    ooo_fin: Option<HeldFin>,
    /// D-SACK block to report on the next ACK (RFC 2883).
    dsack: Option<(u32, u32)>,

    // ---- RTT / RTO (RFC 6298).
    now_ms: u64,
    init_rto_ms: u32,
    rto_ms: u32,
    srtt_ms: u32,
    rttvar_ms: u32,
    rtt_first_sample: bool,
    rto_deadline: Deadline,
    /// Consecutive timeouts (SYN or data) without an ACK of new data (R2;
    /// Linux `icsk_retransmits`): what black-hole detection counts too.
    rtx_count: u8,
    /// Consecutive window probes without any answer (Linux
    /// `icsk_probes_out`): persist probes, and timeouts into a zero window.
    probes_out: u8,

    // ---- Delayed ACK.
    pending_ack: bool,
    delayed_ack_count: u8,
    ack_deadline: Deadline,

    // ---- Persist / sender-SWS override timer.
    persist_deadline: Deadline,
    persist_backoff_ms: u32,

    // ---- Close.
    fin_sent: bool,
    fin_seq: u32,
    time_wait_deadline: Deadline,
    /// When `TIME_WAIT` was entered (bounds its restarts).
    time_wait_since_ms: u64,
    fin_wait2_timeout_ms: u32,
    fin_wait2_deadline: Deadline,
    /// The host half-closed with [`Tcb::shutdown_write`] and still reads:
    /// FIN_WAIT_2 is not timed until it calls [`Tcb::close`].
    half_closed: bool,
    error: Option<TcpError>,
    /// `(SEQ, ACK)` of the connection's final RST, owed while the egress
    /// ring was full: staged as soon as the host takes a packet out.
    owed_rst: Option<(u32, u32)>,

    // ---- Egress staging.
    tx_ring: TxRing<TXQ>,
    /// Host back-pressure (see [`Tcb::set_egress_paused`]).
    egress_paused: bool,
    /// Leave TCP checksums to the host (see [`Tcb::set_tx_csum_offload`]).
    tx_csum_offload: bool,
    /// The largest datagram the host can have cut into segments, or 0 (see
    /// [`Tcb::set_tx_segmentation_offload`]).
    tx_seg_max: u16,
    /// New data is due that makes a large datagram. It takes the place
    /// behind what is staged, so nothing else may until the host extracts
    /// it, but is only built then: its payload stays in the send ring.
    large_due: bool,
    ip_id: u16,

    // ---- Passive open.
    is_listener: bool,
    syn_rcvd_retries: u8,
    /// Half-opens pending beside the one in the slot (see `backlog.rs`),
    /// and how many of the records may be used.
    backlog: [backlog::HalfOpen; backlog::BACKLOG],
    backlog_limit: u8,

    // ---- Keepalive (RFC 9293 §3.8.4).
    keepalive_idle_ms: u32,
    keepalive_intvl_ms: u32,
    keepalive_count: u8,
    keepalive_probes: u8,
    keepalive_deadline: Deadline,

    // ---- USER TIMEOUT (RFC 9293 §3.8.3).
    user_timeout_ms: u32,
    user_timeout_deadline: Deadline,
    /// Bytes acknowledged since the USER TIMEOUT was last re-armed.
    ut_progress: u32,
    /// The application queued data since then.
    ut_wrote: bool,

    // ---- Abuse resistance.
    /// Time of the last rate-limited response (0 bit pattern = never).
    last_oow_ms: Deadline,

    // ---- Secrets.
    /// Current SYN-cookie key: installed by `set_cookie_secret`, or derived
    /// from the host secret. `cookie_secret_set` = a cookie key is available.
    cookie_secret: [u8; 16],
    cookie_secret_set: bool,
    /// The cookie key came from `set_cookie_secret` (not derived).
    cookie_secret_explicit: bool,
    /// A cookie SYN-ACK was sent under the current key.
    cookie_secret_used: bool,
    /// The key before the last rotation, kept while cookies issued under it
    /// can still be valid (until `prev_cookie_until_ms`).
    prev_cookie_secret: [u8; 16],
    prev_cookie_secret_set: bool,
    prev_cookie_until_ms: u64,
    /// The previous key was installed since the clock was last set: its
    /// lifetime has yet to start.
    prev_cookie_pending: bool,
    /// Cookie ACKs are taken until this time (0: never): two time buckets
    /// after a handshake last had to rely on its cookie (see
    /// [`Tcb::accept_cookies_until`]).
    cookie_until_ms: u64,
    secret: [u8; 16],
    secret_set: bool,

    stats: TcbStats,
}

#[inline]
pub(crate) fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
#[inline]
pub(crate) fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}
#[inline]
pub(crate) fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}
#[inline]
pub(crate) fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
/// `lo <= x < hi` in sequence space.
#[inline]
pub(crate) fn seq_in_range(x: u32, lo: u32, hi_exclusive: u32) -> bool {
    x.wrapping_sub(lo) < hi_exclusive.wrapping_sub(lo)
}

/// A FIN that arrived beyond `RCV.NXT`, with the first sequence number of
/// the segment that carried it (the FIN itself for a bare FIN), which is
/// its place in SEG.SEQ processing order.
#[derive(Clone, Copy, Debug)]
struct HeldFin {
    start: u32,
    seq: u32,
}

impl<const BUF: usize, const RTX: usize, const TXQ: usize> Tcb<BUF, RTX, TXQ> {
    /// Window-scale shift advertised for this ring capacity (compile-time).
    const WS: u8 = local_ws_shift(BUF);

    /// Construct a TCB in the `CLOSED` state.
    pub fn new(cfg: TcbConfig) -> Result<Self, TcpError> {
        let mut slot = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `slot` is exclusively owned, properly aligned storage for
        // one `Self`; `init_in_place` fully initialises it on success.
        unsafe {
            Self::init_in_place(slot.as_mut_ptr(), cfg)?;
            Ok(slot.assume_init())
        }
    }

    /// Initialise a TCB directly in caller-provided storage, without ever
    /// materialising a `Tcb` on the stack (a default `Tcb` is ~2.1 MiB, more
    /// than many thread stacks hold). This is what `tcp_init` uses.
    ///
    /// # Safety
    /// `p` must be valid for writes of `size_of::<Self>()` bytes and aligned
    /// to `align_of::<Self>()`. Any previous value is overwritten without
    /// being dropped.
    pub unsafe fn init_in_place(p: *mut Self, cfg: TcbConfig) -> Result<(), TcpError> {
        // SAFETY: passed on to the caller.
        unsafe { Self::init_with(p, cfg, BUF, BUF) }
    }

    /// Construct a TCB on the heap, without ever having it on the stack,
    /// with rings that hold `send` and `recv` bytes for now (powers of two
    /// up to `BUF`). Most connections never need more. For the others, see
    /// [`Tcb::resize_send`] and [`Tcb::grow_recv`]. The window scale is that
    /// of `BUF`, so the receive window can follow.
    #[cfg(feature = "heap-buffers")]
    pub fn new_boxed(
        cfg: TcbConfig,
        send: usize,
        recv: usize,
    ) -> Result<alloc::boxed::Box<Self>, TcpError> {
        let mut b = alloc::boxed::Box::<Self>::new_uninit();
        // SAFETY: storage for one `Self`, which `init_with` fully
        // initialises on success.
        unsafe {
            Self::init_with(b.as_mut_ptr(), cfg, send, recv)?;
            Ok(b.assume_init())
        }
    }

    /// [`Self::init_in_place`], with the initial capacities of the two rings
    /// where they are allocated.
    ///
    /// # Safety
    /// As [`Self::init_in_place`].
    #[cfg_attr(not(feature = "heap-buffers"), allow(unused_variables))]
    unsafe fn init_with(
        p: *mut Self,
        cfg: TcbConfig,
        send: usize,
        recv: usize,
    ) -> Result<(), TcpError> {
        // The queues are zero-filled below rather than built by their
        // `new`, so check their capacities here (at compile time).
        let () = RtxQueue::<RTX>::VALID;
        let () = TxRing::<TXQ>::VALID;
        if BUF == 0 || (BUF & (BUF - 1)) != 0 {
            return Err(TcpError::Overflow);
        }
        // SAFETY: the caller guarantees `p` is valid and aligned for one
        // `Self`. Zero-filling makes every field a valid value except the
        // ones written explicitly below: every other field is an integer,
        // bool, byte array, `Deadline` (zero = disarmed) or an all-integer
        // struct, and the `State`/`CaState` enums use 0 for their initial
        // variant. `Option` fields are written explicitly (their `None`
        // encoding is not guaranteed to be all-zero). Only then is a
        // reference created.
        unsafe {
            core::ptr::write_bytes(p, 0, 1);
            core::ptr::addr_of_mut!((*p).state).write(State::Closed);
            core::ptr::addr_of_mut!((*p).error).write(None);
            core::ptr::addr_of_mut!((*p).owed_rst).write(None);
            core::ptr::addr_of_mut!((*p).tlp_end_seq).write(None);
            core::ptr::addr_of_mut!((*p).ooo_fin).write(None);
            core::ptr::addr_of_mut!((*p).dsack).write(None);
            core::ptr::addr_of_mut!((*p).cc).write(Reno::new(congestion::INITIAL_WINDOW));
            #[cfg(feature = "heap-buffers")]
            {
                // Allocate both before writing either, so a failed second
                // allocation drops the first instead of leaking it.
                let send_ring = Ring::with_capacity(send)?;
                let recv_ring = Ring::with_capacity(recv)?;
                core::ptr::addr_of_mut!((*p).send_ring).write(send_ring);
                core::ptr::addr_of_mut!((*p).recv_ring).write(recv_ring);
            }
            (*p).setup(cfg);
        }
        Ok(())
    }

    /// Assign every field its post-construction value (ring storage is
    /// reused, only its indices are reset).
    fn setup(&mut self, cfg: TcbConfig) {
        self.local = cfg.local;
        self.remote = cfg.remote;
        self.cfg_iss = cfg.iss;
        self.iss_used = false;
        self.iss = cfg.iss;
        self.init_rto_ms = cfg.initial_rto_ms.clamp(RTO_MIN_MS, RTO_MAX_MS);
        self.mtu = MAX_MTU;
        self.local_mss = MAX_MTU - HDR_LEN;
        self.is_listener = false;
        self.cookie_secret = [0; 16];
        self.cookie_secret_set = false;
        self.cookie_secret_explicit = false;
        self.cookie_secret_used = false;
        self.prev_cookie_secret = [0; 16];
        self.prev_cookie_secret_set = false;
        self.prev_cookie_until_ms = 0;
        self.prev_cookie_pending = false;
        self.cookie_until_ms = 0;
        self.secret = [0; 16];
        self.secret_set = false;
        self.now_ms = 0;
        self.egress_paused = false;
        self.tx_csum_offload = false;
        self.tx_seg_max = 0;
        self.send_lent = 0;
        self.send_lent_conn = 0;
        self.conn_gen = 0;
        self.keepalive_idle_ms = DEFAULT_KEEPALIVE_IDLE_MS;
        self.keepalive_intvl_ms = DEFAULT_KEEPALIVE_INTVL_MS;
        self.keepalive_count = DEFAULT_KEEPALIVE_COUNT;
        self.user_timeout_ms = DEFAULT_USER_TIMEOUT_MS;
        self.fin_wait2_timeout_ms = DEFAULT_FIN_WAIT2_TIMEOUT_MS;
        self.backlog_clear();
        self.backlog_limit = backlog::BACKLOG as u8;
        // Not per connection: what is staged may be for other peers (a
        // listener's cookie SYN-ACKs and RSTs), and the limit on replies to
        // stray segments must survive listener transitions.
        self.tx_ring.clear();
        self.last_oow_ms = Deadline::OFF;
        self.reset_connection_state();
        self.state = State::Closed;
    }

    /// Re-point an existing TCB at a new 5-tuple / ISS and reset it to the
    /// post-`new` `CLOSED` shape **in place**, reusing the ring storage — no
    /// allocation and no multi-MiB copy. Lets a pool recycle TCBs.
    pub fn reinit(&mut self, cfg: TcbConfig) {
        self.setup(cfg);
    }

    /// Start this connection's IP ID counter from its ISS (keyed per 4-tuple
    /// on passive opens, drawn by the host from a CSPRNG on active ones):
    /// each connection numbers only its own packets, as Linux's per-socket
    /// `inet_id`, never sharing a counter across peers.
    pub(super) fn seed_ip_id(&mut self) {
        self.ip_id = (self.iss >> 16) as u16 ^ self.iss as u16;
    }

    /// Reset all per-connection state, keeping the endpoints, knobs and
    /// secrets. Used by `connect`, `listen` and the passive-open paths.
    fn reset_connection_state(&mut self) {
        self.conn_gen = self.conn_gen.wrapping_add(1);
        self.iss = self.cfg_iss;
        self.seed_ip_id();
        self.snd_una = self.iss;
        self.snd_nxt = self.iss;
        self.snd_wnd = 0;
        self.max_snd_wnd = 0;
        self.snd_wl1 = 0;
        self.snd_wl2 = 0;
        self.rcv_nxt = 0;
        self.rcv_wnd = self.recv_ring.capacity() as u32;
        self.irs = 0;
        self.rcv_adv_edge = 0;
        self.last_ack_sent = 0;
        self.local_mss = self.mtu.saturating_sub(HDR_LEN);
        self.peer_mss = DEFAULT_PEER_MSS;
        self.pmtu_mss = self.local_mss;
        self.pmtu_restore_mss = 0;
        self.pmtu_probe_mss = 0;
        self.pmtu_probe_inflight = false;
        self.pmtu_probe_start = 0;
        self.pmtu_probe_end = 0;
        self.pmtu_probe_at = 0;
        self.pmtu_probe_backoff_ms = 0;
        self.ts_enabled = false;
        self.ts_recent = 0;
        self.ts_recent_stamp = 0;
        self.ts_offset = 0;
        self.ws_ok = false;
        self.snd_wscale = 0;
        self.rcv_wscale = 0;
        self.sack_enabled = false;
        self.ecn_enabled = false;
        self.ce_observed = false;
        self.send_cwr_pending = false;
        self.rtx.clear();
        self.rack = Rack::new();
        self.rack_deadline = Deadline::OFF;
        self.tlp_deadline = Deadline::OFF;
        self.tlp_end_seq = None;
        self.tlp_is_retrans = false;
        self.dup_acks = 0;
        self.reno_sacked = 0;
        self.dsack_segs = 0;
        self.cc = Reno::new(congestion::initial_window(u32::from(self.local_mss)));
        self.cwnd_limited = false;
        self.cwnd_limited_seq = self.iss;
        self.pipe_hiwat = 0;
        self.last_data_send_ms = self.now_ms;
        self.syn_xmit_ms = 0;
        self.syn_retransmitted = false;
        self.syn_unacked = false;
        self.snd_acked = 0;
        self.send_ring.clear();
        self.recv_ring.clear();
        self.ooo.clear();
        self.ooo_fin = None;
        self.dsack = None;
        self.rto_ms = self.init_rto_ms;
        self.srtt_ms = 0;
        self.rttvar_ms = 0;
        self.rtt_first_sample = false;
        self.rto_deadline = Deadline::OFF;
        self.rtx_count = 0;
        self.probes_out = 0;
        self.pending_ack = false;
        self.delayed_ack_count = 0;
        self.ack_deadline = Deadline::OFF;
        self.persist_deadline = Deadline::OFF;
        self.persist_backoff_ms = 0;
        self.fin_sent = false;
        self.fin_seq = 0;
        self.time_wait_deadline = Deadline::OFF;
        self.time_wait_since_ms = 0;
        self.fin_wait2_deadline = Deadline::OFF;
        self.half_closed = false;
        self.error = None;
        self.owed_rst = None;
        self.large_due = false;
        self.syn_rcvd_retries = 0;
        self.keepalive_probes = 0;
        self.keepalive_deadline = Deadline::OFF;
        self.user_timeout_deadline = Deadline::OFF;
        self.ut_progress = 0;
        self.ut_wrote = false;
        self.stats = TcbStats::default();
    }

    /// Revert from a half-open passive state back to `LISTEN` (or `CLOSED`
    /// if this TCB was never a listener).
    fn reset_to_listen_or_closed(&mut self) {
        let return_to_listen = self.is_listener;
        self.reset_connection_state();
        self.remote = Endpoint {
            ip: [0u8; 4],
            port: 0,
        };
        self.state = if return_to_listen {
            State::Listen
        } else {
            State::Closed
        };
    }

    // ---------------------------------------------------------------------
    // Introspection
    // ---------------------------------------------------------------------

    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    /// Compact debug snapshot (diagnostic only).
    pub fn debug_snapshot(&self) -> DebugSnapshot {
        DebugSnapshot {
            snd_una: self.snd_una,
            snd_nxt: self.snd_nxt,
            snd_wnd: self.snd_wnd,
            rcv_nxt: self.rcv_nxt,
            cwnd: self.cc.cwnd,
            ssthresh: self.cc.ssthresh,
            rto_ms: self.rto_ms,
            rto_deadline: self.rto_deadline.get().unwrap_or(u64::MAX),
            now_ms: self.now_ms,
            send_ring_len: self.send_ring.len() as u32,
            recv_ring_len: self.recv_ring.len() as u32,
            oo_start: self.ooo.first_start().unwrap_or(0),
            oo_len: self.ooo.held_bytes(),
            tx_len: self.tx_ring.peek_head_len().unwrap_or(0) as u32,
            pending_ack: self.pending_ack,
            dup_ack_count: self.dup_acks,
            state: self.state as u8,
        }
    }

    /// Per-connection counters (see [`TcbStats`]).
    pub fn stats(&self) -> TcbStats {
        let mut s = self.stats;
        s.srtt_ms = self.srtt_ms;
        s.rttvar_ms = self.rttvar_ms;
        s.min_rtt_ms = self.rack.min_rtt.get().unwrap_or(0);
        s.rto_ms = self.rto_ms;
        s.cwnd = self.cc.cwnd;
        s.ssthresh = self.cc.ssthresh;
        s.pipe = self.pipe();
        s.mss = self.mss_payload();
        s.snd_wnd = self.snd_wnd;
        s.rcv_wnd = self.rcv_wnd;
        s.ca_state = self.cc.state() as u8;
        s.state = self.state as u8;
        s
    }

    /// Internal consistency checks for tests and fuzz targets (`std` only).
    #[cfg(any(test, feature = "std"))]
    pub fn debug_validate_invariants(&self) -> Result<(), &'static str> {
        if seq_lt(self.snd_nxt, self.snd_una) {
            return Err("snd_nxt is behind snd_una");
        }
        if self.syn_unacked && (self.snd_una != self.iss || self.snd_nxt == self.iss) {
            return Err("SYN marked unacknowledged but SND.UNA/SND.NXT disagree");
        }
        let syn_phantom = u32::from(self.syn_outstanding());
        let data_una = self.snd_una.wrapping_add(syn_phantom);
        if self.state.is_synchronized() {
            self.rtx.debug_valid(data_una, self.snd_nxt)?;
            let covered = self.snd_nxt.wrapping_sub(data_una);
            if !self.rtx.is_empty() || covered != 0 {
                let first = self.rtx.get(0).map(|s| s.start);
                if first != Some(data_una) {
                    return Err("rtx queue does not start at SND.UNA");
                }
            }
            let fin = u32::from(self.fin_sent && seq_lt(self.snd_una, self.snd_nxt));
            let data_out = covered.saturating_sub(fin);
            if data_out as usize > self.send_ring.len() {
                return Err("outstanding data exceeds buffered data");
            }
        }
        if self.fin_sent {
            if self.fin_seq.wrapping_add(1) != self.snd_nxt {
                return Err("FIN is not the last sequence number sent");
            }
            if !matches!(
                self.state,
                State::FinWait1
                    | State::FinWait2
                    | State::Closing
                    | State::TimeWait
                    | State::LastAck
                    | State::Closed
            ) {
                return Err("fin_sent set in non-closing state");
            }
            if matches!(self.state, State::FinWait2 | State::TimeWait)
                && seq_le(self.snd_una, self.fin_seq)
            {
                return Err("state requires our FIN to be ACKed");
            }
        }
        if self.rto_deadline.is_armed() && self.snd_una == self.snd_nxt {
            return Err("RTO armed with no outstanding sequence space");
        }
        if !self.ooo.debug_valid(self.rcv_nxt) {
            return Err("out-of-order ranges invalid");
        }
        if let Some(e) = self.ooo_last_end() {
            if e.wrapping_sub(self.rcv_nxt) as usize > self.recv_ring.free() {
                return Err("out-of-order data beyond the receive buffer");
            }
        }
        if let Some(h) = self.ooo_fin {
            if !self.state.can_recv() || !seq_gt(h.seq, self.rcv_nxt) {
                return Err("stale out-of-order FIN");
            }
            if seq_gt(h.start, h.seq) {
                return Err("out-of-order FIN precedes its own segment");
            }
        }
        if let Some(n) = self.tx_ring.peek_head_len() {
            if n > crate::MAX_PACKET {
                return Err("staged packet exceeds MAX_PACKET");
            }
        }
        Ok(())
    }

    /// Liveness oracle: outstanding work implies a timer that will act on
    /// it. Call at rest (egress drained, after a `tick`).
    #[cfg(any(test, feature = "std"))]
    pub fn debug_check_liveness(&self) -> Result<(), &'static str> {
        if self.tx_ring.peek_head_len().is_some() || self.large_due || self.state == State::Closed {
            return Ok(());
        }
        if self.snd_una != self.snd_nxt
            && !self.rto_deadline.is_armed()
            && !self.tlp_deadline.is_armed()
            && !self.rack_deadline.is_armed()
        {
            return Err("liveness: outstanding data with no retransmit timer");
        }
        if self.state.can_send()
            && self.unsent_bytes() > 0
            && self.snd_una == self.snd_nxt
            && !self.persist_deadline.is_armed()
        {
            return Err("liveness: data queued with nothing in flight and no persist timer");
        }
        Ok(())
    }

    /// Segments in flight (records in the retransmission queue).
    #[cfg(test)]
    pub(crate) fn rtx_len(&self) -> usize {
        self.rtx.len()
    }

    /// Absolute host time (ms) at which [`Self::tick`] next has timer work,
    /// or `None` when nothing is armed. Event-driven hosts sleep until the
    /// earlier of this and the next inbound packet, then call `tick()`.
    /// Only timers `tick()` will act on are reported, so after a `tick()`
    /// at `now` the result is always later than `now` (no busy-looping).
    ///
    /// Not timer-driven (call `tick()` yourself): transmitting data queued
    /// by [`Self::send`], resuming output after a full egress ring was
    /// drained, and resuming after [`Self::set_egress_paused`] (output owed
    /// while paused — an ACK, a keepalive probe — is not reported here).
    pub fn next_deadline(&self) -> Option<u64> {
        // ACKs and keepalives wait for egress room: while it is paused or
        // the ring is full (the host drains, then ticks), they are not a
        // reason to wake.
        let blocked = self.egress_full();
        let ack = if self.pending_ack && !blocked {
            self.ack_deadline
        } else {
            Deadline::OFF
        };
        let keepalive = if blocked {
            Deadline::OFF
        } else {
            self.keepalive_deadline
        };
        let fin2 = if self.state == State::FinWait2 {
            self.fin_wait2_deadline
        } else {
            Deadline::OFF
        };
        [
            self.time_wait_deadline,
            fin2,
            self.rto_deadline,
            self.tlp_deadline,
            self.rack_deadline,
            self.persist_deadline,
            ack,
            keepalive,
            self.user_timeout_deadline,
        ]
        .into_iter()
        .filter_map(Deadline::get)
        .chain(self.backlog_deadline())
        .min()
    }

    /// Earliest output-producing armed deadline (excludes TIME_WAIT expiry).
    #[cfg(any(test, feature = "std"))]
    pub fn debug_next_deadline(&self) -> Option<u64> {
        [
            self.rto_deadline,
            self.tlp_deadline,
            self.rack_deadline,
            self.persist_deadline,
            self.ack_deadline,
            self.keepalive_deadline,
            self.fin_wait2_deadline,
        ]
        .into_iter()
        .filter_map(Deadline::get)
        .min()
    }

    // ---------------------------------------------------------------------
    // Configuration
    // ---------------------------------------------------------------------

    /// Update the host clock. Called before every tick / packet operation.
    #[inline]
    pub fn set_now(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// Host back-pressure on the egress path (like Linux TCP Small Queues):
    /// while paused the TCB stages no data, FIN, retransmission, pure ACK or
    /// probe, so each segment — and its ACK, window, timestamp, RTT sample
    /// and loss timers — is built when the host can actually send it rather
    /// than aging in the egress ring. SYN, SYN-ACK and RST are exempt.
    ///
    /// Packets staged before the pause stay extractable: drain them first.
    /// Timers keep running — RTO (and R2), USER TIMEOUT, FIN_WAIT_2 and
    /// TIME_WAIT still expire — but output they owe waits: an ACK or
    /// keepalive probe goes out on the first `tick()` after resuming, the
    /// persist timer retries one RTO later, and a tail-loss probe waits
    /// until one PTO after the resume (the peer only then starts draining
    /// what queued up). Resume after [`Self::set_now`], then `tick()`.
    #[inline]
    pub fn set_egress_paused(&mut self, paused: bool) {
        if self.egress_paused && !paused && self.tlp_deadline.is_armed() {
            self.maybe_arm_tlp();
        }
        self.egress_paused = paused;
        self.large_due &= !paused; // not built yet, so it waits as well
    }

    /// TCP checksum offload: segments staged from now on carry only the
    /// pseudo-header sum in the TCP checksum field (Linux's
    /// CHECKSUM_PARTIAL) instead of the full checksum, saving a pass over
    /// every payload byte. The host must complete it before a peer that
    /// verifies sees the segment (sum the TCP header and payload, this field
    /// included, and store the complement: what a NIC with checksum offload
    /// does), or hand the segment to a receiver that accepts partial
    /// checksums, such as a virtio-net driver told
    /// `VIRTIO_NET_HDR_F_NEEDS_CSUM`. IPv4 header checksums stay complete.
    /// Off by default and after [`Self::reinit`].
    #[inline]
    pub fn set_tx_csum_offload(&mut self, on: bool) {
        self.tx_csum_offload = on;
    }

    /// TCP segmentation offload: the host can have a datagram of up to `max`
    /// bytes (65,535 at most, headers included) cut into segments, by a NIC
    /// (TSO) or a virtio-net peer (`VIRTIO_NET_HDR_GSO_TCPV4`). New data for
    /// two segments or more then makes one large datagram, which only
    /// [`Self::extract_datagram_with`] returns. It is built when the host
    /// extracts it, from the send ring, which saves most of the work per
    /// segment and a copy. What the peer gets is the same as without this,
    /// apart from PSH: it is set on the last segment only. Retransmissions
    /// are never combined. Off (0) by default and after [`Self::reinit`].
    pub fn set_tx_segmentation_offload(&mut self, max: usize) {
        self.tx_seg_max = u16::try_from(max).unwrap_or(u16::MAX);
    }

    /// Reconfigure (or disable, `idle_ms == 0`) keepalive (RFC 9293 §3.8.4).
    /// On by default. As in Linux it probes a fully idle connection in any
    /// synchronized state but `TIME_WAIT`: `ESTABLISHED`, and the half-closed
    /// `CLOSE_WAIT` and `FIN_WAIT_2`, since a peer can vanish after a half
    /// close. While data or our FIN is in flight or queued, the
    /// retransmission, persist and USER TIMEOUT timers own liveness instead.
    pub fn set_keepalive(&mut self, idle_ms: u32, intvl_ms: u32, count: u8) {
        self.keepalive_idle_ms = idle_ms;
        self.keepalive_intvl_ms = intvl_ms.max(1);
        self.keepalive_count = count;
        self.keepalive_probes = 0;
        self.keepalive_deadline = if idle_ms == 0 || !self.keepalive_applies() {
            Deadline::OFF
        } else {
            Deadline::at(self.now_ms.saturating_add(u64::from(idle_ms)))
        };
    }

    /// Set the RFC 9293 §3.8.3 USER TIMEOUT (`0` disables): the connection
    /// aborts after this long without a full segment's worth of data being
    /// acknowledged while send work is outstanding. Zero-window persist and
    /// sub-MSS trickles do not count as progress; any acknowledgment does
    /// when less than a segment was waiting for one and the application has
    /// written since.
    pub fn set_user_timeout(&mut self, ms: u32) {
        self.user_timeout_ms = ms;
        self.ut_progress = 0;
        self.user_timeout_deadline = if ms == 0 || !self.has_send_work() {
            Deadline::OFF
        } else {
            Deadline::at(self.now_ms.saturating_add(u64::from(ms)))
        };
    }

    /// Set the FIN_WAIT_2 timeout (`0` disables). Once our FIN is ACKed, the
    /// peer must send its FIN within this long; otherwise the connection is
    /// reset. The application reading received data restarts the timeout
    /// (the host still wants the peer's half); the peer's data alone does not.
    pub fn set_fin_wait2_timeout(&mut self, ms: u32) {
        self.fin_wait2_timeout_ms = ms;
        self.fin_wait2_deadline = if ms != 0 && self.state == State::FinWait2 && !self.half_closed {
            Deadline::at(self.now_ms.saturating_add(u64::from(ms)))
        } else {
            Deadline::OFF
        };
    }

    /// Set the IPv4 MTU of the path toward the peer (clamped to
    /// [`MIN_MTU`]..=[`MAX_MTU`]). Determines the MSS we advertise and the
    /// largest datagram we emit; e.g. 1420 behind a default WireGuard
    /// interface. Only allowed before the handshake (`CLOSED` / `LISTEN`).
    pub fn set_mtu(&mut self, mtu: u16) -> Result<(), TcpError> {
        if !matches!(self.state, State::Closed | State::Listen) {
            return Err(TcpError::InvalidState);
        }
        self.mtu = mtu.clamp(MIN_MTU, MAX_MTU);
        self.local_mss = self.mtu - HDR_LEN;
        self.pmtu_mss = self.local_mss;
        self.cc = Reno::new(congestion::initial_window(u32::from(self.local_mss)));
        Ok(())
    }

    /// Report a smaller path MTU the host knows of. Lowers the segment size
    /// and retransmits in-flight segments that no longer fit (they were
    /// most likely dropped). Like a route's learned PMTU (Linux
    /// `ip_rt_mtu_expires`), a reduction holds for 10 minutes; then one
    /// segment probes the size before it (the black-hole probe machinery),
    /// so a path that grew back, or a forged report, does not cap the
    /// segment size for good. Reporting the size in use again renews it; a
    /// larger one is ignored. A link MTU that never changes belongs in
    /// [`Tcb::set_mtu`]. For an ICMP "fragmentation needed" use
    /// [`Tcb::update_pmtu_icmp`], which also checks what the ICMP quotes.
    pub fn update_pmtu(&mut self, mtu: u16) {
        let mss = mtu.clamp(MIN_MTU, MAX_MTU) - HDR_LEN;
        if mss > self.pmtu_mss {
            return;
        }
        let expires = self.now_ms.saturating_add(u64::from(PMTU_PROBE_MAX_MS));
        if mss == self.pmtu_mss {
            if self.pmtu_restore_mss != 0 {
                self.pmtu_probe_backoff_ms = PMTU_PROBE_MAX_MS;
                self.pmtu_probe_at = expires;
            }
            return;
        }
        self.pmtu_restore_mss = self.pmtu_restore_mss.max(self.pmtu_mss);
        self.pmtu_mss = mss;
        self.pmtu_probe_inflight = false;
        self.pmtu_probe_backoff_ms = PMTU_PROBE_MAX_MS;
        self.pmtu_probe_at = expires;
        if self.state.is_synchronized() {
            let limit = self.mss_payload();
            for i in 0..self.rtx.len() {
                if let Some(s) = self.rtx.get(i).copied() {
                    if s.payload_len() > limit {
                        self.rtx.mark_lost(i);
                    }
                }
            }
            let _ = self.maybe_send_data();
        }
    }

    /// [`Self::update_pmtu`] for an ICMP "fragmentation needed": taken only
    /// if the sequence number the ICMP quotes from our segment lies in
    /// `[SND.UNA, SND.NXT]` (Linux `tcp_v4_err`, RFC 5927 §4.1), so an
    /// off-path forger who knows the 4-tuple must also hit the flight.
    /// `NotForUs` otherwise, or before the handshake started.
    pub fn update_pmtu_icmp(&mut self, mtu: u16, quoted_seq: u32) -> Result<(), TcpError> {
        let in_flight =
            quoted_seq.wrapping_sub(self.snd_una) <= self.snd_nxt.wrapping_sub(self.snd_una);
        if matches!(self.state, State::Closed | State::Listen) || !in_flight {
            return Err(TcpError::NotForUs);
        }
        self.update_pmtu(mtu);
        Ok(())
    }

    /// The peer this TCB is connected (or connecting) to: the client whose
    /// SYN or cookie ACK a listener took, or the configured remote of an
    /// active open. `None` in `LISTEN` (and on a TCB that never had one),
    /// so a host can build the 4-tuple demultiplexing it owns without
    /// parsing packets itself.
    pub fn remote(&self) -> Option<Endpoint> {
        (self.state != State::Listen && self.remote.port != 0).then_some(self.remote)
    }

    /// Install a 128-bit host secret (from a CSPRNG). Keys the per-connection
    /// timestamp offset (so TSval does not reveal the host clock, RFC 7323
    /// §5.4) and per-SYN ISNs on listeners (RFC 6528). Unless
    /// [`Tcb::set_cookie_secret`] installed an explicit cookie key, it also
    /// derives the SYN-cookie key a listener falls back to while its
    /// half-open slot is busy. [`Tcb::listen`] requires this (or a cookie
    /// secret).
    pub fn set_secret(&mut self, secret: &[u8; 16]) {
        self.secret = *secret;
        self.secret_set = true;
        if !self.cookie_secret_explicit {
            self.install_cookie_key(cookie::derive_cookie_key(secret), false);
        }
    }

    /// Install (or rotate to) an explicit 128-bit SYN-cookie key (RFC 4987),
    /// from a CSPRNG. A listener holds up to nine half-opens statefully and
    /// answers further SYNs with cookies. Cookies
    /// issued under the previous key stay valid for their normal 64–128 s
    /// lifetime, so rotating no more often than every ~2 minutes never breaks
    /// a handshake in progress. A listener set up within 128 s of a rotation
    /// takes those cookies too if given the previous key first, then the
    /// current one. Also used as the host secret if
    /// [`Tcb::set_secret`] was not called.
    pub fn set_cookie_secret(&mut self, secret: &[u8; 16]) {
        self.install_cookie_key(*secret, true);
        self.cookie_secret_explicit = true;
    }

    /// Make `key` the current cookie key. The old one keeps validating for
    /// the lifetime of the cookies issued under it (two time buckets from
    /// now).
    fn install_cookie_key(&mut self, key: [u8; 16], explicit: bool) {
        // A key of the same kind replaces one that may have issued cookies
        // on another listener (the host gives a new listener the previous
        // key, then the current one). Only a derived key that an explicit
        // one replaces before any cookie went out under it is forgotten
        // (the usual setup order, `set_secret` then `set_cookie_secret`).
        let rotation = self.cookie_secret_used || self.cookie_secret_explicit == explicit;
        if self.cookie_secret_set && self.cookie_secret != key && rotation {
            self.prev_cookie_secret = self.cookie_secret;
            self.prev_cookie_secret_set = true;
            // The setters take no clock (a new or idle listener's `now_ms`
            // is zero or stale): the old key's lifetime starts at the next
            // call that brings one (see `settle_cookie_rotation`).
            self.prev_cookie_pending = true;
        }
        if self.cookie_secret != key {
            self.cookie_secret_used = false;
        }
        self.cookie_secret = key;
        self.cookie_secret_set = true;
    }

    /// A handshake now depends on its cookie (a SYN was answered
    /// statelessly, or a half-open that can complete by cookie lost its
    /// place): cookie ACKs are taken for the lifetime of a cookie from now.
    pub(super) fn note_cookie_pressure(&mut self) {
        let until = self
            .now_ms
            .saturating_add(2 * cookie::COOKIE_TIME_BUCKET_MS);
        self.cookie_until_ms = self.cookie_until_ms.max(until);
    }

    /// Until when (on the host clock, ms) this listener takes SYN-cookie
    /// ACKs; 0 if it never has reason to. A listener takes them only for
    /// 128 s after a handshake had to rely on its cookie (the backlog was
    /// full, or a pending handshake lost its place), as Linux does only
    /// shortly after its SYN queue overflowed. Otherwise an ACK that
    /// carries a valid cookie, such as a delayed or replayed third ACK of a
    /// connection since closed, is answered as a stray ACK: every SYN-ACK
    /// is a cookie, so without this a copy of any handshake's third ACK
    /// re-created the connection and delivered its payload again.
    ///
    /// [`Tcb::adopt_half_opens`] carries the time to the next listener. A
    /// host that runs several listeners on one port at once passes it
    /// between them with [`Tcb::accept_cookies_until`].
    pub fn cookies_accepted_until(&self) -> u64 {
        self.cookie_until_ms
    }

    /// Take SYN-cookie ACKs until at least `until_ms` (see
    /// [`Tcb::cookies_accepted_until`]): for a listener that shares its
    /// port, and its cookie key, with one that issued cookies.
    pub fn accept_cookies_until(&mut self, until_ms: u64) {
        self.cookie_until_ms = self.cookie_until_ms.max(until_ms);
    }

    /// Start the previous cookie key's lifetime (two time buckets) from
    /// the current clock, on the first clocked call after a rotation.
    #[cold]
    #[inline(never)]
    pub(super) fn settle_cookie_rotation(&mut self) {
        self.prev_cookie_pending = false;
        self.prev_cookie_until_ms = self
            .now_ms
            .saturating_add(2 * cookie::COOKIE_TIME_BUCKET_MS);
    }

    // ---------------------------------------------------------------------
    // Connection control
    // ---------------------------------------------------------------------

    /// Active open: `CLOSED` → `SYN_SENT`. The SYN offers MSS, Window Scale,
    /// Timestamps, SACK-permitted and ECN (RFC 3168 §6.1.1). The configured
    /// `iss` starts the TCB's first connection; one opened later without
    /// [`Tcb::reinit`] draws a fresh ISS keyed by the host secret, and
    /// returns `InvalidState` if none is installed (as it does unless the
    /// TCB is `CLOSED`): then `reinit` it with a new CSPRNG `iss`.
    pub fn connect(&mut self) -> Result<(), TcpError> {
        if self.state != State::Closed {
            return Err(TcpError::InvalidState);
        }
        self.is_listener = false;
        self.backlog_clear();
        // The configured ISS serves one connection: a TCB connected again
        // without `reinit` draws a fresh one from the host secret
        // (RFC 6528), so the new connection neither repeats a sequence
        // space its peer may still hold segments of nor starts from a
        // number seen on the wire. Without a secret there is nothing
        // unpredictable to draw from: the host must `reinit` with a new
        // ISS.
        if self.iss_used {
            self.cfg_iss = self.next_active_iss().ok_or(TcpError::InvalidState)?;
        }
        self.iss_used = true;
        self.reset_connection_state();
        self.ts_offset = self.ts_offset_for(self.remote);
        self.state = State::SynSent;
        self.syn_xmit_ms = self.now_ms;
        // With the egress ring full the SYN is not staged; the timer below
        // sends it (as a retransmission) once the host has drained.
        let _ = self.emit_syn()?;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.syn_unacked = true;
        self.arm_rto();
        Ok(())
    }

    /// Passive open: `CLOSED` → `LISTEN` (also allowed from `LISTEN` and
    /// `TIME_WAIT`). The remote endpoint is wildcarded until a SYN arrives.
    ///
    /// Requires a secret ([`Tcb::set_secret`] or [`Tcb::set_cookie_secret`]);
    /// returns `InvalidState` otherwise. Without one, every connection the
    /// listener accepts would get the same ISN and a TSval equal to the host
    /// clock.
    ///
    /// The listener holds up to nine half-opens statefully (one in its own
    /// state, the slot, and [`Tcb::set_listen_backlog`] records beside it),
    /// keeping every option each client offers, and becomes the connection
    /// of whichever completes first; the host then sets up its next
    /// listener and moves the rest to it with [`Tcb::adopt_half_opens`].
    /// Once they are taken, a new SYN recycles a half-open whose SYN-ACK
    /// already needed a retransmission and is otherwise answered with a
    /// SYN cookie (no state); a valid cookie ACK takes the slot, so spoofed
    /// SYNs cannot lock the listener. A half-open that loses its place is
    /// not lost if a cookie can carry what its client offered: its SYN-ACK
    /// is a cookie too, and its ACK completes at the next listener
    /// (otherwise, window scaling, SACK or ECN without timestamps, its ACK
    /// is reset).
    pub fn listen(&mut self) -> Result<(), TcpError> {
        match self.state {
            State::Closed | State::Listen | State::TimeWait => {}
            _ => return Err(TcpError::InvalidState),
        }
        if !self.secret_set && !self.cookie_secret_set {
            return Err(TcpError::InvalidState);
        }
        if self.prev_cookie_pending {
            self.settle_cookie_rotation();
        }
        self.remote = Endpoint {
            ip: [0u8; 4],
            port: 0,
        };
        self.is_listener = true;
        self.backlog_clear();
        self.reset_connection_state();
        self.state = State::Listen;
        Ok(())
    }

    /// Queue application data. Returns bytes accepted (`WouldBlock` if the
    /// send ring is full, or lent out by [`Self::send_reserve`]). Bytes are
    /// transmitted on the next `tick` / inbound ACK.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, TcpError> {
        if !self.state.can_send() {
            return Err(TcpError::InvalidState);
        }
        if self.send_lent != 0 {
            return Err(TcpError::WouldBlock);
        }
        let written = self.send_ring.write(data);
        if written == 0 && !data.is_empty() {
            return Err(TcpError::WouldBlock);
        }
        self.ut_wrote |= written > 0;
        Ok(written)
    }

    /// Lend the send ring's free space to the host to fill in place, for
    /// example as the buffers of an asynchronous socket receive, instead of
    /// copying the data in through [`Self::send`]. Returns up to `max` bytes
    /// as two slices; the second is empty unless the space wraps the end of
    /// the ring. Fill a prefix (the first slice first), then call
    /// [`Self::send_commit`].
    ///
    /// Write the slices while you hold them: they borrow the TCB. Until the
    /// commit the loan stays out across other calls, whatever happens to
    /// the connection meanwhile: the TCB neither reads nor writes the lent
    /// bytes, and `send` returns `WouldBlock` (`poll` drops `WRITABLE`), so
    /// what was written stays as written. Do not keep raw pointers into them
    /// to write after another call, though: every call takes `&mut self`,
    /// which Rust's aliasing rules let assume nothing else writes the TCB,
    /// rings included, so such a write is undefined behavior even though
    /// the TCB never looks. Commit, with 0 if need be, before `reinit` or
    /// dropping the TCB. One loan at a time: `InvalidState` while one is out or when the connection cannot
    /// send, `WouldBlock` when the ring is full or `max` is 0. (Rust API
    /// only.)
    pub fn send_reserve(&mut self, max: usize) -> Result<(&mut [u8], &mut [u8]), TcpError> {
        if self.send_lent != 0 || !self.state.can_send() {
            return Err(TcpError::InvalidState);
        }
        let (a, b) = self.send_ring.free_regions(max);
        let n = a.len() + b.len();
        if n == 0 {
            return Err(TcpError::WouldBlock);
        }
        self.send_lent = n;
        self.send_lent_conn = self.conn_gen;
        Ok((a, b))
    }

    /// End the loan from [`Self::send_reserve`], appending its first `n`
    /// bytes (clipped to the loan) to the stream as `send` would. Returns
    /// the bytes appended; `n == 0` just ends the loan. `InvalidState` if no
    /// loan is out, or if the connection it was lent for has since closed,
    /// reset or been replaced: its bytes are then dropped.
    pub fn send_commit(&mut self, n: usize) -> Result<usize, TcpError> {
        let lent = core::mem::take(&mut self.send_lent);
        if lent == 0 || self.send_lent_conn != self.conn_gen || !self.state.can_send() {
            return Err(TcpError::InvalidState);
        }
        let n = self.send_ring.commit(n.min(lent));
        self.ut_wrote |= n > 0;
        Ok(n)
    }

    /// Bytes the send ring can hold, sent or not.
    pub fn send_capacity(&self) -> usize {
        self.send_ring.capacity()
    }

    /// Bytes the receive ring can hold: the largest window for the peer.
    pub fn recv_capacity(&self) -> usize {
        self.recv_ring.capacity()
    }

    /// Give the send ring a capacity of `capacity` bytes, a power of two up
    /// to `BUF`. It limits what can be in flight, so it should be about twice
    /// what the peer's window and `cwnd` allow, if there is that much to
    /// send. Can be made smaller, too, for example on an idle connection.
    /// `Overflow` if what is queued does not fit or there is no memory,
    /// `InvalidState` while a loan is out (see [`Self::send_reserve`]).
    #[cfg(feature = "heap-buffers")]
    pub fn resize_send(&mut self, capacity: usize) -> Result<(), TcpError> {
        if self.send_lent != 0 {
            return Err(TcpError::InvalidState);
        }
        self.send_ring.resize(capacity)
    }

    /// Give the receive ring a capacity of `capacity` bytes, a power of two
    /// up to `BUF`. The peer learns of its larger window with the next
    /// segment, or once the application reads. `Overflow` if it had more
    /// already, since the peer may be about to fill the space it was
    /// offered, or if there is no memory.
    #[cfg(feature = "heap-buffers")]
    pub fn grow_recv(&mut self, capacity: usize) -> Result<(), TcpError> {
        if capacity < self.recv_ring.capacity() {
            return Err(TcpError::Overflow);
        }
        self.recv_ring.resize(capacity)
    }

    /// Copy received in-order data out. Returns `ConnectionClosed` once the
    /// ring is empty and the peer has FINned, `ConnectionReset` after a
    /// reset, a timeout or an abort (after a reset or a timeout, only once
    /// the bytes received before it are read). In `FIN_WAIT_2`, consuming
    /// data restarts the FIN_WAIT_2 timeout.
    pub fn recv(&mut self, dst: &mut [u8]) -> Result<usize, TcpError> {
        if let Some(e) = self.error {
            // A reset or a timeout keeps the bytes already received
            // readable; the error follows the last of them.
            if self.state == State::Closed && !self.recv_ring.is_empty() {
                return Ok(self.recv_ring.read(dst));
            }
            return Err(e);
        }
        let n = self.recv_ring.read(dst);
        if n > 0 {
            self.after_read()?;
        } else if self.recv_ended() {
            return Err(TcpError::ConnectionClosed);
        }
        Ok(n)
    }

    /// The received in-order data in place, for a host that would rather not
    /// copy it twice: at most two slices, of which the second is empty unless
    /// the data wraps around the end of the ring. Both are empty if there is
    /// none yet. The errors are those of [`Self::recv`]. The data stays until
    /// [`Self::recv_consume`].
    pub fn recv_peek(&self) -> Result<(&[u8], &[u8]), TcpError> {
        let empty = self.recv_ring.is_empty();
        match self.error {
            // As in `recv`, what came before a reset or a timeout is still
            // readable.
            Some(e) if empty || self.state != State::Closed => Err(e),
            None if empty && self.recv_ended() => Err(TcpError::ConnectionClosed),
            _ => Ok(self.recv_ring.stored()),
        }
    }

    /// Drop the first `n` bytes of what [`Self::recv_peek`] returned (or all
    /// of them, if there are fewer), as if [`Self::recv`] had copied them.
    pub fn recv_consume(&mut self, n: usize) -> Result<(), TcpError> {
        if n == 0 || self.recv_ring.is_empty() {
            return Ok(());
        }
        self.recv_ring.consume(n);
        if self.error.is_some() {
            return Ok(());
        }
        self.after_read()
    }

    /// The peer has sent its last byte.
    fn recv_ended(&self) -> bool {
        matches!(
            self.state,
            State::Closed | State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        )
    }

    /// The application has read something, and goes on doing so.
    fn after_read(&mut self) -> Result<(), TcpError> {
        if self.state == State::FinWait2 && self.fin_wait2_timeout_ms != 0 && !self.half_closed {
            self.fin_wait2_deadline = Deadline::at(
                self.now_ms
                    .saturating_add(u64::from(self.fin_wait2_timeout_ms)),
            );
        }
        self.maybe_send_window_update()
    }

    /// Half-close: end our side of the stream (FIN after all queued data)
    /// while the host keeps reading the peer's, as `shutdown(SHUT_WR)`.
    /// Like [`Tcb::close`], except that the FIN_WAIT_2 timeout does not run:
    /// the host still wants the peer's half, however long the peer takes
    /// (keepalive still reaps a peer that vanished). Call [`Tcb::close`]
    /// once done reading; the timeout starts then.
    pub fn shutdown_write(&mut self) -> Result<(), TcpError> {
        if matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            self.half_closed = true;
            self.fin_wait2_deadline = Deadline::OFF;
        }
        self.close_inner()
    }

    /// Begin a graceful close (FIN after all queued data): the host is done
    /// with the connection, sending and receiving. Idempotent. Once our FIN
    /// is acknowledged the peer has the FIN_WAIT_2 timeout to send its own
    /// (reading received data restarts it); a host that only ends its
    /// sending side and goes on reading uses [`Tcb::shutdown_write`].
    pub fn close(&mut self) -> Result<(), TcpError> {
        if core::mem::take(&mut self.half_closed)
            && self.state == State::FinWait2
            && self.fin_wait2_timeout_ms != 0
        {
            self.fin_wait2_deadline = Deadline::at(
                self.now_ms
                    .saturating_add(u64::from(self.fin_wait2_timeout_ms)),
            );
        }
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<(), TcpError> {
        match self.state {
            State::Established => self.state = State::FinWait1,
            State::CloseWait => self.state = State::LastAck,
            // The handshake is not complete, so there is no stream to end:
            // the half-open is reset and the TCB closed (a listener stops
            // listening), as for `SYN_SENT`. RFC 9293 §3.10.4 would send a
            // FIN and enter FIN-WAIT-1, but the peer has not acknowledged
            // our SYN-ACK: that FIN waited behind a SYN-ACK nothing
            // retransmitted, holding the TCB until the USER TIMEOUT.
            State::SynRcvd => {
                self.emit_final_rst()?;
                self.is_listener = false;
                self.backlog_clear();
                self.close_clean();
                return Ok(());
            }
            State::Closed
            | State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::TimeWait
            | State::LastAck => return Ok(()),
            State::SynSent | State::Listen => {
                self.is_listener = false;
                self.backlog_clear();
                self.reset_connection_state();
                self.state = State::Closed;
                return Ok(());
            }
        }
        self.maybe_send_data()
    }

    /// Abort: queue `RST+ACK` (seq = SND.NXT, ack = RCV.NXT) behind whatever
    /// is still staged (with the egress ring full, as soon as the host
    /// extracts a packet) and drop all state. Local-only in `LISTEN` /
    /// `SYN_SENT`. Idempotent on `CLOSED`.
    pub fn abort(&mut self) -> Result<(), TcpError> {
        match self.state {
            State::Closed => return Ok(()),
            State::Listen | State::SynSent => {
                self.is_listener = false;
                self.backlog_clear();
            }
            _ => {
                // A listener aborted mid-handshake stops listening; a
                // connection keeps its pending half-opens for the host's
                // next listener to adopt.
                if self.state == State::SynRcvd {
                    self.backlog_clear();
                }
                self.emit_final_rst()?;
            }
        }
        // The application's own abort discards what it has not read.
        self.recv_ring.clear();
        self.abort_local();
        Ok(())
    }

    /// Tear the connection down locally (no RST): R2 / USER TIMEOUT /
    /// keepalive aborts, a peer's RST, and the tail of `abort`. Surfaces
    /// `ConnectionReset` once the bytes already received are read: Linux
    /// `tcp_done` purges only the write queue, and `tcp_recvmsg` returns
    /// queued data ahead of the error.
    fn abort_local(&mut self) {
        self.state = State::Closed;
        self.error = Some(TcpError::ConnectionReset);
        self.release_buffers_and_timers();
    }

    /// Enter `CLOSED` cleanly (no error): our FIN ACKed in `LAST_ACK`, or a
    /// RST in `CLOSING` / `LAST_ACK` / `TIME_WAIT`. The peer's FIN has been
    /// received in each of these, so its byte stream is complete: bytes
    /// already received stay readable (as after `TIME_WAIT` expiry), and
    /// `recv` reports EOF only once they are drained.
    fn close_clean(&mut self) {
        self.state = State::Closed;
        self.release_buffers_and_timers();
    }

    /// Drop all send-side and timer state, and anything parked beyond
    /// `RCV.NXT`. In-order received bytes are left to the caller.
    fn release_buffers_and_timers(&mut self) {
        self.send_ring.clear();
        self.ooo.clear();
        self.ooo_fin = None;
        self.rtx.clear();
        self.snd_nxt = self.snd_una;
        self.syn_unacked = false;
        self.fin_sent = false;
        self.large_due = false;
        self.disarm_timers();
    }

    /// Disarm every timer: a `CLOSED` TCB has no further work, so
    /// `next_deadline()` must not wake the host for it.
    pub(super) fn disarm_timers(&mut self) {
        self.rto_deadline = Deadline::OFF;
        self.time_wait_deadline = Deadline::OFF;
        self.fin_wait2_deadline = Deadline::OFF;
        self.persist_deadline = Deadline::OFF;
        self.ack_deadline = Deadline::OFF;
        self.rack_deadline = Deadline::OFF;
        self.tlp_deadline = Deadline::OFF;
        self.tlp_end_seq = None;
        self.keepalive_deadline = Deadline::OFF;
        self.keepalive_probes = 0;
        self.user_timeout_deadline = Deadline::OFF;
        self.pending_ack = false;
    }

    /// Aggregate event flags for the host async runtime.
    pub fn poll(&self) -> u32 {
        let mut ev = 0;
        if !self.recv_ring.is_empty() {
            ev |= events::READABLE;
        }
        if self.state.can_send() && self.send_ring.free() > 0 && self.send_lent == 0 {
            ev |= events::WRITABLE;
        }
        if matches!(self.state, State::Established) {
            ev |= events::ESTABLISHED;
        }
        if matches!(
            self.state,
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        ) {
            ev |= events::PEER_CLOSED;
        }
        if matches!(self.state, State::Closed) {
            ev |= events::CLOSED;
        }
        if matches!(self.state, State::Listen) {
            ev |= events::LISTENING;
        }
        if matches!(self.state, State::SynRcvd) {
            ev |= events::HALF_OPEN;
        }
        if !self.tx_ring.is_empty() || self.large_due {
            ev |= events::TX_PENDING;
        }
        if self.error.is_some() {
            ev |= events::ERROR;
        }
        ev
    }

    /// Pop one staged outbound datagram into `out` (0 when none pending).
    /// `out` must hold at least [`crate::MAX_PACKET`] bytes.
    pub fn extract_packet(&mut self, out: &mut [u8]) -> Result<usize, TcpError> {
        if self.large_due {
            self.stage_large_in_segments()?;
        }
        let n = self.tx_ring.pop_into(out)?;
        if self.owed_rst.is_some() {
            self.stage_owed_rst();
        }
        Ok(n)
    }

    /// Stage the final RST a full egress ring held back, now that a packet
    /// left it.
    #[cold]
    #[inline(never)]
    fn stage_owed_rst(&mut self) {
        if let Some((seq, ack)) = self.owed_rst {
            if !matches!(
                self.emit_ctl(wire::flags::RST | wire::flags::ACK, seq, ack),
                Ok(false)
            ) {
                self.owed_rst = None;
            }
        }
    }

    /// Pop one staged outbound datagram and lend it to `f` instead of
    /// copying it out (`None` when none is pending).
    pub fn extract_packet_with<R>(&mut self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        if self.large_due {
            self.stage_large_in_segments().ok()?;
        }
        let r = self.tx_ring.pop_with(f);
        if self.owed_rst.is_some() {
            self.stage_owed_rst();
        }
        r
    }

    /// Like [`Self::extract_packet_with`], but the datagram may be a large
    /// one (see [`Self::set_tx_segmentation_offload`]). Its payload is lent
    /// straight from the send ring.
    pub fn extract_datagram_with<R>(&mut self, f: impl FnOnce(Datagram<'_>) -> R) -> Option<R> {
        if self.large_due && self.tx_ring.is_empty() {
            let len = self.large_len();
            if len > self.mss_payload() {
                let r = self.extract_large(len, f);
                // See what is due next. An error would come back with `tick`.
                let _ = self.maybe_send_data();
                return r;
            }
        }
        self.extract_packet_with(|p| f(Datagram::small(p)))
    }

    /// The host does not extract large datagrams (any more): once it is the
    /// turn of the one that is due, stage segments instead.
    #[cold]
    #[inline(never)]
    fn stage_large_in_segments(&mut self) -> Result<(), TcpError> {
        if !self.tx_ring.is_empty() {
            return Ok(());
        }
        let max = core::mem::take(&mut self.tx_seg_max);
        let r = self.maybe_send_data();
        self.tx_seg_max = max;
        r
    }

    /// Feed an inbound IPv4+TCP datagram (checksums verified).
    pub fn inject_packet(&mut self, packet: &[u8]) -> Result<(), TcpError> {
        let seg = wire::parse(packet)?;
        self.inject_segment(&seg)
    }

    /// Like [`Self::inject_packet`] but skips TCP checksum verification, for
    /// hosts whose source already vouches for L4 integrity (checksum
    /// offload). Never use for packets from an untrusted wire.
    pub fn inject_packet_l4_csum_trusted(&mut self, packet: &[u8]) -> Result<(), TcpError> {
        let seg = wire::parse_opts(packet, false)?;
        self.inject_segment(&seg)
    }

    /// Drive timers and push more data (see [`Self::next_deadline`]).
    pub fn tick(&mut self) -> Result<(), TcpError> {
        self.run_timers()
    }

    // ---------------------------------------------------------------------
    // Shared helpers
    // ---------------------------------------------------------------------

    /// Our SYN (or SYN-ACK) is still unacknowledged.
    #[inline]
    fn syn_outstanding(&self) -> bool {
        self.syn_unacked
    }

    /// Sequence number of the first byte in the send ring.
    #[inline]
    fn data_una(&self) -> u32 {
        self.snd_una.wrapping_add(u32::from(self.syn_outstanding()))
    }

    /// Bytes queued by the application but not yet sent.
    fn unsent_bytes(&self) -> u32 {
        let sent_data = self
            .snd_nxt
            .wrapping_sub(self.data_una())
            .saturating_sub(u32::from(self.fin_sent));
        (self.send_ring.len() as u32).saturating_sub(sent_data)
    }

    /// Nothing more may be staged: the ring is full, a large datagram comes
    /// next, or the host paused us.
    #[inline]
    fn egress_full(&self) -> bool {
        self.egress_paused || self.tx_ring.is_full() || self.large_due
    }

    /// Unacknowledged sequence space plus unsent data.
    fn has_send_work(&self) -> bool {
        self.snd_una != self.snd_nxt || self.unsent_bytes() > 0
    }

    /// The states keepalive runs in, as in Linux: every synchronized state
    /// but `TIME_WAIT`. `FIN_WAIT_1`, `CLOSING` and `LAST_ACK` always have
    /// our FIN to deliver, so only `ESTABLISHED`, `CLOSE_WAIT` and
    /// `FIN_WAIT_2` are ever idle enough to probe.
    fn keepalive_applies(&self) -> bool {
        matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::FinWait2
                | State::Closing
                | State::LastAck
        )
    }

    /// RFC 6675 `pipe`.
    fn pipe(&self) -> u32 {
        let outstanding = self.snd_nxt.wrapping_sub(self.data_una());
        self.rtx.pipe(outstanding).saturating_sub(self.reno_sacked)
    }

    /// Largest TCP payload per segment (MSS minus the always-present
    /// timestamp option).
    fn mss_payload(&self) -> u32 {
        let cap = self.local_mss.min(self.peer_mss).min(self.pmtu_mss);
        let ts = if self.ts_enabled { 12 } else { 0 };
        u32::from(cap).saturating_sub(ts).max(1)
    }

    #[cfg(any(test, feature = "std"))]
    fn ooo_last_end(&self) -> Option<u32> {
        self.ooo.last_end()
    }

    /// Rate limiter for responses to unacceptable / suspicious segments.
    /// Returns `true` if a response may be sent now.
    fn oow_allowed(&mut self) -> bool {
        if let Some(last) = self.last_oow_ms.get() {
            if self.now_ms >= last && self.now_ms - last < OOW_RATELIMIT_MS {
                self.stats.oow_suppressed = self.stats.oow_suppressed.saturating_add(1);
                return false;
            }
        }
        self.last_oow_ms = Deadline::at(self.now_ms);
        true
    }

    /// Rate-limited pure ACK (challenge ACKs, replies to old / out-of-window
    /// segments, ACKs of unsent data).
    fn send_oow_ack(&mut self) -> Result<(), TcpError> {
        if self.oow_allowed() {
            self.send_pure_ack()?;
        }
        Ok(())
    }

    fn arm_rto(&mut self) {
        self.rto_deadline = Deadline::at(self.now_ms.saturating_add(u64::from(self.rto_ms)));
    }

    /// RFC 6298 §2 SRTT/RTTVAR/RTO update.
    /// The RTO the estimator gives, without any backoff: from SRTT and
    /// RTTVAR, or the fallback before the first sample.
    pub(super) fn base_rto(&self) -> u32 {
        if !self.rtt_first_sample {
            return RTO_FALLBACK_MS.max(self.init_rto_ms).min(RTO_MAX_MS);
        }
        self.srtt_ms
            .saturating_add(core::cmp::max(1, self.rttvar_ms.saturating_mul(4)))
            .clamp(RTO_MIN_MS, RTO_MAX_MS)
    }

    fn update_rtt(&mut self, r_ms: u32) {
        let r = r_ms.max(1);
        if !self.rtt_first_sample {
            self.srtt_ms = r;
            self.rttvar_ms = (r / 2).max(1);
            self.rtt_first_sample = true;
        } else {
            let diff = self.srtt_ms.abs_diff(r);
            self.rttvar_ms = (3u32.saturating_mul(self.rttvar_ms).saturating_add(diff)) / 4;
            self.srtt_ms = (7u32.saturating_mul(self.srtt_ms).saturating_add(r)) / 8;
        }
        self.rto_ms = self.base_rto();
        self.rack.sample_rtt(self.now_ms, r);
    }

    #[inline]
    fn ts_val(&self) -> u32 {
        (self.now_ms as u32).wrapping_add(self.ts_offset)
    }

    /// Map a TSecr we sent back onto the host millisecond clock.
    #[inline]
    fn tsecr_to_ms(&self, tsecr: u32) -> u32 {
        tsecr.wrapping_sub(self.ts_offset)
    }

    #[inline]
    fn scale_peer_window(&self, w: u16) -> u32 {
        u32::from(w) << self.snd_wscale
    }
}
