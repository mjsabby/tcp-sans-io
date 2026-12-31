//! Transmission: retransmissions, new data, FIN, probes and control segments.
//!
//! Sending is window-driven: a segment may go out while `pipe < cwnd`
//! (RFC 6675 / PRR set `cwnd`), lost segments first, then new data subject
//! to the peer's window and sender-side silly-window avoidance
//! (RFC 9293 §3.8.6.2.1). Sequence numbers are never rewound; a
//! retransmission re-sends a queued segment in place.

use super::{
    seq_gt, seq_lt, Datagram, Deadline, Tcb, BLACKHOLE_MSS1, HDR_LEN, PMTU_PROBE_MAX_MS,
    PMTU_PROBE_MIN_MS,
};
use crate::congestion;
use crate::error::TcpError;
use crate::rtx_queue::{seg_flags, Seg};
use crate::state::State;
use crate::wire::{self, flags, SackBlocks, Segment, TcpOptions};
use crate::MSS;

/// A segment's payload: `len` bytes at `off` past the start of the send ring.
/// If `len` exceeds `size`, it is that of several segments with `size` bytes
/// each (the last one may have less), which make one large datagram.
#[derive(Clone, Copy)]
struct RingSlice {
    off: u32,
    len: u32,
    size: u32,
}

const NO_PAYLOAD: RingSlice = RingSlice {
    off: 0,
    len: 0,
    size: 0,
};

impl<const BUF: usize, const RTX: usize, const TXQ: usize> Tcb<BUF, RTX, TXQ> {
    /// Emit as many segments as the congestion window, the peer's window
    /// and the egress ring allow; then (re)arm the persist timer if data is
    /// stuck with nothing in flight.
    pub(super) fn maybe_send_data(&mut self) -> Result<(), TcpError> {
        self.large_due = false; // decided anew below
        if !matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::Closing
                | State::LastAck
        ) {
            return Ok(());
        }
        let mut guard = 0u32;
        while !self.egress_full() {
            if crate::loop_budget_exhausted(&mut guard, TXQ as u32 + 2, "maybe_send_data") {
                break;
            }
            if !self.send_one()? {
                break;
            }
        }
        self.update_persist();
        Ok(())
    }

    fn send_one(&mut self) -> Result<bool, TcpError> {
        if let Some(i) = self.rtx.next_lost() {
            if self.pipe() >= self.cc.cwnd {
                self.cwnd_limited = true;
                return Ok(false);
            }
            return self.retransmit(i);
        }
        self.send_new()
    }

    /// A FIN is owed once the application closed and it has not been sent.
    pub(super) fn fin_owed(&self) -> bool {
        matches!(
            self.state,
            State::FinWait1 | State::Closing | State::LastAck
        ) && !self.fin_sent
    }

    /// Bytes the peer's window still admits beyond `SND.NXT`.
    pub(super) fn usable_window(&self) -> u32 {
        let edge = self.snd_una.wrapping_add(self.snd_wnd);
        if seq_gt(edge, self.snd_nxt) {
            edge.wrapping_sub(self.snd_nxt)
        } else {
            0
        }
    }

    fn send_new(&mut self) -> Result<bool, TcpError> {
        let unsent = self.unsent_bytes();
        if unsent == 0 {
            // A bare FIN owes no window or congestion credit.
            if self.fin_owed() && !self.rtx.is_full() {
                return self.emit_new(0, 0, true);
            }
            return Ok(false);
        }
        if self.rtx.is_full() {
            return Ok(false);
        }
        if self.pipe() >= self.cc.cwnd {
            self.cwnd_limited = true;
            return Ok(false);
        }
        let mss = self.mss_payload();
        let avail = self.usable_window().min(unsent);
        let probe = self.pmtu_probe_len().filter(|&(len, _)| avail >= len);
        // Sender SWS avoidance: a full segment, everything that is queued,
        // or at least half the largest window the peer ever offered.
        let len = if let Some((plen, _)) = probe {
            plen
        } else if avail >= mss {
            mss
        } else if avail > 0 && (avail == unsent || avail >= self.max_snd_wnd / 2) {
            avail
        } else {
            return Ok(false);
        };
        // RFC 5681 §4.1 restart window after an idle period.
        if self.snd_una == self.snd_nxt
            && self.now_ms.saturating_sub(self.last_data_send_ms) > u64::from(self.rto_ms)
        {
            self.cc.on_idle_restart(congestion::initial_window(mss));
        }
        if self.tx_seg_max != 0 && probe.is_none() && self.large_len() > mss {
            self.large_due = true;
            return Ok(false);
        }
        let fin = self.fin_owed() && len == unsent;
        let seq = self.snd_nxt;
        let sent = self.emit_new(len, len, fin)?;
        if let (true, Some((plen, cap))) = (sent, probe) {
            self.pmtu_probe_inflight = true;
            self.pmtu_probe_mss = cap;
            self.pmtu_probe_start = seq;
            self.pmtu_probe_end = seq.wrapping_add(plen);
        }
        Ok(sent)
    }

    /// How much new data may go out now as one large datagram (see
    /// [`Tcb::set_tx_segmentation_offload`]): as many full segments as would
    /// go out one by one, with the end of the queue behind them. It is not
    /// worth it for a single segment.
    pub(super) fn large_len(&self) -> u32 {
        let mss = self.mss_payload();
        let headers = u32::from(HDR_LEN) + if self.ts_enabled { 12 } else { 0 };
        // A segment may go out while `pipe < cwnd`, so the last one may
        // reach beyond `cwnd`. Each needs a record for retransmission.
        let cwnd = self.cc.cwnd.saturating_sub(self.pipe()).div_ceil(mss);
        let records = (RTX - self.rtx.len()) as u32;
        let room = u32::from(self.tx_seg_max).saturating_sub(headers);
        let most = room.min(cwnd.min(records).saturating_mul(mss));
        // CWR belongs on one segment only (RFC 3168 §6.1.2).
        if most <= mss || self.send_cwr_pending {
            return 0;
        }
        let unsent = self.unsent_bytes();
        let len = self.usable_window().min(unsent);
        // The end of the queue goes alone if it has SACK blocks to carry.
        let sacks = self.sack_enabled && (self.dsack.is_some() || !self.ooo.is_empty());
        if len == unsent && len <= most && !sacks {
            len
        } else {
            len.min(most) / mss * mss
        }
    }

    /// Build a large datagram of `len` bytes, now that nothing else is
    /// staged, and lend it to `f`.
    pub(super) fn extract_large<R>(
        &mut self,
        len: u32,
        f: impl FnOnce(Datagram<'_>) -> R,
    ) -> Option<R> {
        let size = self.mss_payload();
        let off = self.snd_nxt.wrapping_sub(self.data_una()) as usize;
        let fin = self.fin_owed() && len == self.unsent_bytes();
        if !matches!(self.emit_new(len, size, fin), Ok(true)) {
            self.tx_ring.clear(); // no headers without their payload
            return None;
        }
        let payload = self.send_ring.stored_at(off, len as usize);
        self.tx_ring.pop_with(|headers| {
            f(Datagram {
                headers,
                payload,
                segment_size: size as usize,
            })
        })
    }

    /// After a black-hole clamp, the next new segment may be a path-MTU
    /// probe: `(payload, MSS cap)` one size step up, sent only from a calm
    /// state (no recovery, no unanswered timeout). Normal segments stay at
    /// the clamped size until a probe gets through.
    fn pmtu_probe_len(&self) -> Option<(u32, u16)> {
        if self.pmtu_restore_mss == 0
            || self.pmtu_probe_inflight
            || self.now_ms < self.pmtu_probe_at
            || self.rtx_count != 0
            || self.cc.state() != congestion::CaState::Open
        {
            return None;
        }
        let next = if self.pmtu_mss < BLACKHOLE_MSS1 && self.pmtu_restore_mss > BLACKHOLE_MSS1 {
            BLACKHOLE_MSS1
        } else {
            self.pmtu_restore_mss
        };
        let cap = self.local_mss.min(self.peer_mss).min(next);
        let ts = if self.ts_enabled { 12 } else { 0 };
        let len = u32::from(cap).saturating_sub(ts);
        (len > self.mss_payload()).then_some((len, next))
    }

    /// The probe had to be retransmitted: the larger size is (still) not
    /// getting through, or the path was lossy. Back off and retry later.
    fn pmtu_probe_failed(&mut self) {
        self.pmtu_probe_inflight = false;
        self.pmtu_probe_backoff_ms = self
            .pmtu_probe_backoff_ms
            .saturating_mul(2)
            .clamp(PMTU_PROBE_MIN_MS, PMTU_PROBE_MAX_MS);
        self.pmtu_probe_at = self
            .now_ms
            .saturating_add(u64::from(self.pmtu_probe_backoff_ms));
    }

    /// Transmit `len` new bytes at `SND.NXT` (plus a FIN if `fin`), in
    /// segments of `size` bytes: more than one make a large datagram.
    pub(super) fn emit_new(&mut self, len: u32, size: u32, fin: bool) -> Result<bool, TcpError> {
        let seq = self.snd_nxt;
        let payload = RingSlice {
            off: seq.wrapping_sub(self.data_una()),
            len,
            size,
        };
        if size > u32::from(MSS) {
            return Err(TcpError::Overflow);
        }
        let fl =
            flags::ACK | if len > 0 { flags::PSH } else { 0 } | if fin { flags::FIN } else { 0 };
        if !self.emit_data_segment(fl, seq, payload, len > 0)? {
            return Ok(false);
        }
        // Every segment gets a record. A large datagram has only been counted
        // as one of them so far.
        let (mut start, mut left) = (seq, len);
        while left > size {
            let end = start.wrapping_add(size);
            self.push_record(start, end, 0)?;
            self.ip_id = self.ip_id.wrapping_add(1);
            self.stats.segs_out = self.stats.segs_out.saturating_add(1);
            (start, left) = (end, left - size);
        }
        let seq_len = len + u32::from(fin);
        let end = seq.wrapping_add(seq_len);
        self.push_record(start, end, if fin { seg_flags::FIN } else { 0 })?;
        if fin {
            self.fin_sent = true;
            self.fin_seq = seq.wrapping_add(len);
        }
        self.snd_nxt = seq.wrapping_add(seq_len);
        self.cc.on_send(seq_len);
        self.pipe_hiwat = self.pipe_hiwat.max(self.pipe());
        if len > 0 {
            self.last_data_send_ms = self.now_ms;
            self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(u64::from(len));
        }
        if !self.rto_deadline.is_armed() {
            self.arm_rto();
        }
        self.maybe_arm_tlp();
        Ok(true)
    }

    /// Keep track of a segment, in case it has to be sent again.
    fn push_record(&mut self, start: u32, end: u32, flags: u8) -> Result<(), TcpError> {
        let pushed = self.rtx.push(Seg {
            start,
            end,
            xmit_ts: self.now_ms,
            xmit_seq: 0,
            flags,
            sent: 0,
        });
        pushed.then_some(()).ok_or(TcpError::Overflow)
    }

    /// Retransmit queued segment `i` (splitting it first if the path MSS
    /// shrank below its size; with no record to split it into, only its
    /// first MSS goes out, see [`seg_flags::PARTIAL`]).
    pub(super) fn retransmit(&mut self, i: usize) -> Result<bool, TcpError> {
        let mss = self.mss_payload();
        let Some(mut s) = self.rtx.get(i).copied() else {
            return Ok(false);
        };
        if self.pmtu_probe_inflight
            && seq_lt(s.start, self.pmtu_probe_end)
            && seq_gt(s.end, self.pmtu_probe_start)
        {
            self.pmtu_probe_failed();
        }
        if s.payload_len() > mss && self.rtx.split(i, s.start.wrapping_add(mss)) {
            if let Some(n) = self.rtx.get(i).copied() {
                s = n;
            }
        }
        let plen = s.payload_len().min(mss);
        let payload = RingSlice {
            off: s.start.wrapping_sub(self.data_una()),
            len: plen,
            size: plen,
        };
        if plen > u32::from(MSS) {
            return Err(TcpError::Overflow);
        }
        let fin = s.has(seg_flags::FIN) && plen == s.payload_len();
        let fl =
            flags::ACK | if plen > 0 { flags::PSH } else { 0 } | if fin { flags::FIN } else { 0 };
        if !self.emit_data_segment(fl, s.start, payload, false)? {
            return Ok(false);
        }
        if plen < s.payload_len() {
            // `plen` is at most one MSS.
            self.rtx.on_partial_retransmit(i, self.now_ms, plen as u16);
        } else {
            self.rtx.on_retransmit(i, self.now_ms);
        }
        self.cc.on_send(plen + u32::from(fin));
        self.cc.on_retransmit();
        self.stats.segs_retrans = self.stats.segs_retrans.saturating_add(1);
        self.stats.bytes_retrans = self.stats.bytes_retrans.saturating_add(u64::from(plen));
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(u64::from(plen));
        if !self.rto_deadline.is_armed() {
            self.arm_rto();
        }
        Ok(true)
    }

    /// Arm the persist timer when queued data cannot be sent (zero or
    /// silly-small window) and nothing in flight will clock it out.
    fn update_persist(&mut self) {
        let stuck = self.unsent_bytes() > 0
            && self.snd_una == self.snd_nxt
            && !self.large_due
            && matches!(
                self.state,
                State::Established
                    | State::CloseWait
                    | State::FinWait1
                    | State::Closing
                    | State::LastAck
            );
        if !stuck {
            self.persist_deadline = Deadline::OFF;
            return;
        }
        if !self.persist_deadline.is_armed() {
            if self.persist_backoff_ms == 0 {
                self.persist_backoff_ms = self.rto_ms;
            }
            self.persist_deadline = Deadline::at(
                self.now_ms
                    .saturating_add(u64::from(self.persist_backoff_ms)),
            );
        }
    }

    // ---------------------------------------------------------------------
    // Segment construction
    // ---------------------------------------------------------------------

    /// Options for a segment carrying `payload_len` bytes: timestamps, plus
    /// as many SACK blocks (D-SACK first) as fit without pushing the segment
    /// past the MSS. Full-sized data segments carry no SACK blocks; pure
    /// ACKs carry up to 3 (with timestamps) or 4.
    fn segment_options(&mut self, payload_len: u32) -> TcpOptions {
        let mut opts = TcpOptions::NONE;
        let ts_len = if self.ts_enabled {
            opts.ts = Some((self.ts_val(), self.ts_recent));
            12
        } else {
            0
        };
        if self.sack_enabled && (self.dsack.is_some() || !self.ooo.is_empty()) {
            let cap = u32::from(self.local_mss.min(self.peer_mss).min(self.pmtu_mss));
            let budget = cap.saturating_sub(payload_len).min(40);
            // Encoded sizes: TS + n blocks = 12 + 8n; n blocks alone = 4 + 8n.
            let fixed = if ts_len > 0 { 12 } else { 4 };
            let n = (budget.saturating_sub(fixed) / 8).min(4) as usize;
            if n > 0 {
                let mut sb = SackBlocks::EMPTY;
                if let Some((l, r)) = self.dsack.take() {
                    sb.push(l, r);
                }
                let more = n.saturating_sub(sb.len());
                self.ooo.fill_sack_blocks(&mut sb, more);
                opts.sack = sb;
            }
        }
        opts
    }

    /// Emit a data-bearing (or FIN) segment. `ect` marks a first
    /// transmission of data, the only segments that may be ECT (RFC 3168).
    fn emit_data_segment(
        &mut self,
        fl: u8,
        seq: u32,
        payload: RingSlice,
        ect: bool,
    ) -> Result<bool, TcpError> {
        let opts = self.segment_options(payload.size);
        let queued = self.emit_segment(fl, seq, self.rcv_nxt, &opts, payload, ect)?;
        if queued {
            // The ACK rides on this segment.
            self.pending_ack = false;
            self.delayed_ack_count = 0;
            self.ack_deadline = Deadline::OFF;
        }
        Ok(queued)
    }

    pub(super) fn send_pure_ack(&mut self) -> Result<(), TcpError> {
        if self.egress_full() {
            // Owed now, not at a later delayed-ACK deadline: the first tick
            // after the host drains or resumes egress sends it.
            self.pending_ack = true;
            self.ack_deadline = Deadline::at(self.now_ms);
            return Ok(());
        }
        let opts = self.segment_options(0);
        if self.emit_segment(
            flags::ACK,
            self.snd_nxt,
            self.rcv_nxt,
            &opts,
            NO_PAYLOAD,
            false,
        )? {
            self.pending_ack = false;
            self.delayed_ack_count = 0;
            self.ack_deadline = Deadline::OFF;
        }
        Ok(())
    }

    /// Zero-window / keepalive probe: an ACK carrying an already
    /// acknowledged sequence number (RFC 9293 §3.8.4 / Linux), which the
    /// peer must answer with its current ACK and window. It consumes no
    /// sequence space, so it never inflates the peer's receive queue.
    pub(super) fn emit_probe(&mut self, seq: u32) -> Result<bool, TcpError> {
        let mut opts = TcpOptions::NONE;
        if self.ts_enabled {
            opts.ts = Some((self.ts_val(), self.ts_recent));
        }
        self.emit_segment(flags::ACK, seq, self.rcv_nxt, &opts, NO_PAYLOAD, false)
    }

    pub(super) fn emit_syn(&mut self) -> Result<bool, TcpError> {
        let opts = TcpOptions {
            mss: Some(self.local_mss),
            wscale: Some(Self::WS),
            ts: Some((self.ts_val(), 0)),
            sack_permitted: true,
            sack: SackBlocks::EMPTY,
        };
        // RFC 3168 §6.1.1 ECN-setup SYN.
        self.emit_segment(
            flags::SYN | flags::ECE | flags::CWR,
            self.iss,
            0,
            &opts,
            NO_PAYLOAD,
            false,
        )
    }

    pub(super) fn emit_synack(&mut self) -> Result<bool, TcpError> {
        let opts = TcpOptions {
            mss: Some(self.local_mss),
            wscale: if self.ws_ok {
                Some(self.rcv_wscale)
            } else {
                None
            },
            ts: if !self.ts_enabled {
                None
            } else if self.is_listener && self.state == State::SynRcvd {
                // A listener's SYN-ACK is a cookie (see
                // `accept_syn_stateful`): its TSval carries the options, so
                // the ACK's echo restores them if the slot is lost.
                let ws = self.ws_ok.then_some(self.snd_wscale);
                let tsval =
                    self.cookie_tsval(self.ts_offset, ws, self.sack_enabled, self.ecn_enabled);
                Some((tsval, self.ts_recent))
            } else {
                Some((self.ts_val(), self.ts_recent))
            },
            sack_permitted: self.sack_enabled,
            sack: SackBlocks::EMPTY,
        };
        let fl = flags::SYN | flags::ACK | if self.ecn_enabled { flags::ECE } else { 0 };
        self.emit_segment(fl, self.iss, self.rcv_nxt, &opts, NO_PAYLOAD, false)
    }

    /// Option-less control segment to the connected peer (RST / RST+ACK).
    pub(super) fn emit_ctl(&mut self, fl: u8, seq: u32, ack: u32) -> Result<bool, TcpError> {
        self.emit_segment(fl, seq, ack, &TcpOptions::NONE, NO_PAYLOAD, false)
    }

    /// The RST that ends the connection (abort, FIN_WAIT_2 timeout,
    /// keepalive give-up, close of a half-open). It goes behind what the
    /// host has yet to extract; with the egress ring full it is owed and
    /// staged as soon as the host takes a packet out.
    pub(super) fn emit_final_rst(&mut self) -> Result<(), TcpError> {
        let (seq, ack) = (self.snd_nxt, self.rcv_nxt);
        if !self.emit_ctl(flags::RST | flags::ACK, seq, ack)? {
            self.owed_rst = Some((seq, ack));
        }
        Ok(())
    }

    /// RST addressed to the *sender* of `seg` (used where the TCB has no or
    /// a different pinned peer, e.g. LISTEN, SYN-SENT and CLOSED). IP ID 0,
    /// as Linux's control-socket RSTs: a counter bumped by packets to anyone
    /// would let a prober count them (an idle scan).
    pub(super) fn emit_rst_to(
        &mut self,
        seg: &Segment<'_>,
        seq: u32,
        ack: u32,
        fl: u8,
    ) -> Result<(), TcpError> {
        let (lip, lport) = (self.local.ip, self.local.port);
        let (rip, rport) = (seg.src_ip, seg.src_port);
        let full_csum = !self.tx_csum_offload;
        let queued = self.tx_ring.push_with(|buf| {
            wire::emit_with(
                buf,
                lip,
                rip,
                lport,
                rport,
                seq,
                ack,
                fl,
                0,
                &TcpOptions::NONE,
                0,
                |_| true,
                0,
                0,
                wire::ecn::NOT_ECT,
                full_csum,
            )
        })?;
        if queued {
            self.stats.segs_out = self.stats.segs_out.saturating_add(1);
        }
        Ok(())
    }

    /// Stage a segment, or only the headers of a large datagram:
    /// [`Tcb::extract_datagram_with`] adds its payload.
    fn emit_segment(
        &mut self,
        flag_bits: u8,
        seq: u32,
        ack: u32,
        options: &TcpOptions,
        payload: RingSlice,
        ect: bool,
    ) -> Result<bool, TcpError> {
        // Handshake and reset segments are exempt from host back-pressure:
        // deferring them would cost a handshake RTO or lose the reset.
        if self.tx_ring.is_full()
            || (self.egress_paused && flag_bits & (flags::SYN | flags::RST) == 0)
        {
            return Ok(false);
        }
        let is_syn = flag_bits & flags::SYN != 0;
        let (window, wnd_bytes) = self.outbound_window(is_syn);
        let mut fl = flag_bits;
        if self.ecn_enabled && !is_syn && flag_bits & flags::ACK != 0 {
            if self.ce_observed {
                fl |= flags::ECE;
            }
            if self.send_cwr_pending && ect {
                fl |= flags::CWR;
                self.send_cwr_pending = false;
            }
        }
        let ecn_cp = if self.ecn_enabled && !is_syn && ect {
            wire::ecn::ECT_0
        } else {
            wire::ecn::NOT_ECT
        };
        let (src_ip, dst_ip) = (self.local.ip, self.remote.ip);
        let (src_port, dst_port) = (self.local.port, self.remote.port);
        // A SYN-ACK carries IP ID 0, as Linux's (its listener numbers no
        // packet it sends to a would-be peer); the connection's own
        // segments, from the SYN on, count from its ISS-seeded counter.
        let syn_ack = flag_bits & (flags::SYN | flags::ACK) == flags::SYN | flags::ACK;
        let ip_id = if syn_ack { 0 } else { self.ip_id };
        // The payload goes straight from the send ring into the slot, or for a
        // large datagram straight from there to the host, later.
        let large = payload.len > payload.size;
        let (now, later) = if large {
            (0, payload.len)
        } else {
            (payload.len, 0)
        };
        let full_csum = !self.tx_csum_offload && !large;
        let ring = &self.send_ring;
        let queued = self.tx_ring.push_with(|buf| {
            wire::emit_with(
                buf,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                seq,
                ack,
                fl,
                window,
                options,
                now as usize,
                |dst| ring.peek_at(payload.off as usize, dst) == dst.len(),
                later as usize,
                ip_id,
                ecn_cp,
                full_csum,
            )
        })?;
        if queued {
            if !syn_ack {
                self.ip_id = self.ip_id.wrapping_add(1);
            }
            self.stats.segs_out = self.stats.segs_out.saturating_add(1);
            if flag_bits & flags::ACK != 0 && flag_bits & flags::RST == 0 {
                self.last_ack_sent = ack;
                let edge = ack.wrapping_add(wnd_bytes);
                if seq_gt(edge, self.rcv_adv_edge) {
                    self.rcv_adv_edge = edge;
                }
                self.rcv_wnd = wnd_bytes;
            }
        }
        Ok(queued)
    }

    /// Receive window to advertise, in bytes (before scaling). Receiver SWS
    /// avoidance (RFC 9293 §3.8.6.2.2): the right edge only moves when at
    /// least `min(RCV.BUFF/2, MSS)` more space opened, and it never moves left.
    fn advertised_window(&self) -> u32 {
        let free = self.recv_ring.free() as u32;
        let cur = if seq_gt(self.rcv_adv_edge, self.rcv_nxt) {
            self.rcv_adv_edge.wrapping_sub(self.rcv_nxt)
        } else {
            0
        };
        let thresh = (self.recv_ring.capacity() as u32 / 2).min(u32::from(self.local_mss));
        if free >= cur.saturating_add(thresh) {
            free
        } else {
            cur
        }
    }

    /// Wire window field and the byte window it represents. SYN windows are
    /// unscaled (RFC 7323 §2.3). The window never offers more than the free
    /// space of the receive ring: bytes past it are trimmed on arrival, so a
    /// peer filling such a window loses its tail and must repair the hole
    /// with SACK recovery and a retransmission. Rounding to the scale
    /// granularity therefore rounds up to keep the previously advertised
    /// right edge only as far as that space allows, and otherwise down — a
    /// sub-unit retraction that window scaling makes unavoidable (RFC 7323
    /// §2.4). It loses nothing: segment acceptance is checked against the
    /// free space, which never moves left, not against the last window. The
    /// cap also lets a full buffer advertise a zero window.
    fn outbound_window(&self, is_syn: bool) -> (u16, u32) {
        let adv = self.advertised_window();
        if is_syn {
            let w = adv.min(u32::from(u16::MAX));
            return (w as u16, w);
        }
        let shift = u32::from(self.rcv_wscale);
        let cur = if seq_gt(self.rcv_adv_edge, self.rcv_nxt) {
            self.rcv_adv_edge.wrapping_sub(self.rcv_nxt)
        } else {
            0
        };
        let fits = (self.recv_ring.free() as u32) >> shift;
        let mut units = (adv >> shift).min(fits);
        if (units << shift) < cur {
            units = cur.div_ceil(1u32 << shift).min(fits);
        }
        let units = units.min(u32::from(u16::MAX));
        (units as u16, units << shift)
    }

    /// After the application drained the receive ring: announce a window
    /// that at least doubled and grew by two segments, so a sender
    /// throttled by our window does not idle until the delayed ACK.
    pub(super) fn maybe_send_window_update(&mut self) -> Result<(), TcpError> {
        if !matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            return Ok(());
        }
        let cur = if seq_gt(self.rcv_adv_edge, self.rcv_nxt) {
            self.rcv_adv_edge.wrapping_sub(self.rcv_nxt)
        } else {
            0
        };
        let (_, new) = self.outbound_window(false);
        if new >= cur.saturating_add(2 * u32::from(self.local_mss)) && new >= 2 * cur {
            self.send_pure_ack()?;
        }
        Ok(())
    }
}
