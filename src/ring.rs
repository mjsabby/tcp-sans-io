//! Byte ring buffer.
//!
//! Used for both the application-facing send and receive queues. The largest
//! capacity is statically chosen via const generics. By default it is also
//! the only one, and the ring itself lives inside the [`crate::tcb::Tcb`]
//! without ever touching an allocator. Under `heap-buffers` a ring is
//! allocated, and may be smaller than that and change its size (see
//! `Ring::resize`).

use crate::error::TcpError;

/// SPSC byte ring with a capacity of at most `N`. Capacities *must* be powers
/// of two — this is checked at construction time so the modulo can be a cheap
/// mask.
pub struct Ring<const N: usize> {
    #[cfg(feature = "heap-buffers")]
    buf: alloc::boxed::Box<[u8]>, // as long as the capacity; allocated off the stack
    #[cfg(not(feature = "heap-buffers"))]
    buf: [u8; N],
    head: usize, // read cursor (next byte to read)
    tail: usize, // write cursor (next byte to write)
    len: usize,  // bytes currently stored
}

impl<const N: usize> Ring<N> {
    /// Construct an empty ring. Returns `Overflow` if `N` is not a power of
    /// two or is zero — both invariants the index math relies on.
    #[cfg(not(feature = "heap-buffers"))]
    pub const fn new() -> Result<Self, TcpError> {
        if N == 0 || (N & (N - 1)) != 0 {
            return Err(TcpError::Overflow);
        }
        Ok(Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
            len: 0,
        })
    }

    /// Heap-backed construction: the allocator zeroes the `N`-byte buffer in
    /// place, so no `[u8; N]` is ever materialized on the stack. This is what
    /// lets `Box::new(Tcb::new())` avoid a multi-MiB stack temporary in debug
    /// builds (no RVO). Returns `Overflow` on bad `N` or allocation failure.
    #[cfg(feature = "heap-buffers")]
    pub fn new() -> Result<Self, TcpError> {
        Self::with_capacity(N)
    }

    /// As [`Self::new`], but with a capacity of `capacity` bytes for now, a
    /// power of two up to `N`.
    #[cfg(feature = "heap-buffers")]
    pub fn with_capacity(capacity: usize) -> Result<Self, TcpError> {
        if !N.is_power_of_two() || !capacity.is_power_of_two() || capacity > N {
            return Err(TcpError::Overflow);
        }
        let mut v: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        v.try_reserve_exact(capacity)
            .map_err(|_| TcpError::Overflow)?;
        v.resize(capacity, 0);
        Ok(Self {
            buf: v.into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        })
    }

    /// Move to a new buffer of `capacity` bytes, a power of two up to `N`.
    /// The stored bytes stay, and of the free space past the write cursor as
    /// much as there is in both buffers, with whatever [`Self::write_at`] has
    /// parked there. If the stored bytes do not fit or the allocation fails,
    /// the result is `Overflow` and nothing changes.
    #[cfg(feature = "heap-buffers")]
    pub fn resize(&mut self, capacity: usize) -> Result<(), TcpError> {
        if capacity < self.len {
            return Err(TcpError::Overflow);
        }
        let mut new = Self::with_capacity(capacity)?;
        // All of it counts as stored for the moment, to have it copied.
        let len = core::mem::replace(&mut self.len, self.buf.len());
        self.peek(&mut new.buf);
        new.tail = len;
        new.len = len;
        *self = new;
        Ok(())
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn free(&self) -> usize {
        self.capacity() - self.len
    }

    /// Append as many bytes from `src` as will fit. Returns the number copied.
    pub fn write(&mut self, src: &[u8]) -> usize {
        let n = core::cmp::min(src.len(), self.free());
        if n == 0 {
            return 0;
        }
        let mask = self.capacity() - 1;
        let first = core::cmp::min(n, self.capacity() - (self.tail & mask));
        // SAFETY-equivalent: bounds are derived from `mask` + `min`, both safe.
        let tail_off = self.tail & mask;
        if let (Some(dst), Some(s)) = (
            self.buf.get_mut(tail_off..tail_off + first),
            src.get(..first),
        ) {
            dst.copy_from_slice(s);
        }
        if n > first {
            let rem = n - first;
            if let (Some(dst), Some(s)) = (self.buf.get_mut(..rem), src.get(first..first + rem)) {
                dst.copy_from_slice(s);
            }
        }
        self.tail = self.tail.wrapping_add(n);
        self.len += n;
        n
    }

    /// Copy up to `dst.len()` bytes out, advancing the read cursor.
    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        let n = self.peek(dst);
        self.consume(n);
        n
    }

    /// Copy up to `dst.len()` bytes out *without* advancing the cursor.
    pub fn peek(&self, dst: &mut [u8]) -> usize {
        let n = core::cmp::min(dst.len(), self.len);
        if n == 0 {
            return 0;
        }
        let mask = self.capacity() - 1;
        let head_off = self.head & mask;
        let first = core::cmp::min(n, self.capacity() - head_off);
        if let (Some(d), Some(s)) = (
            dst.get_mut(..first),
            self.buf.get(head_off..head_off + first),
        ) {
            d.copy_from_slice(s);
        }
        if n > first {
            let rem = n - first;
            if let (Some(d), Some(s)) = (dst.get_mut(first..first + rem), self.buf.get(..rem)) {
                d.copy_from_slice(s);
            }
        }
        n
    }

    /// Like [`Self::peek`], but starts at `offset` bytes from the read cursor.
    /// Used by the sender to read unsent / in-flight bytes without consuming.
    pub fn peek_at(&self, offset: usize, dst: &mut [u8]) -> usize {
        if offset >= self.len {
            return 0;
        }
        let available = self.len - offset;
        let n = core::cmp::min(dst.len(), available);
        if n == 0 {
            return 0;
        }
        let mask = self.capacity() - 1;
        let start = (self.head.wrapping_add(offset)) & mask;
        let first = core::cmp::min(n, self.capacity() - start);
        if let (Some(d), Some(s)) = (dst.get_mut(..first), self.buf.get(start..start + first)) {
            d.copy_from_slice(s);
        }
        if n > first {
            let rem = n - first;
            if let (Some(d), Some(s)) = (dst.get_mut(first..first + rem), self.buf.get(..rem)) {
                d.copy_from_slice(s);
            }
        }
        n
    }

    /// Write `src` into the free region at `offset` bytes past the write
    /// cursor **without** making it readable. Used to park out-of-order
    /// receive data at its final position: the receive window is exactly the
    /// free region, so any in-window segment has a slot here. Bytes that
    /// would fall past the free region are clipped. Returns bytes written.
    pub fn write_at(&mut self, offset: usize, src: &[u8]) -> usize {
        let free = self.free();
        if offset >= free {
            return 0;
        }
        let n = core::cmp::min(src.len(), free - offset);
        if n == 0 {
            return 0;
        }
        let mask = self.capacity() - 1;
        let start = self.tail.wrapping_add(offset) & mask;
        let first = core::cmp::min(n, self.capacity() - start);
        if let (Some(dst), Some(s)) = (self.buf.get_mut(start..start + first), src.get(..first)) {
            dst.copy_from_slice(s);
        }
        if n > first {
            let rem = n - first;
            if let (Some(dst), Some(s)) = (self.buf.get_mut(..rem), src.get(first..first + rem)) {
                dst.copy_from_slice(s);
            }
        }
        n
    }

    /// Make `n` bytes past the write cursor readable. They must already hold
    /// valid data (written by [`Self::write_at`] or through
    /// [`Self::free_regions`]). Clipped to free space; returns the number of
    /// bytes committed.
    pub fn commit(&mut self, n: usize) -> usize {
        let n = core::cmp::min(n, self.free());
        self.tail = self.tail.wrapping_add(n);
        self.len += n;
        n
    }

    /// The free space past the write cursor, up to `max` bytes, as at most
    /// two slices: the second is empty unless the space wraps the end of the
    /// storage. Bytes written there become readable through [`Self::commit`].
    pub fn free_regions(&mut self, max: usize) -> (&mut [u8], &mut [u8]) {
        let n = core::cmp::min(max, self.free());
        let start = self.tail & (self.capacity() - 1);
        let first = core::cmp::min(n, self.capacity() - start);
        let wrapped = n - first;
        match self.buf.split_at_mut_checked(start) {
            Some((before, after)) => (
                after.get_mut(..first).unwrap_or_default(),
                before.get_mut(..wrapped).unwrap_or_default(),
            ),
            None => (&mut [], &mut []),
        }
    }

    /// The stored bytes as at most two slices: the second is empty unless
    /// they wrap around the end of the storage.
    pub fn stored(&self) -> (&[u8], &[u8]) {
        self.stored_at(0, self.len)
    }

    /// Like [`Self::stored`], but only `n` bytes, from `offset` bytes past
    /// the read cursor on (fewer if there are not as many).
    pub fn stored_at(&self, offset: usize, n: usize) -> (&[u8], &[u8]) {
        let offset = core::cmp::min(offset, self.len);
        let n = core::cmp::min(n, self.len - offset);
        let start = self.head.wrapping_add(offset) & (self.capacity() - 1);
        let first = core::cmp::min(n, self.capacity() - start);
        (
            self.buf.get(start..start + first).unwrap_or_default(),
            self.buf.get(..n - first).unwrap_or_default(),
        )
    }

    /// Drop `n` bytes from the head. Saturates at `len`.
    pub fn consume(&mut self, n: usize) {
        let n = core::cmp::min(n, self.len);
        self.head = self.head.wrapping_add(n);
        self.len -= n;
    }

    /// Discard all stored bytes. Buffer contents are not zeroed (the
    /// previous bytes simply become unreachable as `len` returns to 0);
    /// callers that need the storage zeroed must do so explicitly.
    /// Used when a TCB reverts from `SynRcvd` back to `Listen` so a fresh
    /// connection inherits empty rings without re-allocating.
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::Ring;

    #[test]
    fn write_at_then_commit_reassembles_across_wrap() {
        let mut r: Ring<16> = Ring::new().unwrap();
        // Advance the cursors so the free region wraps the end of storage.
        assert_eq!(r.write(&[0u8; 12]), 12);
        let mut sink = [0u8; 12];
        assert_eq!(r.read(&mut sink), 12);
        // Park bytes 4..10 out of order, then fill 0..4 in order.
        assert_eq!(r.write_at(4, &[4, 5, 6, 7, 8, 9]), 6);
        assert_eq!(r.len(), 0, "parked bytes are not readable yet");
        assert_eq!(r.write(&[0, 1, 2, 3]), 4);
        assert_eq!(r.commit(6), 6);
        let mut out = [0u8; 10];
        assert_eq!(r.read(&mut out), 10);
        assert_eq!(out, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn write_at_clips_to_free_space() {
        let mut r: Ring<8> = Ring::new().unwrap();
        assert_eq!(r.write(&[1, 2, 3]), 3);
        assert_eq!(
            r.write_at(4, &[9; 10]),
            1,
            "only offset 4 of 5 free bytes fits"
        );
        assert_eq!(
            r.write_at(5, &[9]),
            0,
            "offset at/after free space is rejected"
        );
        assert_eq!(r.commit(100), 5, "commit is clipped to free space");
        assert_eq!(r.free(), 0);
    }

    #[test]
    fn free_regions_split_where_the_free_space_wraps() {
        let mut r: Ring<16> = Ring::new().unwrap();
        assert_eq!(r.write(&[0xaa; 12]), 12);
        let mut sink = [0u8; 10];
        assert_eq!(r.read(&mut sink), 10);
        let (a, b) = r.free_regions(100);
        assert_eq!(
            (a.len(), b.len()),
            (4, 10),
            "all 14 free bytes, split at the end"
        );
        a.copy_from_slice(&[1, 2, 3, 4]);
        b[..3].copy_from_slice(&[5, 6, 7]);
        assert_eq!(r.commit(7), 7);
        let mut out = [0u8; 9];
        assert_eq!(r.read(&mut out), 9);
        assert_eq!(out, [0xaa, 0xaa, 1, 2, 3, 4, 5, 6, 7]);
        let (a, b) = r.free_regions(3);
        assert_eq!((a.len(), b.len()), (3, 0), "clipped to max");
    }

    #[test]
    fn stored_splits_where_the_bytes_wrap() {
        let mut r: Ring<8> = Ring::new().unwrap();
        assert_eq!(r.stored(), (&[][..], &[][..]));
        assert_eq!(r.write(&[0; 6]), 6);
        r.consume(5);
        assert_eq!(r.write(&[1, 2, 3, 4, 5]), 5);
        assert_eq!(r.stored(), (&[0, 1, 2][..], &[3, 4, 5][..]));
    }

    /// Random operations against a model of the ring: the stored bytes, and
    /// those parked past the write cursor, by offset.
    #[cfg(feature = "heap-buffers")]
    #[test]
    fn resize_keeps_stored_and_parked_bytes() {
        extern crate std;
        use std::collections::{BTreeMap, VecDeque};
        use std::vec::Vec;

        let mut r: Ring<256> = Ring::with_capacity(16).unwrap();
        let mut stored: VecDeque<u8> = VecDeque::new();
        let mut parked: BTreeMap<usize, u8> = BTreeMap::new();
        let mut x = 1u64;
        let mut below = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) as usize % n
        };
        let (mut larger, mut smaller, mut refused) = (0, 0, 0);
        for step in 0..100_000usize {
            let bytes: Vec<u8> = (0..below(40)).map(|k| (step + 37 * k) as u8).collect();
            let mut advance = 0;
            match below(5) {
                0 => {
                    advance = r.write(&bytes);
                    assert_eq!(advance, bytes.len().min(r.capacity() - stored.len()));
                    stored.extend(&bytes[..advance]);
                }
                1 => {
                    let at = below(r.free() + 2);
                    let n = r.write_at(at, &bytes);
                    assert_eq!(n, bytes.len().min(r.free().saturating_sub(at)));
                    parked.extend((at..).zip(bytes[..n].iter().copied()));
                }
                2 => {
                    advance = (0..).take_while(|at| parked.contains_key(at)).count();
                    assert_eq!(r.commit(advance), advance);
                    stored.extend(parked.values().take(advance));
                }
                3 => {
                    let mut out = [0; 40];
                    let n = r.read(&mut out[..bytes.len()]);
                    assert_eq!(n, bytes.len().min(stored.len()));
                    assert!(stored.drain(..n).eq(out[..n].iter().copied()));
                }
                _ => {
                    let (old, new) = (r.capacity(), 1 << below(9));
                    if r.resize(new).is_ok() {
                        assert_eq!(r.capacity(), new);
                        assert!(new >= stored.len());
                        parked.retain(|at, _| stored.len() + at < new);
                        larger += usize::from(new > old);
                        smaller += usize::from(new < old);
                    } else {
                        assert_eq!(r.capacity(), old, "nothing has changed");
                        assert!(new < stored.len());
                        refused += 1;
                    }
                }
            }
            if advance > 0 {
                let rest = parked.split_off(&advance);
                parked = rest.into_iter().map(|(at, b)| (at - advance, b)).collect();
            }
            assert_eq!(
                (r.len(), r.free()),
                (stored.len(), r.capacity() - stored.len())
            );
            let (a, b) = r.stored();
            assert!(a.iter().chain(b).eq(&stored), "step {step}");
        }
        assert!(
            larger.min(smaller).min(refused) > 500,
            "{larger} {smaller} {refused}"
        );
        assert!(r.resize(0).is_err() && r.resize(48).is_err() && r.resize(512).is_err());
    }
}
