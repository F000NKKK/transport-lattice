//! Borrowed TCP segment parsing without socket or runtime dependencies.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::{Ipv4Address, Ipv6Address};
use transport_lattice_model::checksum::{
    checksum, checksum_segments_with_zeroed_field, ipv4_seed, ipv6_seed,
};

/// TCP sequence number with modulo-2^32 arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sequence(pub u32);

impl Sequence {
    /// Advances by a number of sequence-space bytes.
    pub const fn advance(self, count: u32) -> Self {
        Self(self.0.wrapping_add(count))
    }

    /// Forward modular distance from this number to another.
    pub const fn distance_to(self, other: Self) -> u32 {
        other.0.wrapping_sub(self.0)
    }

    /// Serial comparison; exactly half the sequence space is ambiguous.
    pub fn serial_cmp(self, other: Self) -> Option<core::cmp::Ordering> {
        let distance = self.distance_to(other);
        match distance {
            0 => Some(core::cmp::Ordering::Equal),
            0x8000_0000 => None,
            1..=0x7fff_ffff => Some(core::cmp::Ordering::Less),
            _ => Some(core::cmp::Ordering::Greater),
        }
    }

    /// Tests membership in a half-open forward window shorter than half the space.
    pub const fn in_window(self, start: Self, length: u32) -> bool {
        length < 0x8000_0000 && start.distance_to(self) < length
    }
}

/// A selective acknowledgment block with an exclusive right edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SackBlock {
    /// First acknowledged sequence number.
    pub left: Sequence,
    /// Exclusive end of acknowledged sequence space.
    pub right: Sequence,
}

impl SackBlock {
    /// Returns the block length if it is nonempty and shorter than half the sequence space.
    pub const fn length(self) -> Option<u32> {
        let length = self.left.distance_to(self.right);
        if length == 0 || length >= 0x8000_0000 {
            None
        } else {
            Some(length)
        }
    }
}

/// Iterates over borrowed SACK data without allocating or copying the option.
/// Returns None if the data is empty or contains an incomplete block.
pub fn sack_blocks(data: &[u8]) -> Option<impl ExactSizeIterator<Item = SackBlock> + '_> {
    let (blocks, remainder) = data.as_chunks::<8>();
    if blocks.is_empty() || !remainder.is_empty() {
        return None;
    }
    Some(blocks.iter().map(|block| SackBlock {
        left: Sequence(u32::from_be_bytes([block[0], block[1], block[2], block[3]])),
        right: Sequence(u32::from_be_bytes([block[4], block[5], block[6], block[7]])),
    }))
}

/// Sender sequence-space accounting, independent of buffers and timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendWindow {
    unacknowledged: Sequence,
    next: Sequence,
    advertised: u32,
}

impl SendWindow {
    /// Creates an empty send window at the initial sequence number.
    pub const fn new(initial: Sequence, advertised: u16) -> Self {
        Self {
            unacknowledged: initial,
            next: initial,
            advertised: advertised as u32,
        }
    }

    /// First unacknowledged sequence number.
    pub const fn unacknowledged(&self) -> Sequence {
        self.unacknowledged
    }

    /// Next sequence number available for new data.
    pub const fn next(&self) -> Sequence {
        self.next
    }

    /// Outstanding sequence-space bytes, including SYN and FIN when reserved.
    pub const fn outstanding(&self) -> u32 {
        self.unacknowledged.distance_to(self.next)
    }

    /// Remaining capacity for new sequence-space bytes.
    pub const fn available(&self) -> u32 {
        self.advertised.saturating_sub(self.outstanding())
    }

    /// Applies an already accepted peer window advertisement.
    /// The negotiated scale must be at most 14.
    pub fn set_advertised(&mut self, window: u16, scale: u8) -> bool {
        if scale > 14 {
            return false;
        }
        self.advertised = u32::from(window) << scale;
        true
    }

    /// Reserves new sequence space, returning its start without changing state on failure.
    pub fn reserve(&mut self, count: u32) -> Option<Sequence> {
        if count > self.available() {
            return None;
        }
        let start = self.next;
        self.next = start.advance(count);
        Some(start)
    }

    /// Applies a cumulative ACK within the outstanding range.
    /// Returns newly acknowledged bytes, or None for an ACK outside that range.
    pub fn acknowledge(&mut self, ack: Sequence) -> Option<u32> {
        let count = self.unacknowledged.distance_to(ack);
        if count > self.outstanding() {
            return None;
        }
        self.unacknowledged = ack;
        Some(count)
    }
}

/// Receive sequence-space accounting for contiguous data.
/// Buffer ownership and out-of-order storage are managed separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveWindow {
    next: Sequence,
    available: u32,
}

impl ReceiveWindow {
    /// Creates a receive window with a capacity shorter than half the sequence space.
    pub const fn new(next: Sequence, capacity: u32) -> Option<Self> {
        if capacity >= 0x8000_0000 {
            return None;
        }
        Some(Self {
            next,
            available: capacity,
        })
    }

    /// Next expected sequence number.
    pub const fn next(&self) -> Sequence {
        self.next
    }

    /// Remaining receive capacity.
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Tests segment acceptability using the TCP endpoint rules.
    /// Length includes SYN and FIN when present.
    pub const fn accepts(&self, start: Sequence, length: u32) -> bool {
        if length >= 0x8000_0000 {
            return false;
        }
        if self.available == 0 {
            return length == 0 && start.0 == self.next.0;
        }
        start.in_window(self.next, self.available)
            || (length != 0
                && start
                    .advance(length - 1)
                    .in_window(self.next, self.available))
    }

    /// Consumes contiguous sequence space without exceeding available capacity.
    pub fn consume(&mut self, start: Sequence, length: u32) -> bool {
        if start != self.next || length > self.available {
            return false;
        }
        self.next = self.next.advance(length);
        self.available -= length;
        true
    }

    /// Restores capacity after the application releases receive storage.
    /// Rejects overflow and ambiguous window sizes without modifying state.
    pub fn release(&mut self, length: u32) -> bool {
        let Some(available) = self.available.checked_add(length) else {
            return false;
        };
        if available >= 0x8000_0000 {
            return false;
        }
        self.available = available;
        true
    }
}

/// Integer RTT estimator following RFC 6298 smoothing and timeout backoff.
/// All times are expressed in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttEstimator {
    smoothed: Option<u32>,
    variation: u32,
    timeout: u32,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RttEstimator {
    /// Creates an estimator with the initial one-second retransmission timeout.
    pub const fn new() -> Self {
        Self {
            smoothed: None,
            variation: 0,
            timeout: 1000,
        }
    }

    /// Smoothed round-trip time, if a sample has been recorded.
    pub const fn smoothed(&self) -> Option<u32> {
        self.smoothed
    }

    /// Current retransmission timeout in milliseconds.
    pub const fn timeout(&self) -> u32 {
        self.timeout
    }

    /// Records an unambiguous RTT sample.
    /// The caller must exclude ambiguous retransmission samples (Karn's algorithm).
    pub fn sample(&mut self, milliseconds: u32) {
        let sample = milliseconds.max(1);
        let smoothed = if let Some(previous) = self.smoothed {
            let error = previous.abs_diff(sample);
            self.variation = ((3 * u64::from(self.variation) + u64::from(error)) / 4) as u32;
            ((7 * u64::from(previous) + u64::from(sample)) / 8) as u32
        } else {
            self.variation = sample / 2;
            sample
        };
        self.smoothed = Some(smoothed);
        self.timeout = smoothed
            .saturating_add(self.variation.saturating_mul(4).max(1))
            .clamp(1000, 60_000);
    }

    /// Doubles the timeout after expiry, capped at sixty seconds.
    pub fn backoff(&mut self) {
        self.timeout = self.timeout.saturating_mul(2).min(60_000);
    }
}

/// Retransmission timer driven by caller-supplied monotonic milliseconds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RetransmissionTimer {
    deadline: Option<u64>,
}

impl RetransmissionTimer {
    /// Returns the current deadline, if armed.
    pub const fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    /// Arms the timer only if it is not already running.
    pub fn arm(&mut self, now: u64, rtt: &RttEstimator) {
        if self.deadline.is_none() {
            self.restart(now, rtt);
        }
    }

    /// Restarts the timer after acknowledgment of new data.
    pub fn restart(&mut self, now: u64, rtt: &RttEstimator) {
        self.deadline = Some(now.saturating_add(u64::from(rtt.timeout())));
    }

    /// Disarms the timer when no data remains outstanding.
    pub fn disarm(&mut self) {
        self.deadline = None;
    }

    /// Reports whether the timer has expired.
    pub fn expired(&self, now: u64) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }

    /// Records a timeout and rearms after the caller schedules retransmission.
    /// Returns false without changing either component if the timer is not due.
    pub fn on_timeout(&mut self, now: u64, rtt: &mut RttEstimator) -> bool {
        if !self.expired(now) {
            return false;
        }
        rtt.backoff();
        self.restart(now, rtt);
        true
    }
}

/// Contiguous receive engine with caller-owned payload storage.
pub mod receiver {
    use super::{ReceiveWindow, Sequence};

    /// Tracks accepted bytes and application consumption independently of I/O.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Receiver {
        window: ReceiveWindow,
        buffered: u32,
    }

    impl Receiver {
        /// Creates a receiver with a fixed storage capacity.
        pub const fn new(next: Sequence, capacity: u32) -> Option<Self> {
            match ReceiveWindow::new(next, capacity) {
                Some(window) => Some(Self {
                    window,
                    buffered: 0,
                }),
                None => None,
            }
        }

        /// Current cumulative acknowledgment.
        pub const fn next(&self) -> Sequence {
            self.window.next()
        }

        /// Available storage capacity.
        pub const fn available(&self) -> u32 {
            self.window.available()
        }

        /// Bytes accepted but not yet released by the application.
        pub const fn buffered(&self) -> u32 {
            self.buffered
        }

        /// Returns the novel contiguous portion of a segment without copying.
        /// Duplicate prefixes are skipped; gaps and ambiguous spans are rejected.
        /// Call commit only after storing the returned bytes successfully.
        pub fn plan<'a>(&self, start: Sequence, payload: &'a [u8]) -> Option<&'a [u8]> {
            let length = u32::try_from(payload.len()).ok()?;
            if length >= 0x8000_0000 {
                return None;
            }
            let skip = start.distance_to(self.next());
            if skip > length {
                return None;
            }
            let count = (length - skip).min(self.available());
            Some(&payload[skip as usize..(skip + count) as usize])
        }

        /// Commits contiguous bytes after successful storage.
        pub fn commit(&mut self, start: Sequence, length: u32) -> bool {
            if !self.window.consume(start, length) {
                return false;
            }
            self.buffered += length;
            true
        }

        /// Releases only bytes previously committed to application storage.
        pub fn release(&mut self, length: u32) -> bool {
            if length > self.buffered || !self.window.release(length) {
                return false;
            }
            self.buffered -= length;
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn trims_duplicate_prefix_across_wrap_without_copying() {
            let mut receiver = Receiver::new(Sequence(0), 3).unwrap();
            let bytes = [1, 2, 3, 4, 5, 6];
            let accepted = receiver.plan(Sequence(u32::MAX - 1), &bytes).unwrap();
            assert_eq!(accepted, &[3, 4, 5]);
            assert_eq!(accepted.as_ptr(), bytes[2..].as_ptr());
            assert!(receiver.commit(Sequence(0), 3));
            assert_eq!(receiver.next(), Sequence(3));
            assert_eq!(receiver.available(), 0);
            assert!(!receiver.release(4));
            assert!(receiver.release(2));
            assert_eq!(receiver.buffered(), 1);
            assert_eq!(receiver.available(), 2);
        }

        #[test]
        fn rejects_gaps_and_failed_commits_without_mutation() {
            let mut receiver = Receiver::new(Sequence(10), 4).unwrap();
            let original = receiver;
            assert_eq!(receiver.plan(Sequence(11), &[1, 2]), None);
            assert!(!receiver.commit(Sequence(11), 2));
            assert!(!receiver.commit(Sequence(10), 5));
            assert!(!receiver.release(1));
            assert_eq!(receiver, original);
        }
    }
}

/// Out-of-order receive metadata for caller-owned sequence-indexed storage.
pub mod reorder {
    use super::{SackBlock, Sequence, scoreboard::Scoreboard};

    /// Receive accounting with out-of-order ranges and external payload storage.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ReceiveQueue<const N: usize> {
        queue: Reorder<N>,
        capacity: u32,
        buffered: u32,
        finished: bool,
    }

    impl<const N: usize> ReceiveQueue<N> {
        /// Creates a queue with a fixed capacity shorter than half the sequence space.
        pub const fn new(next: Sequence, capacity: u32) -> Option<Self> {
            if capacity >= 0x8000_0000 {
                return None;
            }
            Some(Self {
                queue: Reorder::new(next),
                capacity,
                buffered: 0,
                finished: false,
            })
        }

        /// Cumulative ACK for committed data.
        pub const fn next(&self) -> Sequence {
            self.queue.base
        }

        /// Advertisable sequence span, including already stored out-of-order bytes.
        pub const fn window(&self) -> u32 {
            if self.finished {
                0
            } else {
                self.capacity - self.buffered
            }
        }

        /// Contiguous bytes waiting for application consumption.
        pub const fn buffered(&self) -> u32 {
            self.buffered
        }

        /// Remaining physically unused storage.
        pub fn free(&self) -> u32 {
            self.window()
                - self
                    .queue
                    .blocks()
                    .map(|b| b.left.distance_to(b.right))
                    .sum::<u32>()
        }

        /// Returns committed out-of-order blocks for SACK selection.
        pub fn blocks(&self) -> impl ExactSizeIterator<Item = SackBlock> + '_ {
            self.queue.blocks()
        }

        /// Consumes an in-order FIN without charging payload storage.
        /// Out-of-order FINs must be retried after missing data arrives.
        pub fn finish(&mut self, sequence: Sequence) -> bool {
            if self.finished
                || sequence != self.next()
                || self.window() == 0
                || self.blocks().len() != 0
            {
                return false;
            }
            self.queue = Reorder::new(sequence.advance(1));
            self.finished = true;
            true
        }

        /// Whether the peer's byte stream has ended.
        pub const fn finished(&self) -> bool {
            self.finished
        }

        /// Plans a clipped receive range and visits only previously unstored bytes.
        /// The returned range can be committed after all writes succeed.
        /// A rejected range never invokes the callback.
        pub fn plan<'a>(
            &self,
            start: Sequence,
            payload: &'a [u8],
            mut visit: impl FnMut(Sequence, &'a [u8]),
        ) -> Option<SackBlock> {
            let length = u32::try_from(payload.len()).ok()?;
            if length == 0 || length >= 0x8000_0000 {
                return None;
            }
            let base = self.next();
            let offset = base.distance_to(start);
            let (left, skip) = if offset < 0x8000_0000 {
                (offset, 0)
            } else {
                (0, start.distance_to(base))
            };
            if skip >= length || left >= self.window() {
                return None;
            }
            let right = left + (length - skip).min(self.window() - left);
            let block = SackBlock {
                left: base.advance(left),
                right: base.advance(right),
            };
            if !self.queue.ranges.can_insert(block, self.window()) {
                return None;
            }
            let mut cursor = left;
            for stored in self.blocks() {
                let a = base.distance_to(stored.left);
                let b = base.distance_to(stored.right);
                if b <= cursor {
                    continue;
                }
                if a >= right {
                    break;
                }
                if a > cursor {
                    visit(
                        base.advance(cursor),
                        &payload[(skip + cursor - left) as usize..(skip + a - left) as usize],
                    );
                }
                cursor = cursor.max(b).min(right);
            }
            if cursor < right {
                visit(
                    base.advance(cursor),
                    &payload[(skip + cursor - left) as usize..(skip + right - left) as usize],
                );
            }
            Some(block)
        }

        /// Commits a range already stored by the caller, preserving existing bytes.
        /// Returns newly contiguous bytes. Invalid ranges leave state unchanged.
        pub fn commit(&mut self, block: SackBlock) -> Option<u32> {
            let window = self.window();
            if !self.queue.record(block, window) {
                return None;
            }
            let length = self.queue.drain(window);
            self.buffered += length;
            Some(length)
        }

        /// Releases contiguous bytes consumed by the application.
        pub fn release(&mut self, length: u32) -> bool {
            if length > self.buffered {
                return false;
            }
            self.buffered -= length;
            true
        }
    }

    /// Tracks committed receive ranges within a bounded sequence window.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Reorder<const N: usize> {
        base: Sequence,
        ranges: Scoreboard<N>,
    }

    impl<const N: usize> Reorder<N> {
        /// Creates empty metadata at the next expected sequence.
        pub const fn new(base: Sequence) -> Self {
            Self {
                base,
                ranges: Scoreboard::new(base),
            }
        }

        /// Records a range after the caller has successfully stored its bytes.
        /// Overlapping bytes must be preserved by the storage provider.
        pub fn record(&mut self, block: SackBlock, window: u32) -> bool {
            self.ranges.insert(block, window)
        }

        /// Returns the cumulative ACK without consuming metadata.
        pub fn acknowledgment(&self) -> Sequence {
            self.base.advance(self.ranges.contiguous())
        }

        /// Returns the stored ranges for SACK selection by the caller.
        pub fn blocks(&self) -> impl ExactSizeIterator<Item = SackBlock> + '_ {
            self.ranges.blocks()
        }

        /// Removes the contiguous prefix after delivery to the application.
        pub fn drain(&mut self, window: u32) -> u32 {
            let length = self.ranges.contiguous();
            let next = self.base.advance(length);
            if !self.ranges.advance(next, window) {
                return 0;
            }
            self.base = next;
            length
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn fin_consumes_sequence_without_consuming_storage() {
            let mut queue = ReceiveQueue::<2>::new(Sequence(u32::MAX - 1), 8).unwrap();
            assert!(!queue.finish(Sequence(u32::MAX)));
            assert_eq!(
                queue.commit(SackBlock {
                    left: Sequence(u32::MAX - 1),
                    right: Sequence(u32::MAX),
                }),
                Some(1)
            );
            assert!(queue.finish(Sequence(u32::MAX)));
            assert_eq!(queue.next(), Sequence(0));
            assert!(queue.finished());
            assert_eq!(queue.buffered(), 1);
            assert!(!queue.finish(Sequence(0)));
            assert!(queue.release(1));
            assert_eq!(queue.window(), 0);
        }

        #[test]
        fn plan_visits_only_novel_bytes() {
            let mut queue = ReceiveQueue::<2>::new(Sequence(100), 8).unwrap();
            assert_eq!(
                queue.commit(SackBlock {
                    left: Sequence(102),
                    right: Sequence(104)
                }),
                Some(0)
            );
            let payload = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
            let mut calls = 0;
            let block = queue
                .plan(Sequence(98), &payload, |seq, bytes| {
                    match calls {
                        0 => {
                            assert_eq!(seq, Sequence(100));
                            assert_eq!(bytes, &payload[2..4]);
                            assert_eq!(bytes.as_ptr(), payload[2..].as_ptr());
                        }
                        1 => {
                            assert_eq!(seq, Sequence(104));
                            assert_eq!(bytes, &payload[6..]);
                        }
                        _ => panic!("unexpected write"),
                    }
                    calls += 1;
                })
                .unwrap();
            assert_eq!(calls, 2);
            assert_eq!(queue.commit(block), Some(8));
            assert_eq!(queue.free(), 0);
        }

        #[test]
        fn queue_accounts_for_overlap_and_gap_closure() {
            let mut queue = ReceiveQueue::<2>::new(Sequence(100), 12).unwrap();
            let block = |left, right| SackBlock {
                left: Sequence(left),
                right: Sequence(right),
            };
            assert_eq!(queue.commit(block(104, 108)), Some(0));
            assert_eq!(queue.free(), 8);
            assert_eq!(queue.commit(block(106, 110)), Some(0));
            assert_eq!(queue.free(), 6);
            assert_eq!(queue.commit(block(100, 104)), Some(10));
            assert_eq!(queue.next(), Sequence(110));
            assert_eq!(queue.buffered(), 10);
            assert_eq!(queue.window(), 2);
            assert_eq!(queue.free(), 2);
            assert!(!queue.release(11));
            assert!(queue.release(6));
            assert_eq!(queue.window(), 8);
            assert_eq!(queue.free(), 8);
        }

        #[test]
        fn gap_closure_across_wrap() {
            let base = Sequence(u32::MAX - 3);
            let mut queue = Reorder::<2>::new(base);
            let block = |a, b| SackBlock {
                left: base.advance(a),
                right: base.advance(b),
            };
            assert!(queue.record(block(4, 8), 16));
            assert_eq!(queue.acknowledgment(), base);
            assert_eq!(queue.blocks().next(), Some(block(4, 8)));
            assert!(queue.record(block(0, 4), 16));
            assert_eq!(queue.acknowledgment(), base.advance(8));
            assert_eq!(queue.drain(16), 8);
            assert_eq!(queue.blocks().len(), 0);
            assert_eq!(queue.acknowledgment(), base.advance(8));
        }

        #[test]
        fn capacity_failure_preserves_metadata() {
            let mut queue = Reorder::<1>::new(Sequence(10));
            assert!(queue.record(
                SackBlock {
                    left: Sequence(12),
                    right: Sequence(14)
                },
                10
            ));
            let original = queue;
            assert!(!queue.record(
                SackBlock {
                    left: Sequence(16),
                    right: Sequence(18)
                },
                10
            ));
            assert_eq!(queue, original);
        }
    }
}

/// TCP connection lifecycle, independent of packet storage and I/O.
pub mod lifecycle {
    /// TCP connection state.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        /// No connection.
        #[default]
        Closed,
        /// Awaiting an incoming SYN.
        Listen,
        /// Active open awaiting peer SYN.
        SynSent,
        /// Awaiting acknowledgment of local SYN.
        SynReceived,
        /// Bidirectional data transfer.
        Established,
        /// Local FIN sent but not acknowledged.
        FinWait1,
        /// Local FIN acknowledged, awaiting peer FIN.
        FinWait2,
        /// Peer FIN received, local side still open.
        CloseWait,
        /// Both FINs exchanged, local FIN not acknowledged.
        Closing,
        /// Passive close awaiting acknowledgment of local FIN.
        LastAck,
        /// Waiting for the time-wait interval to expire.
        TimeWait,
    }

    /// Validated lifecycle event, not a raw incoming packet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        /// Begin active open.
        Connect,
        /// Begin passive open.
        Listen,
        /// Accept a peer SYN without acknowledgment of our SYN.
        Syn,
        /// Accept a peer SYN acknowledging our SYN.
        SynAck,
        /// Acknowledge our outstanding SYN or FIN.
        ControlAck,
        /// Accept an in-order peer FIN.
        Fin,
        /// Accept a peer FIN that also acknowledges our FIN.
        FinAck,
        /// Application requests orderly close.
        Close,
        /// Abort or accept a validated reset.
        Abort,
        /// Expire the time-wait interval.
        TimeWaitExpired,
    }

    /// Control action requested by a lifecycle transition.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Action {
        /// No control segment required.
        None,
        /// Send SYN.
        Syn,
        /// Send SYN with ACK.
        SynAck,
        /// Send ACK.
        Ack,
        /// Send FIN with ACK.
        FinAck,
    }

    impl State {
        /// Applies a validated event; unsupported transitions leave state unchanged.
        /// Packet acceptability, sequence accounting and timers belong to the caller.
        pub fn transition(&mut self, event: Event) -> Option<Action> {
            use Action as A;
            use Event as E;
            use State as S;
            let (next, action) = match (*self, event) {
                (_, E::Abort) => (S::Closed, A::None),
                (S::Closed, E::Connect) => (S::SynSent, A::Syn),
                (S::Closed, E::Listen) => (S::Listen, A::None),
                (S::Listen, E::Syn) => (S::SynReceived, A::SynAck),
                (S::Listen | S::SynSent, E::Close) => (S::Closed, A::None),
                (S::SynSent, E::Syn) => (S::SynReceived, A::SynAck),
                (S::SynSent, E::SynAck) => (S::Established, A::Ack),
                (S::SynReceived, E::ControlAck) => (S::Established, A::None),
                (S::SynReceived | S::Established, E::Close) => (S::FinWait1, A::FinAck),
                (S::Established, E::Fin) => (S::CloseWait, A::Ack),
                (S::CloseWait, E::Close) => (S::LastAck, A::FinAck),
                (S::FinWait1, E::ControlAck) => (S::FinWait2, A::None),
                (S::FinWait1, E::Fin) => (S::Closing, A::Ack),
                (S::FinWait1, E::FinAck) | (S::FinWait2, E::Fin | E::FinAck) => {
                    (S::TimeWait, A::Ack)
                }
                (S::Closing, E::ControlAck) => (S::TimeWait, A::None),
                (S::LastAck, E::ControlAck) => (S::Closed, A::None),
                (S::TimeWait, E::Fin | E::FinAck) => (S::TimeWait, A::Ack),
                (S::TimeWait, E::TimeWaitExpired) => (S::Closed, A::None),
                _ => return None,
            };
            *self = next;
            Some(action)
        }
    }

    /// One outstanding sequence-consuming control flag.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Control {
        /// Synchronize sequence numbers.
        Syn,
        /// Finish the local byte stream.
        Fin,
    }

    /// Typed retransmission request, separating payload from control sequence space.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Retransmit {
        /// Retransmit a range from caller-owned payload storage.
        Data {
            /// First sequence number.
            start: super::Sequence,
            /// Number of payload bytes.
            length: u32,
        },
        /// Retransmit a sequence-consuming control flag without payload.
        Control {
            /// Original control sequence number.
            sequence: super::Sequence,
            /// Flag to transmit.
            flag: Control,
        },
    }

    /// Tracks a committed SYN or FIN independently of payload storage.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct ControlFlight {
        pending: Option<(super::Sequence, Control)>,
    }

    impl ControlFlight {
        /// Records a control transmission after successful output.
        /// Repeated transmission of the same flag and sequence is idempotent.
        pub fn sent(&mut self, sequence: super::Sequence, control: Control) -> bool {
            let entry = (sequence, control);
            if let Some(pending) = self.pending {
                return pending == entry;
            }
            self.pending = Some(entry);
            true
        }

        /// Returns the outstanding control flag and its original sequence.
        pub const fn pending(&self) -> Option<(super::Sequence, Control)> {
            self.pending
        }

        /// Classifies a retransmission range, splitting it before a control byte.
        /// The caller supplies a validated outstanding range shorter than half
        /// the sequence space.
        pub fn classify(&self, start: super::Sequence, length: u32) -> Option<Retransmit> {
            if length == 0 || length >= 0x8000_0000 {
                return None;
            }
            if let Some((sequence, flag)) = self.pending {
                let offset = start.distance_to(sequence);
                if offset == 0 {
                    return Some(Retransmit::Control { sequence, flag });
                }
                if offset < length {
                    return Some(Retransmit::Data {
                        start,
                        length: offset,
                    });
                }
            }
            Some(Retransmit::Data { start, length })
        }

        /// Accepts the exact acknowledgment of the control byte.
        /// The caller validates the cumulative ACK against the send window first.
        pub fn acknowledge(&mut self, ack: super::Sequence) -> Option<Control> {
            let (sequence, control) = self.pending?;
            if ack != sequence.advance(1) {
                return None;
            }
            self.pending = None;
            Some(control)
        }
    }

    /// Lifecycle state with an explicit, caller-configured TIME-WAIT interval.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TimedState {
        state: State,
        duration: u64,
        deadline: Option<u64>,
    }

    impl TimedState {
        /// Creates a closed lifecycle with a nonzero TIME-WAIT duration in milliseconds.
        pub const fn new(duration: u64) -> Option<Self> {
            if duration == 0 {
                return None;
            }
            Some(Self {
                state: State::Closed,
                duration,
                deadline: None,
            })
        }

        /// Returns the current lifecycle state.
        pub const fn state(&self) -> State {
            self.state
        }

        /// Returns the TIME-WAIT expiration deadline.
        pub const fn deadline(&self) -> Option<u64> {
            self.deadline
        }

        /// Applies a validated event, restarting TIME-WAIT on a repeated FIN.
        /// Expiration is accepted only when the deadline has elapsed.
        pub fn transition(&mut self, event: Event, now: u64) -> Option<Action> {
            if event == Event::TimeWaitExpired
                && !self.deadline.is_some_and(|deadline| now >= deadline)
            {
                return None;
            }
            let action = self.state.transition(event)?;
            self.deadline = if self.state == State::TimeWait {
                Some(now.saturating_add(self.duration))
            } else {
                None
            };
            Some(action)
        }

        /// Expires TIME-WAIT if due.
        pub fn poll(&mut self, now: u64) -> bool {
            self.transition(Event::TimeWaitExpired, now).is_some()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn retransmission_splits_payload_before_wrapped_fin() {
            use super::super::Sequence;

            let mut flight = ControlFlight::default();
            assert!(flight.sent(Sequence(0), Control::Fin));
            let start = Sequence(u32::MAX - 1);
            assert_eq!(
                flight.classify(start, 3),
                Some(Retransmit::Data { start, length: 2 })
            );
            assert_eq!(
                flight.classify(Sequence(0), 1),
                Some(Retransmit::Control {
                    sequence: Sequence(0),
                    flag: Control::Fin,
                })
            );
            assert_eq!(flight.classify(start, 0), None);
            assert_eq!(flight.classify(start, 0x8000_0000), None);
        }

        #[test]
        fn control_flight_wrap_and_retransmission() {
            use super::super::Sequence;

            let mut flight = ControlFlight::default();
            assert!(flight.sent(Sequence(u32::MAX), Control::Syn));
            assert!(flight.sent(Sequence(u32::MAX), Control::Syn));
            assert!(!flight.sent(Sequence(0), Control::Fin));
            assert_eq!(flight.acknowledge(Sequence(u32::MAX)), None);
            assert_eq!(flight.acknowledge(Sequence(1)), None);
            assert_eq!(flight.acknowledge(Sequence(0)), Some(Control::Syn));
            assert_eq!(flight.pending(), None);
            assert!(flight.sent(Sequence(42), Control::Fin));
            assert_eq!(flight.acknowledge(Sequence(43)), Some(Control::Fin));
        }

        #[test]
        fn time_wait_restarts_on_repeated_fin() {
            let mut state = TimedState::new(120_000).unwrap();
            assert!(TimedState::new(0).is_none());
            assert_eq!(state.transition(Event::Connect, 0), Some(Action::Syn));
            assert_eq!(state.transition(Event::SynAck, 1), Some(Action::Ack));
            assert_eq!(state.transition(Event::Close, 2), Some(Action::FinAck));
            assert_eq!(state.transition(Event::FinAck, 3), Some(Action::Ack));
            assert_eq!(state.deadline(), Some(120_003));
            assert!(!state.poll(120_002));
            assert_eq!(state.transition(Event::Fin, 120_002), Some(Action::Ack));
            assert_eq!(state.deadline(), Some(240_002));
            assert!(!state.poll(120_003));
            assert!(state.poll(240_002));
            assert_eq!(state.state(), State::Closed);
            assert_eq!(state.deadline(), None);
        }

        #[test]
        fn active_open_and_simultaneous_close() {
            let mut state = State::Closed;
            assert_eq!(state.transition(Event::Connect), Some(Action::Syn));
            assert_eq!(state.transition(Event::SynAck), Some(Action::Ack));
            assert_eq!(state, State::Established);
            assert_eq!(state.transition(Event::Close), Some(Action::FinAck));
            assert_eq!(state.transition(Event::Fin), Some(Action::Ack));
            assert_eq!(state, State::Closing);
            assert_eq!(state.transition(Event::ControlAck), Some(Action::None));
            assert_eq!(state, State::TimeWait);
            assert_eq!(state.transition(Event::Fin), Some(Action::Ack));
            assert_eq!(state.transition(Event::TimeWaitExpired), Some(Action::None));
            assert_eq!(state, State::Closed);
        }

        #[test]
        fn passive_open_and_close() {
            let mut state = State::Closed;
            assert_eq!(state.transition(Event::Listen), Some(Action::None));
            assert_eq!(state.transition(Event::Syn), Some(Action::SynAck));
            assert_eq!(state.transition(Event::ControlAck), Some(Action::None));
            assert_eq!(state.transition(Event::Fin), Some(Action::Ack));
            assert_eq!(state, State::CloseWait);
            assert_eq!(state.transition(Event::Close), Some(Action::FinAck));
            assert_eq!(state, State::LastAck);
            assert_eq!(state.transition(Event::ControlAck), Some(Action::None));
            assert_eq!(state, State::Closed);
            assert_eq!(state.transition(Event::Fin), None);
            assert_eq!(state, State::Closed);
        }
    }
}

/// Allocation-free tracking of outstanding contiguous TCP sequence space.
pub mod retransmission {
    use super::Sequence;

    /// Outstanding transmission metadata; payload storage is external.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Flight {
        /// First outstanding sequence number.
        pub start: Sequence,
        /// Outstanding sequence-space length.
        pub length: u32,
        /// Original transmission time in monotonic milliseconds.
        pub sent_at: u64,
        /// Whether any part has been retransmitted.
        pub retransmitted: bool,
    }

    /// Tracks a bounded contiguous flight and conservative Karn RTT eligibility.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Tracker {
        flight: Option<Flight>,
    }

    impl Tracker {
        /// Returns current outstanding metadata.
        pub const fn flight(&self) -> Option<Flight> {
            self.flight
        }

        /// Records a new contiguous transmission, rejecting ambiguous sequence spans.
        pub fn sent(&mut self, start: Sequence, length: u32, now: u64) -> bool {
            if length == 0 || length >= 0x8000_0000 {
                return false;
            }
            if let Some(flight) = &mut self.flight {
                if flight.start.advance(flight.length) != start || now < flight.sent_at {
                    return false;
                }
                let Some(total) = flight.length.checked_add(length) else {
                    return false;
                };
                if total >= 0x8000_0000 {
                    return false;
                }
                flight.length = total;
            } else {
                self.flight = Some(Flight {
                    start,
                    length,
                    sent_at: now,
                    retransmitted: false,
                });
            }
            true
        }

        /// Returns the oldest outstanding range limited to the requested segment size.
        /// Marks the flight RTT-ineligible only when a nonempty range is selected.
        pub fn retransmit(&mut self, maximum: u32) -> Option<(Sequence, u32)> {
            let flight = self.flight.as_mut()?;
            if maximum == 0 {
                return None;
            }
            flight.retransmitted = true;
            Some((flight.start, flight.length.min(maximum)))
        }

        /// Applies a cumulative ACK, returning newly acknowledged sequence bytes.
        /// A sample is returned only when the entire flight is acknowledged without retransmission.
        pub fn acknowledge(&mut self, ack: Sequence, now: u64) -> Option<(u32, Option<u32>)> {
            let flight = self.flight.as_mut()?;
            let count = flight.start.distance_to(ack);
            if count > flight.length || now < flight.sent_at {
                return None;
            }
            if count == flight.length {
                let sample = if flight.retransmitted {
                    None
                } else {
                    Some(u32::try_from(now - flight.sent_at).unwrap_or(u32::MAX))
                };
                self.flight = None;
                return Some((count, sample));
            }
            flight.start = ack;
            flight.length -= count;
            // A partial ACK makes the original timestamp unsuitable for later samples.
            if count != 0 {
                flight.retransmitted = true;
            }
            Some((count, None))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn wrapping_flight_and_partial_ack() {
            let mut tracker = Tracker::default();
            assert!(tracker.sent(Sequence(u32::MAX - 3), 4, 10));
            assert!(tracker.sent(Sequence(0), 8, 11));
            let original = tracker;
            assert!(!tracker.sent(Sequence(9), 1, 12));
            assert_eq!(tracker.acknowledge(Sequence(9), 20), None);
            assert_eq!(tracker, original);
            assert_eq!(tracker.acknowledge(Sequence(2), 20), Some((6, None)));
            assert_eq!(tracker.retransmit(4), Some((Sequence(2), 4)));
            assert_eq!(tracker.acknowledge(Sequence(8), 30), Some((6, None)));
            assert_eq!(tracker.flight(), None);
        }

        #[test]
        fn clean_flight_produces_rtt_sample() {
            let mut tracker = Tracker::default();
            assert!(tracker.sent(Sequence(10), 20, 100));
            assert_eq!(tracker.retransmit(0), None);
            assert_eq!(tracker.acknowledge(Sequence(10), 110), Some((0, None)));
            assert_eq!(tracker.acknowledge(Sequence(30), 125), Some((20, Some(25))));
        }
    }
}

/// Bounded selective acknowledgment tracking relative to a cumulative ACK.
pub mod scoreboard {
    use super::{SackBlock, Sequence};

    /// Sorted, merged SACK ranges stored inline without payload ownership.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Scoreboard<const N: usize> {
        base: Sequence,
        ranges: [(u32, u32); N],
        used: usize,
    }

    impl<const N: usize> Scoreboard<N> {
        /// Creates an empty scoreboard at the cumulative ACK.
        pub const fn new(base: Sequence) -> Self {
            Self {
                base,
                ranges: [(0, 0); N],
                used: 0,
            }
        }

        /// Checks whether a block can be inserted without changing metadata.
        pub fn can_insert(&self, block: SackBlock, outstanding: u32) -> bool {
            let start = self.base.distance_to(block.left);
            let end = self.base.distance_to(block.right);
            if outstanding >= 0x8000_0000 || start >= end || end > outstanding {
                return false;
            }
            if self.used < N {
                return true;
            }
            let first = self.ranges[..self.used].partition_point(|r| r.1 < start);
            first < self.used && self.ranges[first].0 <= end
        }

        /// Records a SACK block entirely within outstanding sequence space.
        /// Invalid blocks and exhausted capacity leave the scoreboard unchanged.
        pub fn insert(&mut self, block: SackBlock, outstanding: u32) -> bool {
            let start = self.base.distance_to(block.left);
            let end = self.base.distance_to(block.right);
            if outstanding >= 0x8000_0000 || start >= end || end > outstanding {
                return false;
            }
            let first = self.ranges[..self.used].partition_point(|r| r.1 < start);
            let mut last = first;
            let mut merged = (start, end);
            while last < self.used && self.ranges[last].0 <= merged.1 {
                merged.0 = merged.0.min(self.ranges[last].0);
                merged.1 = merged.1.max(self.ranges[last].1);
                last += 1;
            }
            if first == last && self.used == N {
                return false;
            }
            if last < self.used && last != first + 1 {
                self.ranges.copy_within(last..self.used, first + 1);
            }
            self.ranges[first] = merged;
            self.used = self.used - (last - first) + 1;
            true
        }

        /// Iterates over merged ranges in ascending sequence order.
        pub fn blocks(&self) -> impl ExactSizeIterator<Item = SackBlock> + '_ {
            self.ranges[..self.used]
                .iter()
                .map(|&(start, end)| SackBlock {
                    left: self.base.advance(start),
                    right: self.base.advance(end),
                })
        }

        /// Returns the length of the contiguous prefix.
        pub fn contiguous(&self) -> u32 {
            if self.used != 0 && self.ranges[0].0 == 0 {
                self.ranges[0].1
            } else {
                0
            }
        }

        /// Advances the cumulative ACK, trimming or removing acknowledged ranges.
        pub fn advance(&mut self, ack: Sequence, outstanding: u32) -> bool {
            let count = self.base.distance_to(ack);
            if outstanding >= 0x8000_0000 || count > outstanding {
                return false;
            }
            if count == 0 {
                return true;
            }
            let first = self.ranges[..self.used].partition_point(|r| r.1 <= count);
            if first != 0 && first < self.used {
                self.ranges.copy_within(first..self.used, 0);
            }
            self.used -= first;
            for range in &mut self.ranges[..self.used] {
                range.0 = range.0.saturating_sub(count);
                range.1 -= count;
            }
            self.base = ack;
            true
        }

        /// Returns the first unsacked range, bounded by the outstanding length and MSS.
        /// This is a candidate range, not a loss-detection decision.
        pub fn first_gap(&self, outstanding: u32, maximum: u32) -> Option<(Sequence, u32)> {
            if outstanding >= 0x8000_0000 || maximum == 0 {
                return None;
            }
            let mut cursor = 0;
            for &(start, end) in &self.ranges[..self.used] {
                if start > cursor {
                    let length = start.min(outstanding).saturating_sub(cursor).min(maximum);
                    return (length != 0).then(|| (self.base.advance(cursor), length));
                }
                cursor = cursor.max(end);
            }
            let length = outstanding.saturating_sub(cursor).min(maximum);
            (length != 0).then(|| (self.base.advance(cursor), length))
        }

        /// Clears selective acknowledgments after an RTO (the peer may renege).
        pub fn clear(&mut self) {
            self.used = 0;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn merge_wrap_trim_and_capacity() {
            let base = Sequence(u32::MAX - 7);
            let mut board = Scoreboard::<2>::new(base);
            let block = |a, b| SackBlock {
                left: base.advance(a),
                right: base.advance(b),
            };
            assert!(board.insert(block(4, 8), 32));
            assert!(board.insert(block(12, 16), 32));
            let original = board;
            assert!(!board.insert(block(20, 24), 32));
            assert_eq!(board, original);
            assert!(board.insert(block(8, 12), 32));
            assert_eq!(board.first_gap(32, 8), Some((base, 4)));
            assert!(board.advance(base.advance(6), 32));
            assert_eq!(board.first_gap(26, 8), Some((base.advance(16), 8)));
            board.clear();
            assert_eq!(board.first_gap(26, 8), Some((base.advance(6), 8)));
        }

        #[test]
        fn extending_first_range_preserves_later_ranges() {
            let base = Sequence(u32::MAX - 3);
            let mut board = Scoreboard::<3>::new(base);
            let block = |a, b| SackBlock {
                left: base.advance(a),
                right: base.advance(b),
            };
            assert!(board.insert(block(2, 4), 32));
            assert!(board.insert(block(8, 10), 32));
            assert!(board.insert(block(14, 16), 32));
            assert!(board.insert(block(3, 6), 32));
            assert!(
                board
                    .blocks()
                    .eq([block(2, 6), block(8, 10), block(14, 16)])
            );
            assert!(board.advance(base.advance(1), 32));
            assert!(
                board
                    .blocks()
                    .eq([block(2, 6), block(8, 10), block(14, 16)])
            );
            assert!(board.advance(base.advance(16), 31));
            assert_eq!(board.blocks().len(), 0);
        }

        #[test]
        fn admission_matches_insertion_at_every_small_window_range() {
            let base = Sequence(u32::MAX - 3);
            let mut board = Scoreboard::<2>::new(base);
            let block = |a, b| SackBlock {
                left: base.advance(a),
                right: base.advance(b),
            };
            for initial in [block(2, 4), block(8, 10)] {
                assert!(board.insert(initial, 16));
                for start in 0..=17 {
                    for end in 0..=17 {
                        let candidate = block(start, end);
                        let mut trial = board;
                        assert_eq!(board.can_insert(candidate, 16), trial.insert(candidate, 16));
                    }
                }
            }
        }

        #[test]
        fn zero_capacity_and_invalid_ranges() {
            let mut board = Scoreboard::<0>::new(Sequence(10));
            assert!(!board.insert(
                SackBlock {
                    left: Sequence(11),
                    right: Sequence(12)
                },
                10
            ));
            assert!(!board.advance(Sequence(21), 10));
            assert_eq!(board.first_gap(10, 4), Some((Sequence(10), 4)));
        }
    }
}

/// Byte-counted congestion window primitives for a Reno-style sender.
pub mod congestion {
    /// Congestion window and slow-start threshold, measured in bytes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Reno {
        mss: u32,
        window: u32,
        threshold: u32,
        credit: u32,
        duplicates: u8,
        recovering: bool,
    }

    impl Reno {
        /// Creates a controller with the RFC 6928 initial window.
        pub fn new(mss: u16) -> Option<Self> {
            let mss = u32::from(mss);
            if mss == 0 {
                return None;
            }
            Some(Self {
                mss,
                window: (10 * mss).min((2 * mss).max(14_600)),
                threshold: 0x7fff_ffff,
                credit: 0,
                duplicates: 0,
                recovering: false,
            })
        }

        /// Current congestion window in bytes.
        pub const fn window(&self) -> u32 {
            self.window
        }

        /// Current slow-start threshold in bytes.
        pub const fn threshold(&self) -> u32 {
            self.threshold
        }

        /// Remaining allowance after applying flow and congestion control.
        pub fn available(&self, flight: u32, peer_window: u32) -> u32 {
            self.window.min(peer_window).saturating_sub(flight)
        }

        /// Accounts for newly acknowledged bytes outside loss recovery.
        /// Duplicate ACKs do not increase the congestion window.
        pub fn acknowledge(&mut self, bytes: u32) {
            if bytes == 0 {
                return;
            }
            self.duplicates = 0;
            if self.recovering {
                self.recovering = false;
                self.window = self.threshold;
                self.credit = 0;
                return;
            }
            if self.window < self.threshold {
                self.window = self
                    .window
                    .saturating_add(bytes.min(self.mss))
                    .min(0x7fff_ffff);
            } else {
                self.credit = self.credit.saturating_add(bytes.min(self.window));
                if self.credit >= self.window {
                    self.credit -= self.window;
                    self.window = self.window.saturating_add(self.mss).min(0x7fff_ffff);
                }
            }
        }

        /// Processes a qualified duplicate ACK (no new data or window update).
        /// Returns true on entry into fast recovery, requesting retransmission.
        pub fn duplicate_ack(&mut self, flight: u32) -> bool {
            if flight == 0 {
                return false;
            }
            if self.recovering {
                self.window = self.window.saturating_add(self.mss).min(0x7fff_ffff);
                return false;
            }
            self.duplicates = self.duplicates.saturating_add(1);
            if self.duplicates != 3 {
                return false;
            }
            self.threshold = (flight / 2).max(2 * self.mss).min(0x7fff_ffff);
            self.window = self.threshold.saturating_add(3 * self.mss).min(0x7fff_ffff);
            self.credit = 0;
            self.recovering = true;
            true
        }

        /// Reports whether classic Reno fast recovery is active.
        pub const fn recovering(&self) -> bool {
            self.recovering
        }

        /// Applies retransmission timeout congestion response.
        /// The caller must supply actual outstanding flight size.
        pub fn timeout(&mut self, flight: u32) {
            self.threshold = (flight / 2).max(2 * self.mss).min(0x7fff_ffff);
            self.window = self.mss;
            self.credit = 0;
            self.duplicates = 0;
            self.recovering = false;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn initial_window_and_flow_limit() {
            assert_eq!(Reno::new(0), None);
            let mut reno = Reno::new(1460).unwrap();
            assert_eq!(reno.window(), 14_600);
            assert_eq!(reno.available(1000, 4000), 3000);
            reno.acknowledge(0);
            assert_eq!(reno.window(), 14_600);
            reno.acknowledge(2920);
            assert_eq!(reno.window(), 16_060);
        }

        #[test]
        fn fast_retransmit_and_recovery() {
            let mut reno = Reno::new(1000).unwrap();
            assert!(!reno.duplicate_ack(8000));
            assert!(!reno.duplicate_ack(8000));
            assert!(reno.duplicate_ack(8000));
            assert!(reno.recovering());
            assert_eq!(reno.threshold(), 4000);
            assert_eq!(reno.window(), 7000);
            assert!(!reno.duplicate_ack(8000));
            assert_eq!(reno.window(), 8000);
            reno.acknowledge(1000);
            assert!(!reno.recovering());
            assert_eq!(reno.window(), 4000);
            for _ in 0..3 {
                reno.duplicate_ack(4000);
            }
            reno.timeout(4000);
            assert!(!reno.recovering());
            assert_eq!(reno.window(), 1000);
        }

        #[test]
        fn idle_duplicate_acks_do_not_trigger_recovery() {
            let mut reno = Reno::new(1000).unwrap();
            let original = reno;
            for _ in 0..10 {
                assert!(!reno.duplicate_ack(0));
            }
            assert_eq!(reno, original);
            assert!(!reno.duplicate_ack(4000));
            assert!(!reno.duplicate_ack(4000));
            assert!(reno.duplicate_ack(4000));
            assert_eq!(reno.threshold(), 2000);
            assert_eq!(reno.available(4000, 1000), 0);
        }

        #[test]
        fn timeout_resets_duplicate_ack_history() {
            let mut reno = Reno::new(1000).unwrap();
            assert!(!reno.duplicate_ack(8000));
            assert!(!reno.duplicate_ack(8000));
            reno.timeout(8000);
            assert_eq!(reno.window(), 1000);
            assert!(!reno.duplicate_ack(1000));
            assert!(!reno.duplicate_ack(1000));
            assert!(reno.duplicate_ack(1000));
            assert_eq!(reno.threshold(), 2000);
        }

        #[test]
        fn timeout_then_additive_increase() {
            let mut reno = Reno::new(1000).unwrap();
            reno.timeout(8000);
            assert_eq!(reno.threshold(), 4000);
            assert_eq!(reno.window(), 1000);
            for _ in 0..3 {
                reno.acknowledge(1000);
            }
            assert_eq!(reno.window(), 4000);
            for _ in 0..3 {
                reno.acknowledge(1000);
            }
            assert_eq!(reno.window(), 4000);
            reno.acknowledge(1000);
            assert_eq!(reno.window(), 5000);
            assert_eq!(reno.available(6000, 10_000), 0);
        }
    }
}

/// Established TCP sender accounting, independent of payload storage and I/O.
pub mod sender {
    use super::{
        RetransmissionTimer, RttEstimator, SackBlock, SendWindow, Sequence, congestion::Reno,
        retransmission::Tracker, scoreboard::Scoreboard,
    };

    /// Coordinates flow control, congestion control and outstanding sequence space.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Sender<const N: usize> {
        window: SendWindow,
        congestion: Reno,
        tracker: Tracker,
        scoreboard: Scoreboard<N>,
        mss: u32,
        control: super::lifecycle::ControlFlight,
        finished: bool,
        rtt: RttEstimator,
        timer: RetransmissionTimer,
    }

    impl<const N: usize> Sender<N> {
        /// Creates an established sender at its first data sequence number.
        pub fn new(initial: Sequence, advertised: u16, mss: u16) -> Option<Self> {
            Some(Self {
                window: SendWindow::new(initial, advertised),
                congestion: Reno::new(mss)?,
                tracker: Tracker::default(),
                scoreboard: Scoreboard::new(initial),
                mss: u32::from(mss),
                control: super::lifecycle::ControlFlight::default(),
                finished: false,
                rtt: RttEstimator::new(),
                timer: RetransmissionTimer::default(),
            })
        }

        /// Available new data allowance, limited to one segment.
        pub fn available(&self) -> u32 {
            if self.finished || self.control.pending().is_some() {
                return 0;
            }
            self.window
                .available()
                .min(
                    self.congestion
                        .window()
                        .saturating_sub(self.window.outstanding()),
                )
                .min(self.mss)
        }

        /// Returns the first unacknowledged sequence number.
        pub const fn unacknowledged(&self) -> Sequence {
            self.window.unacknowledged()
        }

        /// Returns the next new data sequence number.
        pub const fn next(&self) -> Sequence {
            self.window.next()
        }

        /// Returns outstanding sequence-space length.
        pub const fn outstanding(&self) -> u32 {
            self.window.outstanding()
        }

        /// Whether a sequence-consuming control flag is outstanding.
        pub const fn control_pending(&self) -> bool {
            self.control.pending().is_some()
        }

        /// Whether the peer advertises a nonzero window.
        pub const fn window_open(&self) -> bool {
            self.window.advertised != 0
        }

        /// Plans a one-byte retransmission for a persist probe.
        /// New data probes require separate sequence accounting.
        pub fn outstanding_probe(&self) -> Option<Sequence> {
            (self.outstanding() != 0 && self.control.pending().is_none())
                .then(|| self.unacknowledged())
        }

        /// Records a successfully transmitted one-byte zero-window probe.
        /// Existing flight is retransmitted without reserving new sequence space.
        /// An empty flight reserves exactly one byte despite the closed window.
        pub fn commit_probe(&mut self, now: u64) -> Option<Sequence> {
            if self.finished || self.control.pending().is_some() || self.window.advertised != 0 {
                return None;
            }
            if self.outstanding() != 0 {
                return self.tracker.retransmit(1).map(|(start, _)| start);
            }
            let start = self.window.next();
            if !self.tracker.sent(start, 1, now) {
                return None;
            }
            self.window.next = start.advance(1);
            // Persist probes must not contribute ambiguous RTT samples.
            let _ = self.tracker.retransmit(1);
            self.timer.arm(now, &self.rtt);
            Some(start)
        }

        /// Commits a standalone SYN or FIN after successful output.
        /// Control transmission requires an empty data flight.
        pub fn sent_control(
            &mut self,
            flag: super::lifecycle::Control,
            now: u64,
        ) -> Option<Sequence> {
            if self.finished || self.outstanding() != 0 {
                return None;
            }
            let start = self.next();
            if !self.tracker.sent(start, 1, now) {
                return None;
            }
            let _ = self.control.sent(start, flag);
            self.window.next = start.advance(1);
            self.finished = flag == super::lifecycle::Control::Fin;
            self.timer.arm(now, &self.rtt);
            Some(start)
        }

        /// Classifies an outstanding retransmission without accessing payload storage.
        pub fn classify_retransmission(
            &self,
            start: Sequence,
            length: u32,
        ) -> Option<super::lifecycle::Retransmit> {
            let offset = self.unacknowledged().distance_to(start);
            if offset >= self.outstanding() || length > self.outstanding() - offset {
                return None;
            }
            self.control.classify(start, length)
        }

        /// Records a committed transmission without owning or copying its payload.
        pub fn sent(&mut self, length: u32, now: u64) -> Option<Sequence> {
            if length == 0 || length > self.available() {
                return None;
            }
            let start = self.window.next();
            if !self.tracker.sent(start, length, now) {
                return None;
            }
            let sequence = self.window.reserve(length)?;
            self.timer.arm(now, &self.rtt);
            Some(sequence)
        }

        /// Applies a validated cumulative ACK and returns an optional RTT sample.
        /// Duplicate ACK classification is deliberately separate.
        pub fn acknowledge(&mut self, ack: Sequence, now: u64) -> Option<(u32, Option<u32>)> {
            let outstanding = self.window.outstanding();
            let count = self.window.unacknowledged().distance_to(ack);
            if count > outstanding {
                return None;
            }
            if count == 0 {
                return Some((0, None));
            }
            let result = self.tracker.acknowledge(ack, now)?;
            self.scoreboard.advance(ack, outstanding);
            let _ = self.window.acknowledge(ack);
            if self.control.acknowledge(ack).is_none() {
                self.congestion.acknowledge(count);
            }
            if let Some(sample) = result.1 {
                self.rtt.sample(sample);
            }
            if self.window.outstanding() == 0 {
                self.timer.disarm();
            } else {
                self.timer.restart(now, &self.rtt);
            }
            Some(result)
        }

        /// Records a validated selective acknowledgment.
        pub fn sack(&mut self, block: SackBlock) -> bool {
            self.scoreboard.insert(block, self.window.outstanding())
        }

        /// Applies an already validated peer window advertisement.
        pub fn advertise(&mut self, window: u16, scale: u8) -> bool {
            self.window.set_advertised(window, scale)
        }

        /// Processes a qualified duplicate ACK and requests fast retransmission.
        pub fn duplicate_ack(&mut self) -> Option<(Sequence, u32)> {
            if self.control.pending().is_some() || self.outstanding() == 0 {
                return None;
            }
            if self.congestion.duplicate_ack(self.window.outstanding()) {
                self.tracker.retransmit(self.mss)
            } else {
                None
            }
        }

        /// Returns the next retransmission deadline in monotonic milliseconds.
        pub const fn deadline(&self) -> Option<u64> {
            self.timer.deadline()
        }

        /// Returns the current retransmission timeout in milliseconds.
        pub const fn rto(&self) -> u32 {
            self.rtt.timeout()
        }

        /// Returns a typed timeout request without treating SYN or FIN as payload.
        pub fn poll_retransmit(&mut self, now: u64) -> Option<super::lifecycle::Retransmit> {
            let (start, length) = self.poll_timeout(now)?;
            self.classify_retransmission(start, length)
        }

        /// Requests timeout recovery only when the timer is due.
        pub fn poll_timeout(&mut self, now: u64) -> Option<(Sequence, u32)> {
            if !self.timer.expired(now) {
                return None;
            }
            let range = self.timeout()?;
            self.timer.on_timeout(now, &mut self.rtt);
            Some(range)
        }

        /// Applies timeout recovery and requests the oldest outstanding segment.
        pub fn timeout(&mut self) -> Option<(Sequence, u32)> {
            let flight = self.window.outstanding();
            if flight == 0 {
                return None;
            }
            if self.control.pending().is_none() {
                self.congestion.timeout(flight);
            }
            self.scoreboard.clear();
            self.tracker.retransmit(self.mss)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn typed_timeout_retransmits_control_without_payload() {
            use super::super::lifecycle::{Control, Retransmit};

            let mut sender = Sender::<2>::new(Sequence(42), 4096, 1000).unwrap();
            assert_eq!(sender.sent_control(Control::Fin, 10), Some(Sequence(42)));
            assert_eq!(sender.outstanding_probe(), None);
            assert_eq!(sender.poll_retransmit(1009), None);
            assert_eq!(
                sender.poll_retransmit(1010),
                Some(Retransmit::Control {
                    sequence: Sequence(42),
                    flag: Control::Fin,
                })
            );
            assert_eq!(sender.next(), Sequence(43));
            assert_eq!(sender.acknowledge(Sequence(43), 1020), Some((1, None)));
            assert_eq!(sender.poll_retransmit(3010), None);
        }

        #[test]
        fn control_flight_wraps_and_fin_blocks_new_data() {
            use super::super::lifecycle::{Control, Retransmit};
            let start = Sequence(u32::MAX);
            let mut sender = Sender::<2>::new(start, 4000, 1000).unwrap();
            assert_eq!(sender.sent_control(Control::Syn, 10), Some(start));
            assert_eq!(sender.available(), 0);
            assert_eq!(
                sender.classify_retransmission(start, 1),
                Some(Retransmit::Control {
                    sequence: start,
                    flag: Control::Syn,
                })
            );
            assert!(sender.acknowledge(Sequence(0), 20).is_some());
            assert_eq!(sender.sent_control(Control::Fin, 30), Some(Sequence(0)));
            assert!(sender.acknowledge(Sequence(1), 40).is_some());
            assert_eq!(sender.available(), 0);
            assert_eq!(sender.sent(1, 50), None);
        }

        #[test]
        fn new_probe_reserves_only_one_byte_across_wrap() {
            let start = Sequence(u32::MAX);
            let mut sender = Sender::<2>::new(start, 0, 1000).unwrap();
            assert_eq!(sender.commit_probe(10), Some(start));
            assert_eq!(sender.next(), Sequence(0));
            assert_eq!(sender.commit_probe(20), Some(start));
            assert_eq!(sender.outstanding(), 1);
            assert_eq!(sender.acknowledge(Sequence(0), 30), Some((1, None)));
            assert_eq!(sender.outstanding(), 0);
            assert!(sender.advertise(1000, 0));
            let before = sender;
            assert_eq!(sender.commit_probe(40), None);
            assert_eq!(sender, before);
        }

        #[test]
        fn outstanding_probe_tracks_cumulative_ack_without_mutation() {
            let start = Sequence(u32::MAX);
            let mut sender = Sender::<2>::new(start, 4000, 1000).unwrap();
            assert_eq!(sender.outstanding_probe(), None);
            assert_eq!(sender.sent(2, 10), Some(start));
            let original = sender;
            assert_eq!(sender.outstanding_probe(), Some(start));
            assert_eq!(sender, original);
            assert_eq!(sender.next(), Sequence(1));
            assert!(sender.acknowledge(Sequence(0), 20).is_some());
            assert_eq!(sender.outstanding_probe(), Some(Sequence(0)));
            assert!(sender.acknowledge(Sequence(1), 30).is_some());
            assert_eq!(sender.outstanding_probe(), None);
        }

        #[test]
        fn timer_tracks_oldest_flight_and_backs_off() {
            let mut sender = Sender::<2>::new(Sequence(10), 4000, 1000).unwrap();
            assert_eq!(sender.deadline(), None);
            assert_eq!(sender.sent(1000, 10), Some(Sequence(10)));
            assert_eq!(sender.sent(1000, 20), Some(Sequence(1010)));
            assert_eq!(sender.deadline(), Some(1010));
            assert_eq!(sender.poll_timeout(1009), None);
            assert_eq!(sender.poll_timeout(1010), Some((Sequence(10), 1000)));
            assert_eq!(sender.rto(), 2000);
            assert_eq!(sender.deadline(), Some(3010));
            assert_eq!(sender.acknowledge(Sequence(1010), 1100), Some((1000, None)));
            assert_eq!(sender.deadline(), Some(3100));
            assert_eq!(sender.acknowledge(Sequence(2010), 1200), Some((1000, None)));
            assert_eq!(sender.deadline(), None);
        }

        #[test]
        fn rejected_transmissions_and_duplicate_acks_preserve_timer() {
            let start = Sequence(u32::MAX - 499);
            let mut sender = Sender::<2>::new(start, 1000, 1000).unwrap();
            assert_eq!(sender.sent(1000, 10), Some(start));
            let original = sender;
            assert_eq!(sender.sent(0, 11), None);
            assert_eq!(sender.sent(1, 11), None);
            assert_eq!(sender.acknowledge(start.advance(1001), 20), None);
            assert_eq!(sender.acknowledge(start, 20), Some((0, None)));
            assert_eq!(sender.poll_timeout(1009), None);
            assert_eq!(sender, original);
            assert_eq!(
                sender.acknowledge(start.advance(1000), 30),
                Some((1000, Some(20)))
            );
            assert_eq!(sender.deadline(), None);
            assert_eq!(sender.poll_timeout(1010), None);
        }

        #[test]
        fn sender_wrap_ack_and_timeout() {
            let start = Sequence(u32::MAX - 499);
            let mut sender = Sender::<4>::new(start, 2000, 1000).unwrap();
            assert_eq!(sender.sent(1000, 10), Some(start));
            assert_eq!(sender.sent(1000, 11), Some(start.advance(1000)));
            assert_eq!(sender.available(), 0);
            let before = sender;
            assert_eq!(sender.acknowledge(start.advance(2001), 20), None);
            assert_eq!(sender, before);
            assert_eq!(
                sender.acknowledge(start.advance(1000), 20),
                Some((1000, None))
            );
            assert_eq!(sender.timeout(), Some((start.advance(1000), 1000)));
            assert_eq!(sender.available(), 0);
            assert_eq!(
                sender.acknowledge(start.advance(2000), 30),
                Some((1000, None))
            );
            assert_eq!(sender.available(), 1000);
        }
    }
}

/// Established connection data path, independent of packet storage and I/O.
pub mod connection {
    use super::{SackBlock, Sequence, reorder::ReceiveQueue, sender::Sender};

    /// Coordinates established TCP send and receive sequence spaces.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Connection<const TX: usize, const RX: usize> {
        sender: Sender<TX>,
        receiver: ReceiveQueue<RX>,
        ack: super::delayed_ack::DelayedAck,
        persist: super::persist::PersistTimer,
        keepalive: Option<super::keepalive::Keepalive>,
    }

    impl<const TX: usize, const RX: usize> Connection<TX, RX> {
        /// Creates a data path using sequence numbers after the handshake.
        pub fn established(
            send: Sequence,
            receive: Sequence,
            peer_window: u16,
            receive_capacity: u32,
            mss: u16,
        ) -> Option<Self> {
            Some(Self {
                sender: Sender::new(send, peer_window, mss)?,
                receiver: ReceiveQueue::new(receive, receive_capacity)?,
                ack: super::delayed_ack::DelayedAck::new(40)?,
                persist: super::persist::PersistTimer::default(),
                keepalive: None,
            })
        }

        /// Commits a standalone control transmission and its lifecycle transition.
        /// Call only after the provider has successfully transmitted the flag.
        pub fn sent_control_with_lifecycle(
            &mut self,
            lifecycle: &mut super::lifecycle::TimedState,
            event: super::lifecycle::Event,
            now: u64,
        ) -> Option<Sequence> {
            use super::lifecycle::{Action, Control};
            let mut next = *lifecycle;
            let flag = match next.transition(event, now)? {
                Action::Syn | Action::SynAck => Control::Syn,
                Action::FinAck => Control::Fin,
                _ => return None,
            };
            let sequence = self.sender.sent_control(flag, now)?;
            *lifecycle = next;
            self.sync_persist(now, false);
            Some(sequence)
        }

        /// Applies an ACK and its control transition atomically.
        /// The lifecycle must describe the same connection as this data path.
        pub fn acknowledge_with_lifecycle(
            &mut self,
            lifecycle: &mut super::lifecycle::TimedState,
            ack: Sequence,
            now: u64,
        ) -> Option<(u32, Option<u32>)> {
            let mut sender = self.sender;
            let had_control = sender.control_pending();
            let result = sender.acknowledge(ack, now)?;
            if had_control && !sender.control_pending() {
                lifecycle.transition(super::lifecycle::Event::ControlAck, now)?;
            }
            self.sender = sender;
            Some(result)
        }

        /// Applies a cumulative acknowledgment to the send sequence space.
        pub fn acknowledge(&mut self, ack: Sequence, now: u64) -> Option<(u32, Option<u32>)> {
            self.sender.acknowledge(ack, now)
        }

        /// Records a transmission after the external provider accepts its payload.
        pub fn sent(&mut self, length: u32, now: u64) -> Option<Sequence> {
            self.sender.sent(length, now)
        }

        /// Returns the current allowance for new data.
        pub fn send_allowance(&self) -> u32 {
            self.sender.available()
        }

        /// Returns the next retransmission deadline.
        pub fn deadline(&self) -> Option<u64> {
            self.sender.deadline()
        }

        /// Polls typed recovery, keeping control retransmissions independent of persist.
        pub fn poll_retransmit(&mut self, now: u64) -> Option<super::lifecycle::Retransmit> {
            if self.persist_suppresses_rto() {
                return None;
            }
            self.sender.poll_retransmit(now)
        }

        fn persist_suppresses_rto(&self) -> bool {
            self.persist_deadline().is_some()
                && !self.sender.window_open()
                && !self.sender.control_pending()
        }

        /// Polls retransmission recovery without accessing a system clock.
        pub fn poll_timeout(&mut self, now: u64) -> Option<(Sequence, u32)> {
            if self.persist_suppresses_rto() {
                return None;
            }
            self.sender.poll_timeout(now)
        }

        /// Updates persist scheduling from the validated peer window and
        /// the external provider's pending-data state.
        pub fn observe_persist(&mut self, now: u64, closed: bool, pending: bool) {
            self.persist
                .observe(now, closed, pending, self.sender.rto());
        }

        /// Synchronizes persist scheduling with the actual sender window.
        /// Pending denotes new application data; outstanding bytes also need probes.
        pub fn sync_persist(&mut self, now: u64, pending: bool) {
            self.persist.observe(
                now,
                !self.sender.window_open() && !self.sender.control_pending(),
                pending || self.sender.outstanding() != 0,
                self.sender.rto(),
            );
        }

        /// Applies a validated window advertisement and synchronizes persist.
        /// Invalid scale leaves both sender and timer unchanged.
        pub fn advertise_at(&mut self, window: u16, scale: u8, now: u64, pending: bool) -> bool {
            if !self.sender.advertise(window, scale) {
                return false;
            }
            self.sync_persist(now, pending);
            true
        }

        /// Returns the next zero-window probe deadline.
        pub const fn persist_deadline(&self) -> Option<u64> {
            self.persist.deadline()
        }

        /// Indicates whether the provider should transmit a zero-window probe.
        pub fn probe_due(&self, now: u64) -> bool {
            self.persist.due(now)
        }

        /// Plans a due probe without changing sequence accounting or timers.
        pub fn plan_probe(&self, now: u64) -> Option<Sequence> {
            if !self.probe_due(now) || self.sender.window_open() || self.sender.control_pending() {
                return None;
            }
            Some(
                self.sender
                    .outstanding_probe()
                    .unwrap_or_else(|| self.sender.next()),
            )
        }

        /// Commits a successfully transmitted probe and advances persist scheduling.
        pub fn commit_probe(&mut self, now: u64) -> Option<Sequence> {
            self.plan_probe(now)?;
            let sequence = self.sender.commit_probe(now)?;
            self.persist.transmitted(now);
            Some(sequence)
        }

        /// Advances probe scheduling only after successful transmission.
        pub fn probe_transmitted(&mut self, now: u64) -> bool {
            self.persist.transmitted(now)
        }

        /// Configures optional idle probing; None disables it.
        pub fn set_keepalive(&mut self, policy: Option<super::keepalive::Keepalive>) {
            self.keepalive = policy;
        }

        /// Records validated peer activity, including ACK-only segments.
        pub fn peer_activity(&mut self, now: u64) {
            if let Some(policy) = &mut self.keepalive {
                policy.activity(now);
            }
        }

        /// Polls optional idle probing independently of retransmission.
        pub fn poll_keepalive(&self, now: u64) -> super::keepalive::Action {
            if self.deadline().is_some() || self.persist_deadline().is_some() {
                return super::keepalive::Action::Wait;
            }
            self.keepalive
                .as_ref()
                .map_or(super::keepalive::Action::Wait, |policy| policy.poll(now))
        }

        /// Counts a successfully transmitted keepalive probe.
        pub fn keepalive_transmitted(&mut self, now: u64) -> bool {
            if self.poll_keepalive(now) != super::keepalive::Action::Probe {
                return false;
            }
            self.keepalive
                .as_mut()
                .is_some_and(|policy| policy.transmitted(now))
        }

        /// Returns the earliest scheduled deadline among enabled timers.
        /// Immediate ACK requests are queried separately with ack_due.
        pub fn next_deadline(&self) -> Option<u64> {
            let persist = self.persist_deadline();
            let retransmission = if self.persist_suppresses_rto() {
                None
            } else {
                self.deadline()
            };
            let idle = if retransmission.is_none() && persist.is_none() {
                self.keepalive
                    .as_ref()
                    .map(super::keepalive::Keepalive::deadline)
            } else {
                None
            };
            [retransmission, persist, self.ack_deadline(), idle]
                .into_iter()
                .flatten()
                .min()
        }

        /// Returns whether all transmitted data has been cumulatively acknowledged.
        pub fn send_drained(&self) -> bool {
            self.sender.outstanding() == 0
        }

        /// Returns the earliest timer deadline including an external lifecycle.
        pub fn next_deadline_with_lifecycle(
            &self,
            lifecycle: &super::lifecycle::TimedState,
        ) -> Option<u64> {
            [self.next_deadline(), lifecycle.deadline()]
                .into_iter()
                .flatten()
                .min()
        }

        /// Accesses sender accounting and transmission scheduling.
        pub fn sender(&mut self) -> &mut Sender<TX> {
            &mut self.sender
        }

        /// Current cumulative receive acknowledgment.
        pub const fn acknowledgment(&self) -> Sequence {
            self.receiver.next()
        }

        /// Current receive window in unscaled bytes.
        pub const fn receive_window(&self) -> u32 {
            self.receiver.window()
        }

        /// Returns committed out-of-order receive blocks.
        pub fn sacks(&self) -> impl ExactSizeIterator<Item = SackBlock> + '_ {
            self.receiver.blocks()
        }

        /// Stores novel payload ranges using the caller's storage provider.
        /// Failed writes leave receive metadata unchanged; the provider must
        /// tolerate retrying any writes made before the failure.
        pub fn receive(
            &mut self,
            start: Sequence,
            payload: &[u8],
            mut store: impl FnMut(Sequence, &[u8]) -> bool,
        ) -> Option<u32> {
            let mut success = true;
            let block = self.receiver.plan(start, payload, |seq, bytes| {
                if success {
                    success = store(seq, bytes);
                }
            })?;
            if !success {
                return None;
            }
            self.receiver.commit(block)
        }

        /// Accepts an in-order peer FIN and advances the lifecycle.
        /// Duplicate FINs request an ACK and refresh TIME-WAIT when applicable.
        pub fn receive_fin(
            &mut self,
            lifecycle: &mut super::lifecycle::TimedState,
            sequence: Sequence,
            now: u64,
        ) -> bool {
            use super::lifecycle::{Event, State};
            if self.receiver.finished() {
                if sequence.advance(1) != self.acknowledgment() {
                    return false;
                }
                if lifecycle.state() == State::TimeWait {
                    let _ = lifecycle.transition(Event::Fin, now);
                }
                self.ack.force();
                return true;
            }
            let mut next = *lifecycle;
            if next.transition(Event::Fin, now).is_none() {
                return false;
            }
            if !self.receiver.finish(sequence) {
                self.ack.force();
                return false;
            }
            *lifecycle = next;
            self.ack.force();
            true
        }

        /// Receives data and schedules its acknowledgment using monotonic time.
        pub fn receive_at(
            &mut self,
            start: Sequence,
            payload: &[u8],
            now: u64,
            store: impl FnMut(Sequence, &[u8]) -> bool,
        ) -> Option<u32> {
            let in_order = start == self.acknowledgment();
            let had_gap = self.sacks().len() != 0;
            let result = self.receive(start, payload, store);
            match result {
                Some(length) if in_order && !had_gap && length != 0 => {
                    self.ack.in_order(now);
                }
                Some(_) => self.ack.force(),
                None if !payload.is_empty() => self.ack.force(),
                None => {}
            }
            result
        }

        /// Indicates whether an ACK should be sent immediately.
        pub fn ack_due(&self, now: u64) -> bool {
            self.ack.due(now)
        }

        /// Returns the pending delayed ACK deadline.
        pub const fn ack_deadline(&self) -> Option<u64> {
            self.ack.deadline()
        }

        /// Clears pending ACK work after successful transmission.
        pub fn ack_transmitted(&mut self) {
            self.ack.transmitted();
        }

        /// Releases contiguous bytes consumed by the application.
        pub fn release(&mut self, length: u32) -> bool {
            self.receiver.release(length)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn persist_follows_validated_window_and_outstanding_data() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            assert_eq!(connection.sent(1, 0), Some(Sequence(10)));
            assert!(connection.advertise_at(0, 0, 10, false));
            assert_eq!(connection.persist_deadline(), Some(1010));
            let before = connection;
            assert!(!connection.advertise_at(4096, 15, 20, true));
            assert_eq!(connection, before);
            connection.sync_persist(500, false);
            assert_eq!(connection.persist_deadline(), Some(1010));
            assert!(connection.advertise_at(4096, 0, 600, false));
            assert_eq!(connection.persist_deadline(), None);
            assert_eq!(connection.next_deadline(), Some(1000));
            assert!(connection.acknowledge(Sequence(11), 700).is_some());
            assert!(connection.advertise_at(0, 0, 800, false));
            assert_eq!(connection.persist_deadline(), None);
            connection.sync_persist(900, true);
            assert!(connection.persist_deadline().is_some());
        }

        #[test]
        fn peer_fin_closes_receive_side_and_acknowledges_duplicates() {
            use super::super::lifecycle::{Event, State, TimedState};

            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(u32::MAX), 4096, 8, 1000)
                    .unwrap();
            let mut lifecycle = TimedState::new(120_000).unwrap();
            lifecycle.transition(Event::Connect, 0).unwrap();
            lifecycle.transition(Event::SynAck, 1).unwrap();
            assert!(!connection.receive_fin(&mut lifecycle, Sequence(0), 2));
            assert_eq!(lifecycle.state(), State::Established);
            assert!(connection.receive_fin(&mut lifecycle, Sequence(u32::MAX), 3));
            assert_eq!(lifecycle.state(), State::CloseWait);
            assert_eq!(connection.acknowledgment(), Sequence(0));
            assert!(connection.ack_due(3));
            connection.ack_transmitted();
            assert!(connection.receive_fin(&mut lifecycle, Sequence(u32::MAX), 4));
            assert!(connection.ack_due(4));
            assert_eq!(connection.sent(1, 5), Some(Sequence(10)));
        }

        #[test]
        fn control_send_commits_lifecycle_only_when_sender_accepts() {
            use super::super::lifecycle::{Event, State, TimedState};

            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            let mut lifecycle = TimedState::new(120_000).unwrap();
            lifecycle.transition(Event::Connect, 0).unwrap();
            lifecycle.transition(Event::SynAck, 1).unwrap();
            assert_eq!(connection.sent(1, 2), Some(Sequence(10)));
            let before = connection;
            assert_eq!(
                connection.sent_control_with_lifecycle(&mut lifecycle, Event::Close, 3),
                None
            );
            assert_eq!(connection, before);
            assert_eq!(lifecycle.state(), State::Established);
            assert!(connection.acknowledge(Sequence(11), 4).is_some());
            assert_eq!(
                connection.sent_control_with_lifecycle(&mut lifecycle, Event::Close, 5),
                Some(Sequence(11))
            );
            assert_eq!(lifecycle.state(), State::FinWait1);
            assert!(
                connection
                    .acknowledge_with_lifecycle(&mut lifecycle, Sequence(12), 6)
                    .is_some()
            );
            assert_eq!(lifecycle.state(), State::FinWait2);
        }

        #[test]
        fn control_ack_advances_lifecycle_atomically() {
            use super::super::lifecycle::{Control, Event, State, TimedState};

            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            let mut lifecycle = TimedState::new(120_000).unwrap();
            lifecycle.transition(Event::Connect, 0).unwrap();
            lifecycle.transition(Event::SynAck, 1).unwrap();
            lifecycle.transition(Event::Close, 2).unwrap();
            assert_eq!(
                connection.sender().sent_control(Control::Fin, 2),
                Some(Sequence(10))
            );
            let before = connection;
            assert_eq!(
                connection.acknowledge_with_lifecycle(&mut lifecycle, Sequence(12), 3),
                None
            );
            assert_eq!(connection, before);
            assert_eq!(lifecycle.state(), State::FinWait1);
            assert!(
                connection
                    .acknowledge_with_lifecycle(&mut lifecycle, Sequence(11), 4)
                    .is_some()
            );
            assert_eq!(lifecycle.state(), State::FinWait2);
            assert!(connection.send_drained());
        }

        #[test]
        fn control_recovery_is_not_suppressed_by_persist() {
            use super::super::lifecycle::{Control, Retransmit};

            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 0, 8, 1000).unwrap();
            assert_eq!(
                connection.sender().sent_control(Control::Fin, 0),
                Some(Sequence(10))
            );
            connection.observe_persist(0, true, true);
            assert_eq!(connection.plan_probe(1000), None);
            assert_eq!(connection.next_deadline(), Some(1000));
            assert_eq!(
                connection.poll_retransmit(1000),
                Some(Retransmit::Control {
                    sequence: Sequence(10),
                    flag: Control::Fin,
                })
            );
        }

        #[test]
        fn persist_probe_suppresses_competing_retransmission() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 0, 8, 1000).unwrap();
            connection.observe_persist(0, true, true);
            assert_eq!(connection.plan_probe(999), None);
            assert_eq!(connection.plan_probe(1000), Some(Sequence(10)));
            assert_eq!(connection.commit_probe(1000), Some(Sequence(10)));
            assert_eq!(connection.poll_timeout(2000), None);
            assert_eq!(connection.next_deadline(), Some(3000));
            assert_eq!(connection.commit_probe(3000), Some(Sequence(10)));
            assert_eq!(connection.sender().outstanding(), 1);
            assert!(connection.sender().advertise(4096, 0));
            connection.observe_persist(3001, false, true);
            assert_eq!(connection.plan_probe(3001), None);
            assert_eq!(connection.poll_timeout(3001), Some((Sequence(10), 1)));
        }

        #[test]
        fn lifecycle_deadline_participates_in_scheduling() {
            use super::super::lifecycle::{Event, TimedState};

            let connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            let mut lifecycle = TimedState::new(120_000).unwrap();
            assert!(connection.send_drained());
            assert_eq!(connection.next_deadline_with_lifecycle(&lifecycle), None);
            lifecycle.transition(Event::Connect, 0).unwrap();
            lifecycle.transition(Event::SynAck, 1).unwrap();
            lifecycle.transition(Event::Close, 2).unwrap();
            lifecycle.transition(Event::FinAck, 3).unwrap();
            assert_eq!(
                connection.next_deadline_with_lifecycle(&lifecycle),
                Some(120_003)
            );
            assert!(lifecycle.poll(120_003));
            assert_eq!(connection.next_deadline_with_lifecycle(&lifecycle), None);
        }

        #[test]
        fn idle_probes_yield_to_active_transmission() {
            use super::super::keepalive::{Action, Keepalive};

            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            connection.set_keepalive(Keepalive::new(0, 100, 20, 2));
            assert_eq!(connection.next_deadline(), Some(100));
            assert_eq!(connection.poll_keepalive(100), Action::Probe);
            assert_eq!(connection.sent(1000, 100), Some(Sequence(10)));
            assert_eq!(connection.poll_keepalive(101), Action::Wait);
            assert_eq!(connection.next_deadline(), Some(1100));
            assert!(!connection.keepalive_transmitted(101));
            assert!(connection.acknowledge(Sequence(1010), 110).is_some());
            connection.peer_activity(110);
            assert_eq!(connection.next_deadline(), Some(210));
            assert!(connection.keepalive_transmitted(210));
            assert_eq!(connection.next_deadline(), Some(230));
            connection.set_keepalive(None);
            assert_eq!(connection.next_deadline(), None);
        }

        #[test]
        fn persist_does_not_change_send_sequence_or_rto() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 0, 8, 1000).unwrap();
            assert_eq!(connection.send_allowance(), 0);
            connection.observe_persist(10, true, true);
            assert_eq!(connection.persist_deadline(), Some(1010));
            assert!(connection.probe_due(1010));
            assert!(connection.probe_transmitted(1010));
            assert_eq!(connection.persist_deadline(), Some(3010));
            assert_eq!(connection.deadline(), None);
            assert_eq!(connection.sender().rto(), 1000);
            assert!(connection.sender().advertise(4096, 0));
            connection.observe_persist(1020, false, true);
            assert_eq!(connection.persist_deadline(), None);
            assert_eq!(connection.sent(1000, 1020), Some(Sequence(10)));
        }

        #[test]
        fn acknowledgment_policy_tracks_gap_closure() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            assert_eq!(
                connection.receive_at(Sequence(100), &[1], 10, |_, _| true),
                Some(1)
            );
            assert_eq!(connection.ack_deadline(), Some(50));
            assert!(!connection.ack_due(49));
            assert!(connection.ack_due(50));
            connection.ack_transmitted();
            assert_eq!(
                connection.receive_at(Sequence(103), &[4], 60, |_, _| true),
                Some(0)
            );
            assert!(connection.ack_due(60));
            connection.ack_transmitted();
            assert_eq!(
                connection.receive_at(Sequence(101), &[2, 3], 61, |_, _| true),
                Some(3)
            );
            assert!(connection.ack_due(61));
            assert_eq!(connection.acknowledgment(), Sequence(104));
        }

        #[test]
        fn bidirectional_sequence_spaces_are_independent() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            assert_eq!(connection.sent(1000, 10), Some(Sequence(10)));
            assert_eq!(connection.deadline(), Some(1010));
            assert_eq!(
                connection.receive(Sequence(100), &[1, 2], |_, _| true),
                Some(2)
            );
            assert_eq!(connection.acknowledgment(), Sequence(102));
            assert_eq!(connection.poll_timeout(1009), None);
            assert_eq!(connection.poll_timeout(1010), Some((Sequence(10), 1000)));
            assert_eq!(
                connection.acknowledge(Sequence(1010), 1020),
                Some((1000, None))
            );
            assert_eq!(connection.deadline(), None);
            assert_eq!(connection.acknowledgment(), Sequence(102));
        }

        #[test]
        fn failed_storage_does_not_acknowledge_data() {
            let mut connection =
                Connection::<2, 2>::established(Sequence(10), Sequence(100), 4096, 8, 1000)
                    .unwrap();
            let original = connection;
            assert_eq!(
                connection.receive(Sequence(100), &[1, 2], |_, _| false),
                None
            );
            assert_eq!(connection, original);
            assert_eq!(
                connection.receive(Sequence(104), &[5, 6], |_, _| true),
                Some(0)
            );
            assert_eq!(connection.acknowledgment(), Sequence(100));
            assert_eq!(connection.sacks().len(), 1);
            assert_eq!(
                connection.receive(Sequence(100), &[1, 2, 3, 4], |_, _| true),
                Some(6)
            );
            assert_eq!(connection.acknowledgment(), Sequence(106));
            assert_eq!(connection.receive_window(), 2);
            assert!(connection.release(6));
            assert_eq!(connection.receive_window(), 8);
        }
    }
}

/// Delayed acknowledgment scheduling using caller-supplied monotonic time.
pub mod delayed_ack {
    /// Tracks pending acknowledgments without owning packets or accessing clocks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DelayedAck {
        delay_ms: u16,
        deadline: Option<u64>,
        immediate: bool,
    }

    impl DelayedAck {
        /// Creates a policy with a delay strictly below 500 milliseconds.
        pub const fn new(delay_ms: u16) -> Option<Self> {
            if delay_ms >= 500 {
                return None;
            }
            Some(Self {
                delay_ms,
                deadline: None,
                immediate: false,
            })
        }

        /// Records a newly accepted in-order data segment.
        /// A second segment before acknowledgment requests an immediate ACK.
        pub fn in_order(&mut self, now: u64) {
            if self.deadline.is_some() || self.delay_ms == 0 {
                self.force();
            } else {
                self.deadline = Some(now.saturating_add(u64::from(self.delay_ms)));
            }
        }

        /// Requests immediate acknowledgment, for example after gap closure.
        pub fn force(&mut self) {
            self.immediate = true;
        }

        /// Returns whether an acknowledgment should be transmitted now.
        pub fn due(&self, now: u64) -> bool {
            self.immediate || self.deadline.is_some_and(|deadline| now >= deadline)
        }

        /// Returns the delayed deadline, if any.
        pub const fn deadline(&self) -> Option<u64> {
            self.deadline
        }

        /// Clears pending work only after an ACK was successfully transmitted.
        /// This also supports acknowledgment piggybacked on outgoing data.
        pub fn transmitted(&mut self) {
            self.deadline = None;
            self.immediate = false;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn delay_second_segment_and_retry() {
            let mut ack = DelayedAck::new(40).unwrap();
            assert!(!ack.due(10));
            ack.in_order(10);
            assert_eq!(ack.deadline(), Some(50));
            assert!(!ack.due(49));
            assert!(ack.due(50));
            assert!(ack.due(51));
            ack.transmitted();
            ack.in_order(60);
            ack.in_order(61);
            assert!(ack.due(61));
            ack.transmitted();
            assert!(!ack.due(100));
            ack.force();
            assert!(ack.due(100));
        }

        #[test]
        fn delay_bounds_and_clock_saturation() {
            assert!(DelayedAck::new(500).is_none());
            let mut ack = DelayedAck::new(499).unwrap();
            ack.in_order(u64::MAX - 1);
            assert_eq!(ack.deadline(), Some(u64::MAX));
            assert!(ack.due(u64::MAX));
            let mut immediate = DelayedAck::new(0).unwrap();
            immediate.in_order(0);
            assert!(immediate.due(0));
        }
    }
}

/// Zero-window probe scheduling, independent of retransmission recovery.
pub mod persist {
    /// Tracks probe deadlines while the peer advertises a closed window.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PersistTimer {
        deadline: Option<u64>,
        interval: u32,
    }

    impl PersistTimer {
        /// Arms the timer only while the window is closed and data is pending.
        /// Repeated observations do not postpone an existing deadline.
        pub fn observe(&mut self, now: u64, closed: bool, pending: bool, rto: u32) {
            if !closed || !pending {
                *self = Self::default();
            } else if self.deadline.is_none() {
                self.interval = rto.clamp(1000, 60_000);
                self.deadline = Some(now.saturating_add(u64::from(self.interval)));
            }
        }

        /// Returns the next probe deadline.
        pub const fn deadline(&self) -> Option<u64> {
            self.deadline
        }

        /// Indicates whether a probe is due, without consuming the request.
        pub fn due(&self, now: u64) -> bool {
            self.deadline.is_some_and(|deadline| now >= deadline)
        }

        /// Advances the deadline after a successfully transmitted probe.
        pub fn transmitted(&mut self, now: u64) -> bool {
            if !self.due(now) {
                return false;
            }
            self.interval = self.interval.saturating_mul(2).min(60_000);
            self.deadline = Some(now.saturating_add(u64::from(self.interval)));
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn probe_retry_backoff_and_window_reopening() {
            let mut timer = PersistTimer::default();
            timer.observe(10, true, true, 1000);
            timer.observe(500, true, true, 2000);
            assert_eq!(timer.deadline(), Some(1010));
            assert!(!timer.transmitted(1009));
            assert!(timer.due(1010));
            assert!(timer.due(1011));
            assert!(timer.transmitted(1011));
            assert_eq!(timer.deadline(), Some(3011));
            timer.observe(2000, false, true, 1000);
            assert_eq!(timer.deadline(), None);
            timer.observe(2001, true, false, 1000);
            assert_eq!(timer.deadline(), None);
        }

        #[test]
        fn interval_is_bounded() {
            let mut timer = PersistTimer::default();
            timer.observe(0, true, true, u32::MAX);
            assert_eq!(timer.deadline(), Some(60_000));
            assert!(timer.transmitted(60_000));
            assert_eq!(timer.deadline(), Some(120_000));
        }
    }
}

/// Optional idle connection probing with explicit transmission confirmation.
pub mod keepalive {
    /// Result of polling an idle connection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Action {
        /// No work is due.
        Wait,
        /// Send an idle connection probe.
        Probe,
        /// The configured unanswered probe budget has been exhausted.
        Expired,
    }

    /// Keepalive policy using caller-supplied monotonic milliseconds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Keepalive {
        idle: u64,
        interval: u64,
        limit: u8,
        sent: u8,
        deadline: u64,
    }

    impl Keepalive {
        /// Enables keepalive with nonzero intervals and probe budget.
        pub fn new(now: u64, idle: u64, interval: u64, limit: u8) -> Option<Self> {
            if idle == 0 || interval == 0 || limit == 0 {
                return None;
            }
            Some(Self {
                idle,
                interval,
                limit,
                sent: 0,
                deadline: now.saturating_add(idle),
            })
        }

        /// Restarts idle detection after validated peer activity.
        pub fn activity(&mut self, now: u64) {
            self.sent = 0;
            self.deadline = now.saturating_add(self.idle);
        }

        /// Returns the next probe or expiration deadline.
        pub const fn deadline(&self) -> u64 {
            self.deadline
        }

        /// Polls without consuming a probe request.
        pub fn poll(&self, now: u64) -> Action {
            if now < self.deadline {
                Action::Wait
            } else if self.sent == self.limit {
                Action::Expired
            } else {
                Action::Probe
            }
        }

        /// Counts a probe only after successful transmission.
        pub fn transmitted(&mut self, now: u64) -> bool {
            if self.poll(now) != Action::Probe {
                return false;
            }
            self.sent += 1;
            self.deadline = now.saturating_add(self.interval);
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn unanswered_probes_and_activity_reset() {
            let mut timer = Keepalive::new(10, 100, 20, 2).unwrap();
            assert_eq!(timer.poll(109), Action::Wait);
            assert_eq!(timer.poll(110), Action::Probe);
            assert_eq!(timer.poll(111), Action::Probe);
            assert!(timer.transmitted(111));
            assert_eq!(timer.poll(130), Action::Wait);
            assert!(timer.transmitted(131));
            assert_eq!(timer.poll(151), Action::Expired);
            assert!(!timer.transmitted(151));
            timer.activity(152);
            assert_eq!(timer.deadline(), 252);
            assert_eq!(timer.poll(252), Action::Probe);
        }

        #[test]
        fn invalid_configuration_and_saturating_deadline() {
            assert!(Keepalive::new(0, 0, 1, 1).is_none());
            assert!(Keepalive::new(0, 1, 0, 1).is_none());
            assert!(Keepalive::new(0, 1, 1, 0).is_none());
            let timer = Keepalive::new(u64::MAX - 1, 10, 1, 1).unwrap();
            assert_eq!(timer.deadline(), u64::MAX);
        }
    }
}

/// Fixed TCP header length.
pub const MIN_HEADER_LEN: usize = 20;

/// Structural validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentError {
    /// Segment is shorter than its header.
    Truncated,
    /// Data offset is below the minimum header size.
    HeaderLength,
}

impl core::fmt::Display for SegmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated TCP segment",
            Self::HeaderLength => "invalid TCP data offset",
        })
    }
}

impl std::error::Error for SegmentError {}

/// A borrowed TCP option, excluding its kind and length bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpOption<'a> {
    /// End of option list.
    End,
    /// Single-byte padding.
    NoOperation,
    /// Length-prefixed option, including unknown kinds.
    Data {
        /// Wire option kind.
        kind: u8,
        /// Option data without the kind and length.
        data: &'a [u8],
    },
}

/// Decoded standard TCP option, borrowing variable-length data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedOption<'a> {
    /// End of option list.
    End,
    /// Single-byte padding.
    NoOperation,
    /// Maximum segment size.
    MaximumSegmentSize(u16),
    /// Advertised window scale (raw wire value).
    WindowScale(u8),
    /// Selective acknowledgment permitted.
    SackPermitted,
    /// Selective acknowledgment blocks in wire order.
    Sack(&'a [u8]),
    /// Timestamp value and echoed timestamp.
    Timestamp(u32, u32),
    /// Unrecognized option, preserved without copying.
    Unknown(TcpOption<'a>),
}

impl<'a> TcpOption<'a> {
    /// Decodes known option layouts. Negotiation and state validation are separate.
    pub fn decode(self) -> Result<DecodedOption<'a>, OptionError> {
        let decoded = match self {
            Self::End => DecodedOption::End,
            Self::NoOperation => DecodedOption::NoOperation,
            Self::Data {
                kind: 2,
                data: [a, b],
            } => DecodedOption::MaximumSegmentSize(u16::from_be_bytes([*a, *b])),
            Self::Data {
                kind: 3,
                data: [scale],
            } => DecodedOption::WindowScale(*scale),
            Self::Data { kind: 4, data: [] } => DecodedOption::SackPermitted,
            Self::Data { kind: 5, data } if !data.is_empty() && data.len().is_multiple_of(8) => {
                DecodedOption::Sack(data)
            }
            Self::Data {
                kind: 8,
                data: [a, b, c, d, e, f, g, h],
            } => DecodedOption::Timestamp(
                u32::from_be_bytes([*a, *b, *c, *d]),
                u32::from_be_bytes([*e, *f, *g, *h]),
            ),
            Self::Data {
                kind: 2 | 3 | 4 | 5 | 8,
                ..
            } => return Err(OptionError::Length),
            other => DecodedOption::Unknown(other),
        };
        Ok(decoded)
    }
}

/// Writes TCP options into caller-owned header storage without allocation.
pub struct OptionWriter<'a> {
    buffer: &'a mut [u8],
    used: usize,
}

impl<'a> OptionWriter<'a> {
    /// Accepts an option area of at most forty bytes.
    pub fn new(buffer: &'a mut [u8]) -> Option<Self> {
        if buffer.len() > 40 {
            return None;
        }
        Some(Self { buffer, used: 0 })
    }

    /// Appends a length-prefixed option atomically.
    fn append(&mut self, kind: u8, data: &[u8]) -> bool {
        let length = data.len() + 2;
        let Some(target) = self.buffer.get_mut(self.used..self.used + length) else {
            return false;
        };
        target[0] = kind;
        target[1] = length as u8;
        target[2..].copy_from_slice(data);
        self.used += length;
        true
    }

    /// Appends a single-byte NOP.
    pub fn nop(&mut self) -> bool {
        let Some(byte) = self.buffer.get_mut(self.used) else {
            return false;
        };
        *byte = 1;
        self.used += 1;
        true
    }

    /// Appends the maximum segment size option.
    pub fn mss(&mut self, value: u16) -> bool {
        self.append(2, &value.to_be_bytes())
    }

    /// Appends a valid window scale (zero through fourteen).
    pub fn window_scale(&mut self, scale: u8) -> bool {
        scale <= 14 && self.append(3, &[scale])
    }

    /// Appends SACK permitted.
    pub fn sack_permitted(&mut self) -> bool {
        self.append(4, &[])
    }

    /// Appends a timestamp and echoed timestamp.
    pub fn timestamp(&mut self, value: u32, echo: u32) -> bool {
        let mut data = [0; 8];
        data[..4].copy_from_slice(&value.to_be_bytes());
        data[4..].copy_from_slice(&echo.to_be_bytes());
        self.append(8, &data)
    }

    /// Appends one to four valid SACK blocks without intermediate storage.
    pub fn sack(&mut self, blocks: &[SackBlock]) -> bool {
        if blocks.is_empty() || blocks.len() > 4 || blocks.iter().any(|b| b.length().is_none()) {
            return false;
        }
        let length = 2 + blocks.len() * 8;
        let Some(target) = self.buffer.get_mut(self.used..self.used + length) else {
            return false;
        };
        target[0] = 5;
        target[1] = length as u8;
        for (block, bytes) in blocks
            .iter()
            .zip(target[2..].as_chunks_mut::<8>().0.iter_mut())
        {
            bytes[..4].copy_from_slice(&block.left.0.to_be_bytes());
            bytes[4..].copy_from_slice(&block.right.0.to_be_bytes());
        }
        self.used += length;
        true
    }

    /// Returns the number of encoded bytes before padding.
    pub const fn len(&self) -> usize {
        self.used
    }

    /// Reports whether no options have been written.
    pub const fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Pads to a four-byte boundary with EOL/zero bytes and returns the used area.
    /// Returns None if the provided storage cannot accommodate padding.
    pub fn finish(self) -> Option<&'a mut [u8]> {
        let end = (self.used + 3) & !3;
        let bytes = self.buffer.get_mut(..end)?;
        bytes[self.used..].fill(0);
        Some(bytes)
    }
}

/// Malformed TCP option encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionError {
    /// Missing length or incomplete option data.
    Truncated,
    /// Length is invalid for the option encoding.
    Length,
}

/// Options advertised in a SYN or SYN-ACK.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SynOptions {
    /// Advertised receive MSS.
    pub mss: Option<u16>,
    /// Receive window scale, capped at fourteen.
    pub window_scale: Option<u8>,
    /// Permission for the peer to send SACK blocks.
    pub sack_permitted: bool,
    /// Timestamp value and echo.
    pub timestamp: Option<(u32, u32)>,
}

impl SynOptions {
    /// Parses SYN options, retaining the first occurrence of each known option.
    /// The caller must ensure that the segment has SYN set.
    pub fn parse(bytes: &[u8]) -> Result<Self, OptionError> {
        let mut result = Self::default();
        for option in (TcpOptions { remaining: bytes }) {
            match option?.decode()? {
                DecodedOption::MaximumSegmentSize(value) if value != 0 => {
                    result.mss.get_or_insert(value);
                }
                DecodedOption::WindowScale(value) => {
                    result.window_scale.get_or_insert(value.min(14));
                }
                DecodedOption::SackPermitted => result.sack_permitted = true,
                DecodedOption::Timestamp(value, echo) => {
                    result.timestamp.get_or_insert((value, echo));
                }
                _ => {}
            }
        }
        Ok(result)
    }

    /// Negotiates directional capabilities from local and peer SYN advertisements.
    /// The fallback MSS is supplied by the IP family or path policy.
    pub fn negotiate(self, peer: Self, fallback_mss: u16) -> NegotiatedOptions {
        let (send_scale, receive_scale) = match (self.window_scale, peer.window_scale) {
            (Some(local), Some(remote)) => (remote.min(14), local.min(14)),
            _ => (0, 0),
        };
        NegotiatedOptions {
            send_mss: peer.mss.filter(|value| *value != 0).unwrap_or(fallback_mss),
            send_scale,
            receive_scale,
            send_sack: peer.sack_permitted,
            receive_sack: self.sack_permitted,
            timestamps: self.timestamp.is_some() && peer.timestamp.is_some(),
        }
    }
}

/// Directional capabilities after exchanging SYN advertisements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedOptions {
    /// Peer-advertised MSS, before applying path MTU limits.
    pub send_mss: u16,
    /// Scale applied to subsequent peer window advertisements.
    pub send_scale: u8,
    /// Scale used for subsequent local window advertisements.
    pub receive_scale: u8,
    /// Whether this endpoint may send SACK blocks.
    pub send_sack: bool,
    /// Whether this endpoint advertised permission to receive SACK blocks.
    pub receive_sack: bool,
    /// Whether both endpoints advertised timestamps.
    pub timestamps: bool,
}

#[cfg(test)]
mod negotiation_tests {
    use super::*;

    #[test]
    fn directional_negotiation_and_scale_clamping() {
        let local = SynOptions::parse(&[3, 3, 7, 4, 2]).unwrap();
        let peer = SynOptions::parse(&[2, 4, 5, 180, 3, 3, 255]).unwrap();
        let negotiated = local.negotiate(peer, 536);
        assert_eq!(negotiated.send_mss, 1460);
        assert_eq!(negotiated.send_scale, 14);
        assert_eq!(negotiated.receive_scale, 7);
        assert!(!negotiated.send_sack);
        assert!(negotiated.receive_sack);
        assert!(!negotiated.timestamps);
        let fallback = local.negotiate(SynOptions::default(), 1220);
        assert_eq!(fallback.send_mss, 1220);
        assert_eq!((fallback.send_scale, fallback.receive_scale), (0, 0));
    }

    #[test]
    fn malformed_and_duplicate_options() {
        assert_eq!(SynOptions::parse(&[2, 4, 1]), Err(OptionError::Truncated));
        let options = SynOptions::parse(&[3, 3, 2, 3, 3, 9, 0, 255]).unwrap();
        assert_eq!(options.window_scale, Some(2));
    }
}

/// Allocation-free iterator over the TCP option area.
pub struct TcpOptions<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for TcpOptions<'a> {
    type Item = Result<TcpOption<'a>, OptionError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&kind, rest) = self.remaining.split_first()?;
        self.remaining = &[];
        match kind {
            0 => Some(Ok(TcpOption::End)),
            1 => {
                self.remaining = rest;
                Some(Ok(TcpOption::NoOperation))
            }
            _ => {
                let Some((&length, data)) = rest.split_first() else {
                    return Some(Err(OptionError::Truncated));
                };
                if length < 2 {
                    return Some(Err(OptionError::Length));
                }
                let Some((data, tail)) = data.split_at_checked(usize::from(length - 2)) else {
                    return Some(Err(OptionError::Truncated));
                };
                self.remaining = tail;
                Some(Ok(TcpOption::Data { kind, data }))
            }
        }
    }
}

impl core::iter::FusedIterator for TcpOptions<'_> {}

/// Structurally validated segment. Caller supplies a complete IP payload;
/// checksum verification and TCP state processing are separate operations.
#[derive(Debug)]
pub struct TcpSegmentRef<'a> {
    bytes: &'a [u8],
    header_len: usize,
}

impl<'a> TcpSegmentRef<'a> {
    /// Validates the fixed header and data offset.
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SegmentError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(SegmentError::Truncated);
        }
        let header_len = usize::from(bytes[12] >> 4) * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(SegmentError::HeaderLength);
        }
        if bytes.len() < header_len {
            return Err(SegmentError::Truncated);
        }
        Ok(Self { bytes, header_len })
    }

    /// Verifies the checksum using the IPv4 pseudo-header.
    #[inline]
    pub fn verify_ipv4(&self, source: Ipv4Address, destination: Ipv4Address) -> bool {
        let Ok(length) = u16::try_from(self.bytes.len()) else {
            return false;
        };
        checksum(self.bytes, ipv4_seed(source, destination, 6, length)) == 0
    }

    /// Verifies the checksum using effective IPv6 upper-layer addresses.
    #[inline]
    pub fn verify_ipv6(&self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        let Ok(length) = u32::try_from(self.bytes.len()) else {
            return false;
        };
        checksum(self.bytes, ipv6_seed(source, destination, 6, length)) == 0
    }

    /// Source port.
    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    /// Destination port.
    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[2], self.bytes[3]])
    }

    /// Sequence number.
    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes(self.bytes[4..8].try_into().expect("validated header"))
    }

    /// Acknowledgment number.
    pub fn acknowledgment(&self) -> u32 {
        u32::from_be_bytes(self.bytes[8..12].try_into().expect("validated header"))
    }

    /// Eight traditional TCP control flags, in wire order.
    pub fn flags(&self) -> u8 {
        self.bytes[13]
    }

    /// Advertised receive window.
    pub fn window(&self) -> u16 {
        u16::from_be_bytes([self.bytes[14], self.bytes[15]])
    }

    /// Wire checksum (not verified by parsing).
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.bytes[16], self.bytes[17]])
    }

    /// Borrowed TCP options, not decoded.
    pub fn options(&self) -> &'a [u8] {
        &self.bytes[MIN_HEADER_LEN..self.header_len]
    }

    /// Iterates over options, stopping at End or the first malformed encoding.
    pub fn iter_options(&self) -> TcpOptions<'a> {
        TcpOptions {
            remaining: self.options(),
        }
    }

    /// Borrowed application data.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.header_len..]
    }
}

/// Computes the IPv4 checksum over an already structurally validated segment.
/// The slices must cover exactly the wire length, including the header.
/// Returns None for an invalid length; does not modify or copy the slices.
pub fn checksum_ipv4_segments<'a>(
    source: Ipv4Address,
    destination: Ipv4Address,
    length: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    if length < MIN_HEADER_LEN {
        return None;
    }
    let wire_length = u16::try_from(length).ok()?;
    let seed = ipv4_seed(source, destination, 6, wire_length);
    checksum_segments_with_zeroed_field(seed, length, 16, segments)
}

/// Computes the IPv6 checksum over an already structurally validated segment.
/// The slices must cover exactly the wire length, including the header.
/// Returns None for an invalid length; does not modify or copy the slices.
pub fn checksum_ipv6_segments<'a>(
    source: Ipv6Address,
    destination: Ipv6Address,
    length: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    if length < MIN_HEADER_LEN {
        return None;
    }
    let wire_length = u32::try_from(length).ok()?;
    let seed = ipv6_seed(source, destination, 6, wire_length);
    checksum_segments_with_zeroed_field(seed, length, 16, segments)
}

/// Recomputes the IPv4 checksum in place. Returns false on invalid structure or length.
pub fn update_checksum_ipv4(
    bytes: &mut [u8],
    source: Ipv4Address,
    destination: Ipv4Address,
) -> bool {
    let Ok(view) = TcpSegmentRef::parse(bytes) else {
        return false;
    };
    let Ok(length) = u16::try_from(view.bytes.len()) else {
        return false;
    };
    let bytes = &mut bytes[..usize::from(length)];
    bytes[16..18].fill(0);
    let value = checksum(bytes, ipv4_seed(source, destination, 6, length));
    bytes[16..18].copy_from_slice(&value.to_be_bytes());
    true
}

/// Recomputes the IPv6 checksum in place using effective upper-layer addresses.
/// Returns false on invalid structure or length.
pub fn update_checksum_ipv6(
    bytes: &mut [u8],
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    let Ok(view) = TcpSegmentRef::parse(bytes) else {
        return false;
    };
    let size = view.bytes.len();
    let Ok(length) = u32::try_from(size) else {
        return false;
    };
    let bytes = &mut bytes[..size];
    bytes[16..18].fill(0);
    let value = checksum(bytes, ipv6_seed(source, destination, 6, length));
    bytes[16..18].copy_from_slice(&value.to_be_bytes());
    true
}

/// Fields of a TCP header, excluding data offset and checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFields {
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// Sequence number.
    pub sequence: Sequence,
    /// Acknowledgment number.
    pub acknowledgment: Sequence,
    /// Eight traditional control flags.
    pub flags: u8,
    /// Advertised window.
    pub window: u16,
    /// Urgent pointer.
    pub urgent_pointer: u16,
}

impl HeaderFields {
    /// Encodes the fixed header and preserves the caller's existing options.
    /// The slice must be exactly 20 to 60 bytes and aligned to four bytes in length.
    /// Invalid lengths leave the slice unchanged. The checksum is initially zero.
    pub fn encode(self, header: &mut [u8]) -> Result<(), SegmentError> {
        let length = header.len();
        if !(MIN_HEADER_LEN..=60).contains(&length) || !length.is_multiple_of(4) {
            return Err(SegmentError::HeaderLength);
        }
        header[..2].copy_from_slice(&self.source_port.to_be_bytes());
        header[2..4].copy_from_slice(&self.destination_port.to_be_bytes());
        header[4..8].copy_from_slice(&self.sequence.0.to_be_bytes());
        header[8..12].copy_from_slice(&self.acknowledgment.0.to_be_bytes());
        header[12] = ((length / 4) as u8) << 4;
        header[13] = self.flags;
        header[14..16].copy_from_slice(&self.window.to_be_bytes());
        header[16..18].fill(0);
        header[18..20].copy_from_slice(&self.urgent_pointer.to_be_bytes());
        Ok(())
    }
}

/// Mutable TCP segment with a validated, invariant header length.
pub struct TcpSegmentMut<'a> {
    bytes: &'a mut [u8],
    header_len: usize,
}

impl<'a> TcpSegmentMut<'a> {
    /// Validates the segment before permitting mutation.
    pub fn parse(bytes: &'a mut [u8]) -> Result<Self, SegmentError> {
        let header_len = TcpSegmentRef::parse(bytes)?.header_len;
        Ok(Self { bytes, header_len })
    }

    /// Borrows the current segment without repeating structural validation.
    pub fn view(&self) -> TcpSegmentRef<'_> {
        TcpSegmentRef {
            bytes: self.bytes,
            header_len: self.header_len,
        }
    }

    /// Replaces fixed header fields while preserving options and payload.
    /// Clears the checksum; recompute it before transmission.
    pub fn set_header(&mut self, fields: HeaderFields) {
        fields
            .encode(&mut self.bytes[..self.header_len])
            .expect("validated header length");
    }

    /// Borrows the option area and clears the previous checksum.
    pub fn options_mut(&mut self) -> &mut [u8] {
        self.bytes[16..18].fill(0);
        &mut self.bytes[MIN_HEADER_LEN..self.header_len]
    }

    /// Borrows the payload and clears the previous checksum.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self.bytes[16..18].fill(0);
        &mut self.bytes[self.header_len..]
    }

    /// Recomputes the IPv4 checksum, rejecting an unrepresentable wire length.
    pub fn update_ipv4(&mut self, source: Ipv4Address, destination: Ipv4Address) -> bool {
        update_checksum_ipv4(self.bytes, source, destination)
    }

    /// Recomputes the IPv6 checksum, rejecting an unrepresentable wire length.
    pub fn update_ipv6(&mut self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        update_checksum_ipv6(self.bytes, source, destination)
    }
}

/// A TCP segment retaining its original storage owner.
/// Structural validation never copies or flattens the payload.
pub struct TcpSegment<B>(B);

impl<B: AsRef<[u8]>> TcpSegment<B> {
    /// Validates and moves the original owner, returning it on failure.
    pub fn from_owner(owner: B) -> Result<Self, (SegmentError, B)> {
        match TcpSegmentRef::parse(owner.as_ref()) {
            Ok(_) => Ok(Self(owner)),
            Err(error) => Err((error, owner)),
        }
    }

    /// Borrows the current valid wire range.
    pub fn view(&self) -> Result<TcpSegmentRef<'_>, SegmentError> {
        TcpSegmentRef::parse(self.0.as_ref())
    }

    /// Returns the original storage owner without copying it.
    pub fn into_owner(self) -> B {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutable_segment_preserves_owner_and_header_boundary() {
        let mut bytes = [0; 27];
        bytes[12] = 0x60;
        let address = bytes.as_ptr();
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let mut segment = TcpSegmentMut::parse(&mut bytes).unwrap();
        segment.options_mut().copy_from_slice(&[1, 1, 0, 0]);
        segment.payload_mut().copy_from_slice(&[1, 2, 3]);
        segment.set_header(HeaderFields {
            source_port: 1234,
            destination_port: 443,
            sequence: Sequence(42),
            acknowledgment: Sequence(17),
            flags: 0x10,
            window: 4096,
            urgent_pointer: 0,
        });
        assert_eq!(segment.view().options(), &[1, 1, 0, 0]);
        assert_eq!(segment.view().payload(), &[1, 2, 3]);
        assert_eq!(segment.view().payload().as_ptr(), address.wrapping_add(24));
        assert!(segment.update_ipv4(source, destination));
        assert!(segment.view().verify_ipv4(source, destination));
        segment.payload_mut()[0] = 4;
        assert_eq!(segment.view().checksum(), 0);
    }

    #[test]
    fn option_writer_roundtrip_and_capacity() {
        let mut bytes = [0xa5; 40];
        let mut writer = OptionWriter::new(&mut bytes).unwrap();
        assert!(writer.is_empty());
        assert!(writer.mss(1460));
        assert!(!writer.window_scale(15));
        assert!(writer.window_scale(7));
        assert!(writer.sack_permitted());
        assert!(writer.timestamp(42, 17));
        let block = SackBlock {
            left: Sequence(u32::MAX),
            right: Sequence(2),
        };
        assert!(writer.sack(&[block]));
        assert!(!writer.sack(&[block; 4]));
        assert_eq!(writer.len(), 29);
        let options = writer.finish().unwrap();
        assert_eq!(options.len(), 32);
        let mut iter = TcpOptions { remaining: options };
        assert_eq!(
            iter.next().unwrap().unwrap().decode(),
            Ok(DecodedOption::MaximumSegmentSize(1460))
        );
        assert_eq!(
            iter.next().unwrap().unwrap().decode(),
            Ok(DecodedOption::WindowScale(7))
        );
        assert_eq!(
            iter.next().unwrap().unwrap().decode(),
            Ok(DecodedOption::SackPermitted)
        );
        assert_eq!(
            iter.next().unwrap().unwrap().decode(),
            Ok(DecodedOption::Timestamp(42, 17))
        );
        let DecodedOption::Sack(data) = iter.next().unwrap().unwrap().decode().unwrap() else {
            panic!("expected SACK");
        };
        assert_eq!(sack_blocks(data).unwrap().next(), Some(block));
        assert_eq!(iter.next(), Some(Ok(TcpOption::End)));
        assert_eq!(iter.next(), None);
        assert_eq!(&bytes[32..], &[0xa5; 8]);
    }

    #[test]
    fn header_encoding_preserves_options_and_rejects_invalid_lengths() {
        let fields = HeaderFields {
            source_port: 1234,
            destination_port: 443,
            sequence: Sequence(u32::MAX),
            acknowledgment: Sequence(42),
            flags: 0x12,
            window: 4096,
            urgent_pointer: 7,
        };
        for length in 0..=64 {
            let mut storage = [0xa5; 64];
            let result = fields.encode(&mut storage[..length]);
            if (20..=60).contains(&length) && length.is_multiple_of(4) {
                assert!(result.is_ok());
                let view = TcpSegmentRef::parse(&storage[..length]).unwrap();
                assert_eq!(view.source_port(), 1234);
                assert_eq!(view.destination_port(), 443);
                assert_eq!(view.sequence(), u32::MAX);
                assert_eq!(view.acknowledgment(), 42);
                assert_eq!(view.flags(), 0x12);
                assert_eq!(view.window(), 4096);
                assert_eq!(view.checksum(), 0);
                assert_eq!(&storage[18..20], &[0, 7]);
                assert_eq!(&storage[20..], &[0xa5; 44]);
            } else {
                assert_eq!(result, Err(SegmentError::HeaderLength));
                assert_eq!(storage, [0xa5; 64]);
            }
        }
    }

    #[test]
    fn retransmission_timer_preserves_oldest_deadline_and_backs_off() {
        let mut rtt = RttEstimator::new();
        let mut timer = RetransmissionTimer::default();
        assert!(!timer.expired(1000));
        timer.arm(100, &rtt);
        timer.arm(500, &rtt);
        assert_eq!(timer.deadline(), Some(1100));
        assert!(!timer.on_timeout(1099, &mut rtt));
        assert_eq!(rtt.timeout(), 1000);
        assert!(timer.on_timeout(1100, &mut rtt));
        assert_eq!(timer.deadline(), Some(3100));
        assert_eq!(rtt.timeout(), 2000);
        timer.restart(1200, &rtt);
        assert_eq!(timer.deadline(), Some(3200));
        timer.disarm();
        assert!(!timer.on_timeout(5000, &mut rtt));
        assert_eq!(timer.deadline(), None);
        timer.arm(u64::MAX - 1, &rtt);
        assert_eq!(timer.deadline(), Some(u64::MAX));
    }

    #[test]
    fn rtt_estimator_smooths_and_backs_off() {
        let mut rtt = RttEstimator::new();
        assert_eq!(rtt.timeout(), 1000);
        assert_eq!(rtt.smoothed(), None);
        rtt.sample(1000);
        assert_eq!(rtt.smoothed(), Some(1000));
        assert_eq!(rtt.timeout(), 3000);
        rtt.sample(1400);
        assert_eq!(rtt.smoothed(), Some(1050));
        assert_eq!(rtt.timeout(), 2950);
        rtt.backoff();
        assert_eq!(rtt.timeout(), 5900);
        for _ in 0..10 {
            rtt.backoff();
        }
        assert_eq!(rtt.timeout(), 60_000);
        rtt.sample(u32::MAX);
        assert_eq!(rtt.timeout(), 60_000);
        let mut fast = RttEstimator::new();
        fast.sample(0);
        assert_eq!(fast.timeout(), 1000);
    }

    #[test]
    fn receive_window_wrap_and_zero_window_rules() {
        let start = Sequence(u32::MAX - 1);
        let mut window = ReceiveWindow::new(start, 4).unwrap();
        assert!(window.accepts(start, 0));
        assert!(window.accepts(Sequence(1), 1));
        assert!(!window.accepts(Sequence(2), 0));
        assert!(window.accepts(Sequence(u32::MAX - 2), 2));
        assert!(!window.consume(Sequence(0), 1));
        assert!(!window.consume(start, 5));
        assert!(window.consume(start, 4));
        assert_eq!(window.next(), Sequence(2));
        assert_eq!(window.available(), 0);
        assert!(window.accepts(Sequence(2), 0));
        assert!(!window.accepts(Sequence(2), 1));
        assert!(!window.accepts(Sequence(1), 0));
        assert!(!window.release(u32::MAX));
        assert!(window.release(4));
        assert_eq!(window.available(), 4);
        assert!(ReceiveWindow::new(start, 0x8000_0000).is_none());
    }

    #[test]
    fn send_window_handles_wrap_shrink_and_invalid_ack() {
        let start = Sequence(u32::MAX - 3);
        let mut window = SendWindow::new(start, 8);
        assert_eq!(window.reserve(6), Some(start));
        assert_eq!(window.next(), Sequence(2));
        assert_eq!(window.available(), 2);
        let before = window;
        assert_eq!(window.reserve(3), None);
        assert_eq!(window.acknowledge(start.advance(7)), None);
        assert_eq!(window.acknowledge(Sequence(start.0 - 1)), None);
        assert!(!window.set_advertised(1, 15));
        assert_eq!(window, before);
        assert!(window.set_advertised(2, 0));
        assert_eq!(window.available(), 0);
        assert_eq!(window.acknowledge(Sequence(0)), Some(4));
        assert_eq!(window.acknowledge(Sequence(0)), Some(0));
        assert_eq!(window.outstanding(), 2);
        assert_eq!(window.acknowledge(Sequence(2)), Some(2));
        assert_eq!(window.available(), 2);
        assert!(window.set_advertised(u16::MAX, 14));
        assert_eq!(window.available(), 0x3fff_c000);
    }

    #[test]
    fn sack_blocks_preserve_wire_order_and_wrap() {
        let data = [255, 255, 255, 254, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 7];
        let mut blocks = sack_blocks(&data).unwrap();
        assert_eq!(blocks.len(), 2);
        let first = blocks.next().unwrap();
        assert_eq!(first.left, Sequence(u32::MAX - 1));
        assert_eq!(first.right, Sequence(2));
        assert_eq!(first.length(), Some(4));
        assert_eq!(blocks.next().unwrap().length(), None);
        assert_eq!(blocks.next(), None);
        assert!(sack_blocks(&data[..15]).is_none());
        assert!(sack_blocks(&[]).is_none());
    }

    #[test]
    fn sequence_arithmetic_wraps_without_total_order() {
        use core::cmp::Ordering;
        let start = Sequence(u32::MAX - 2);
        let end = start.advance(5);
        assert_eq!(end, Sequence(2));
        assert_eq!(start.distance_to(end), 5);
        assert_eq!(start.serial_cmp(end), Some(Ordering::Less));
        assert_eq!(end.serial_cmp(start), Some(Ordering::Greater));
        assert_eq!(start.serial_cmp(start), Some(Ordering::Equal));
        assert_eq!(start.serial_cmp(start.advance(0x8000_0000)), None);
        assert!(Sequence(0).in_window(start, 5));
        assert!(!end.in_window(start, 5));
        assert!(!start.in_window(start, 0));
        assert!(!start.in_window(start, 0x8000_0000));
    }

    #[test]
    fn options_borrow_data_and_stop_at_end() {
        let mut bytes = [0; 32];
        bytes[12] = 0x80;
        bytes[20..].copy_from_slice(&[1, 2, 4, 5, 180, 99, 3, 42, 0, 255, 255, 255]);
        let segment = TcpSegmentRef::parse(&bytes).unwrap();
        let mut options = segment.iter_options();
        assert_eq!(options.next(), Some(Ok(TcpOption::NoOperation)));
        assert_eq!(
            options.next(),
            Some(Ok(TcpOption::Data {
                kind: 2,
                data: &bytes[23..25],
            }))
        );
        assert_eq!(
            options.next(),
            Some(Ok(TcpOption::Data {
                kind: 99,
                data: &bytes[27..28],
            }))
        );
        assert_eq!(options.next(), Some(Ok(TcpOption::End)));
        assert_eq!(options.next(), None);
    }

    #[test]
    fn decodes_standard_option_layouts() {
        for (kind, data, expected) in [
            (2, &[5, 180][..], DecodedOption::MaximumSegmentSize(1460)),
            (3, &[7][..], DecodedOption::WindowScale(7)),
            (4, &[][..], DecodedOption::SackPermitted),
            (
                8,
                &[0, 0, 0, 1, 0, 0, 0, 2][..],
                DecodedOption::Timestamp(1, 2),
            ),
        ] {
            assert_eq!(TcpOption::Data { kind, data }.decode(), Ok(expected));
        }
        let data = [0; 8];
        assert_eq!(
            TcpOption::Data {
                kind: 5,
                data: &data
            }
            .decode(),
            Ok(DecodedOption::Sack(&data))
        );
        for kind in [2, 3, 4, 5, 8] {
            assert_eq!(
                TcpOption::Data {
                    kind,
                    data: &[0; 3]
                }
                .decode(),
                Err(OptionError::Length)
            );
        }
    }

    #[test]
    fn malformed_options_stop_iteration() {
        for (remaining, error) in [
            (&[2][..], OptionError::Truncated),
            (&[2, 1, 1][..], OptionError::Length),
            (&[2, 4, 1][..], OptionError::Truncated),
        ] {
            let mut options = TcpOptions { remaining };
            assert_eq!(options.next(), Some(Err(error)));
            assert_eq!(options.next(), None);
        }
    }

    #[test]
    fn scatter_checksum_matches_in_place_update() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [42; 23];
        bytes[12] = 0x50;
        let mut expected = bytes;
        assert!(update_checksum_ipv4(&mut expected, source, destination));
        let expected4 = u16::from_be_bytes([expected[16], expected[17]]);
        assert!(update_checksum_ipv6(&mut expected, source6, destination6));
        let expected6 = u16::from_be_bytes([expected[16], expected[17]]);
        for split in 0..=bytes.len() {
            let segments = [&bytes[..split], &[], &bytes[split..]];
            assert_eq!(
                checksum_ipv4_segments(source, destination, bytes.len(), segments),
                Some(expected4)
            );
            assert_eq!(
                checksum_ipv6_segments(source6, destination6, bytes.len(), segments),
                Some(expected6)
            );
        }
    }

    #[test]
    fn checksum_updates_preserve_payload_and_reject_invalid_buffers() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [0; 23];
        bytes[12] = 0x50;
        bytes[20..].fill(42);
        let original = bytes;
        assert!(update_checksum_ipv4(&mut bytes, source, destination));
        assert!(
            TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        assert!(update_checksum_ipv6(&mut bytes, source6, destination6));
        assert!(
            TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
        assert_eq!(&bytes[..16], &original[..16]);
        assert_eq!(&bytes[18..], &original[18..]);
        let mut invalid = [42; 3];
        assert!(!update_checksum_ipv4(&mut invalid, source, destination));
        assert!(!update_checksum_ipv6(&mut invalid, source6, destination6));
        assert_eq!(invalid, [42; 3]);
    }

    #[test]
    fn verifies_ip_checksums_and_rejects_corruption() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [0; 21];
        bytes[12] = 0x50;
        bytes[20] = 42;
        let value = checksum(&bytes, ipv4_seed(source, destination, 6, 21));
        bytes[16..18].copy_from_slice(&value.to_be_bytes());
        let view = TcpSegmentRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv4(source, destination));
        assert!(!view.verify_ipv4(source, source));
        bytes[20] ^= 1;
        assert!(
            !TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        bytes[20] ^= 1;
        bytes[16..18].fill(0);
        let value = checksum(&bytes, ipv6_seed(source6, destination6, 6, 21));
        bytes[16..18].copy_from_slice(&value.to_be_bytes());
        let view = TcpSegmentRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv6(source6, destination6));
        assert!(!view.verify_ipv6(source6, source6));
        bytes[20] ^= 1;
        assert!(
            !TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
    }

    #[test]
    fn original_owner_is_returned_on_success_and_failure() {
        let mut bytes = vec![0; 24].into_boxed_slice();
        bytes[12] = 0x50;
        let address = bytes.as_ptr();
        let segment = TcpSegment::from_owner(bytes).unwrap();
        assert_eq!(
            segment.view().unwrap().payload().as_ptr(),
            address.wrapping_add(20)
        );
        let owner = segment.into_owner();
        assert_eq!(owner.as_ptr(), address);

        let invalid = vec![0; 19].into_boxed_slice();
        let address = invalid.as_ptr();
        let Err((SegmentError::Truncated, owner)) = TcpSegment::from_owner(invalid) else {
            panic!("validation must return the original owner");
        };
        assert_eq!(owner.as_ptr(), address);
    }

    #[test]
    fn checks_offset_before_accessing_payload() {
        let mut bytes = [0; 27];
        assert!(matches!(
            TcpSegmentRef::parse(&bytes),
            Err(SegmentError::HeaderLength)
        ));
        bytes[12] = 0x80;
        assert!(matches!(
            TcpSegmentRef::parse(&bytes),
            Err(SegmentError::Truncated)
        ));
        bytes[12] = 0x60;
        bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
        bytes[13] = 0x12;
        let segment = TcpSegmentRef::parse(&bytes).unwrap();
        assert_eq!(segment.destination_port(), 443);
        assert_eq!(segment.flags(), 0x12);
        assert_eq!(segment.options().len(), 4);
        assert_eq!(segment.payload().len(), 3);
        assert_eq!(segment.payload().as_ptr(), bytes[24..].as_ptr());
    }
}
