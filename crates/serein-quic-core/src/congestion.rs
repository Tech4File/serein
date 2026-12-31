//! Bounded RFC 9002 NewReno congestion controller.
//!
//! This is the congestion-control half of RFC 9002 that `recovery` deliberately
//! leaves to its owner: one controller belongs to one QUIC connection and is
//! driven by the byte counts the recovery state already reports. It allocates
//! nothing, never blocks, and keeps every operation saturating so a hostile or
//! broken peer cannot overflow the window arithmetic.
//!
//! What this module is: the RFC 9002 §7.2 initial window, §7.3 slow start and
//! congestion avoidance, §7.6 congestion events with one loss reduction per
//! recovery period, §7.6.2 persistent-congestion collapse, and the §7.7 pacing
//! interval the caller may use to space its sends.
//!
//! What this module is not: it does not own packets, timers, flow control, or a
//! socket. The caller must (a) serialize access, (b) pass the real bytes in
//! flight, and (c) itself honour [`CongestionController::can_send`] before it
//! writes a datagram. A connection that ignores this controller is not
//! congestion controlled, whatever it imported.

/// Conservative default maximum datagram size (RFC 9000 §14).
pub const MAX_DATAGRAM_SIZE: usize = 1_200;
/// RFC 9002 §7.2: `kMinimumWindow` is two datagrams.
pub const MINIMUM_WINDOW_DATAGRAMS: usize = 2;
const INITIAL_WINDOW_DATAGRAMS: usize = 10;
const INITIAL_WINDOW_BYTES_FLOOR: usize = 14_720;
/// RFC 9002 §7.7: pacing spreads the window over 1.25 smoothed RTTs.
const PACING_NUMERATOR: u64 = 4;
const PACING_DENOMINATOR: u64 = 5;
/// RFC 9000 §17.0: a UDP payload can never exceed the IP maximum.
pub const MAX_UDP_PAYLOAD: usize = 65_527;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CongestionError {
    /// A zero or oversized maximum datagram size was requested.
    InvalidDatagramSize,
}

/// RFC 9002 §7.2 initial window, exactly as specified:
/// `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`.
pub fn initial_window_bytes(max_datagram_size: usize) -> usize {
    let ten = max_datagram_size.saturating_mul(INITIAL_WINDOW_DATAGRAMS);
    let two = max_datagram_size.saturating_mul(MINIMUM_WINDOW_DATAGRAMS);
    ten.min(INITIAL_WINDOW_BYTES_FLOOR.max(two))
}

/// RFC 9002 §7.2 `kMinimumWindow`: two datagrams.
pub fn minimum_window_bytes(max_datagram_size: usize) -> usize {
    max_datagram_size.saturating_mul(MINIMUM_WINDOW_DATAGRAMS)
}

/// One connection's congestion state.
#[derive(Clone, Copy, Debug)]
pub struct CongestionController {
    max_datagram_size: usize,
    window_bytes: usize,
    slow_start_threshold: usize,
    /// Start of the current recovery period; escapes §7.6 double reduction.
    recovery_start_micros: Option<u64>,
}

impl CongestionController {
    pub fn new(max_datagram_size: usize) -> Result<Self, CongestionError> {
        if max_datagram_size == 0 || max_datagram_size > MAX_UDP_PAYLOAD {
            return Err(CongestionError::InvalidDatagramSize);
        }
        let window = initial_window_bytes(max_datagram_size);
        Ok(Self {
            max_datagram_size,
            window_bytes: window,
            slow_start_threshold: usize::MAX,
            recovery_start_micros: None,
        })
    }

    pub fn max_datagram_size(&self) -> usize {
        self.max_datagram_size
    }

    pub fn window_bytes(&self) -> usize {
        self.window_bytes
    }

    pub fn minimum_window_bytes(&self) -> usize {
        minimum_window_bytes(self.max_datagram_size)
    }

    pub fn slow_start_threshold(&self) -> usize {
        self.slow_start_threshold
    }

    /// RFC 9002 §7.3.1: slow start is simply "window below the threshold".
    pub fn slow_start(&self) -> bool {
        self.window_bytes < self.slow_start_threshold
    }

    pub fn recovery_start_micros(&self) -> Option<u64> {
        self.recovery_start_micros
    }

    /// Bytes this connection may still put on the wire given what is already in
    /// flight. Saturates at zero instead of underflowing.
    pub fn available_bytes(&self, bytes_in_flight: usize) -> usize {
        self.window_bytes.saturating_sub(bytes_in_flight)
    }

    /// True when a datagram of `bytes` fits inside the remaining window.
    /// A datagram larger than the whole window is only allowed while nothing is
    /// in flight, so a connection can always make minimal forward progress.
    pub fn can_send(&self, bytes_in_flight: usize, bytes: usize) -> bool {
        if bytes == 0 {
            return false;
        }
        if bytes_in_flight == 0 && bytes <= self.window_bytes {
            return true;
        }
        bytes <= self.available_bytes(bytes_in_flight)
    }

    /// RFC 9002 §7.3. `sent_at_micros` is the send time of the largest newly
    /// acknowledged packet; acknowledgements of packets sent in the current
    /// recovery period do not grow the window.
    pub fn on_packets_acked(
        &mut self,
        bytes_acked: usize,
        sent_at_micros: Option<u64>,
    ) -> Result<(), CongestionError> {
        if bytes_acked == 0 {
            return Ok(());
        }
        if let (Some(recovery_start), Some(sent_at)) = (self.recovery_start_micros, sent_at_micros)
        {
            if sent_at <= recovery_start {
                return Ok(());
            }
        }
        if self.slow_start() {
            self.window_bytes = self.window_bytes.saturating_add(bytes_acked);
        } else {
            // RFC 9002 §7.3.2: at most one datagram per window of acknowledged data.
            let increment = self
                .max_datagram_size
                .saturating_mul(bytes_acked)
                .checked_div(self.window_bytes.max(1))
                .unwrap_or(0);
            self.window_bytes = self.window_bytes.saturating_add(increment);
        }
        Ok(())
    }

    /// RFC 9002 §7.6. `sent_at_micros` is the send time of the largest packet
    /// reported lost; a loss of a packet sent in the current recovery period is
    /// part of the same congestion event and must not halve the window twice.
    pub fn on_congestion_event(&mut self, sent_at_micros: u64, now_micros: u64) {
        if let Some(recovery_start) = self.recovery_start_micros {
            if sent_at_micros <= recovery_start {
                return;
            }
        }
        self.recovery_start_micros = Some(now_micros.max(sent_at_micros));
        self.window_bytes = (self.window_bytes / 2).max(self.minimum_window_bytes());
        self.slow_start_threshold = self.window_bytes;
    }

    /// RFC 9002 §7.6.2: collapse to `kMinimumWindow` and leave the recovery
    /// period, so the next loss is a new congestion event.
    pub fn on_persistent_congestion(&mut self) {
        self.window_bytes = self.minimum_window_bytes();
        self.slow_start_threshold = self.window_bytes;
        self.recovery_start_micros = None;
    }

    /// RFC 9002 §7.7 pacing interval for one datagram, in microseconds.
    /// `smoothed_rtt_micros` is clamped to at least 1 µs, and the result is never
    /// zero so callers cannot spin on a zero-length delay.
    pub fn pacing_interval_micros(&self, bytes: usize, smoothed_rtt_micros: u64) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let rtt = smoothed_rtt_micros.max(1) as u128;
        let numerator = rtt
            .saturating_mul(bytes as u128)
            .saturating_mul(PACING_NUMERATOR as u128);
        let denominator = (self.window_bytes.max(1) as u128) * (PACING_DENOMINATOR as u128);
        let interval = numerator / denominator;
        interval.clamp(1, u64::MAX as u128) as u64
    }
}

/// RFC 9002 §7.7 send pacer.
///
/// The controller decides *whether* a packet may fly (congestion window); the
/// pacer decides *when*, by spacing datagrams with the controller's own pacing
/// interval. It has no clock of its own: every call passes monotonic
/// microseconds, so tests and callers stay deterministic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pacer {
    next_send_micros: u64,
}

impl Pacer {
    pub const fn new() -> Self {
        Self {
            next_send_micros: 0,
        }
    }

    /// Next microsecond at which a send is allowed.
    pub fn next_send_micros(&self) -> u64 {
        self.next_send_micros
    }

    /// Consume one send slot for a datagram paced by `interval_micros`.
    /// Returns false when the caller is early; early senders must not consume the
    /// slot, so a busy sender cannot buy future credit by asking repeatedly.
    pub fn try_consume(&mut self, now_micros: u64, interval_micros: u64) -> bool {
        if now_micros < self.next_send_micros {
            return false;
        }
        self.next_send_micros = now_micros.saturating_add(interval_micros.max(1));
        true
    }

    /// Forget pacing state, e.g. after the connection becomes idle again.
    pub fn reset(&mut self) {
        self.next_send_micros = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> CongestionController {
        CongestionController::new(MAX_DATAGRAM_SIZE).expect("valid datagram size")
    }

    #[test]
    fn initial_window_follows_the_rfc_9002_formula() {
        // min(10 * mds, max(2 * mds, 14720))
        assert_eq!(initial_window_bytes(1_200), 12_000);
        assert_eq!(initial_window_bytes(1_200), 10 * 1_200);
        assert_eq!(initial_window_bytes(800), 8_000);
        // Large MTU: the 14720 floor wins over 2 * mds only when it is larger.
        assert_eq!(initial_window_bytes(1_600), 14_720);
        assert_eq!(initial_window_bytes(9_000), 18_000);
        assert_eq!(minimum_window_bytes(1_200), 2_400);
    }

    #[test]
    fn rejects_impossible_datagram_sizes() {
        assert_eq!(
            CongestionController::new(0).unwrap_err(),
            CongestionError::InvalidDatagramSize
        );
        assert_eq!(
            CongestionController::new(MAX_UDP_PAYLOAD + 1).unwrap_err(),
            CongestionError::InvalidDatagramSize
        );
        assert!(CongestionController::new(1).is_ok());
    }

    #[test]
    fn can_send_respects_the_window_and_always_allows_a_first_datagram() {
        let mut c = controller();
        assert_eq!(c.window_bytes(), 12_000);
        assert!(c.can_send(0, 1_200));
        assert!(!c.can_send(0, 0));
        // A datagram bigger than the window is still allowed on an idle path.
        assert!(c.can_send(0, 12_000));
        c.on_congestion_event(0, 0);
        assert_eq!(c.window_bytes(), 6_000);
        assert!(!c.can_send(0, 6_001));
        assert!(c.can_send(0, 6_000));
        assert!(!c.can_send(6_000, 1));
        assert!(c.can_send(4_800, 1_200));
    }

    #[test]
    fn slow_start_grows_by_acknowledged_bytes_until_the_threshold() {
        let mut c = controller();
        c.slow_start_threshold = 20_000;
        assert!(c.slow_start());
        let before = c.window_bytes();
        c.on_packets_acked(2_400, Some(1)).unwrap();
        assert_eq!(c.window_bytes(), before + 2_400);
        // RFC 9002 does not clamp slow start at the threshold; it grows past it
        // and then follows congestion avoidance from the next acknowledgement.
        c.on_packets_acked(12_000, Some(2)).unwrap();
        assert_eq!(c.window_bytes(), 26_400);
        assert!(!c.slow_start());
        let before = c.window_bytes();
        c.on_packets_acked(2_400, Some(3)).unwrap();
        assert_eq!(c.window_bytes(), before + 1_200 * 2_400 / before);
    }

    #[test]
    fn congestion_avoidance_adds_at_most_one_datagram_per_window() {
        let mut c = controller();
        c.slow_start_threshold = c.window_bytes();
        let before = c.window_bytes();
        c.on_packets_acked(12_000, Some(1)).unwrap();
        // 1200 * 12000 / 12000 = 1200 bytes, i.e. exactly one datagram per window.
        assert_eq!(c.window_bytes(), before + 1_200);
        c.on_packets_acked(1_200, Some(2)).unwrap();
        let grown = c.window_bytes() - (before + 1_200);
        assert!(
            grown < 1_200,
            "partial window must add less than a datagram"
        );
    }

    #[test]
    fn one_loss_halves_once_per_recovery_period() {
        let mut c = controller();
        let initial = c.window_bytes();
        c.on_congestion_event(1_000, 10_000);
        assert_eq!(c.window_bytes(), initial / 2);
        assert!(!c.slow_start());
        assert_eq!(c.slow_start_threshold(), initial / 2);
        // Another loss of a packet sent inside the same recovery period is ignored.
        c.on_congestion_event(2_000, 11_000);
        assert_eq!(c.window_bytes(), initial / 2);
        // Acknowledgements of packets from the same period also do not grow it.
        c.on_packets_acked(9_000, Some(1_500)).unwrap();
        assert_eq!(c.window_bytes(), initial / 2);
        // A later send and loss is a new event.
        c.on_packets_acked(1_200, Some(12_000)).unwrap();
        assert!(c.window_bytes() > initial / 2);
        let before = c.window_bytes();
        c.on_congestion_event(12_500, 13_000);
        assert_eq!(c.window_bytes(), (before / 2).max(2_400));
    }

    #[test]
    fn repeated_losses_never_go_below_the_minimum_window() {
        let mut c = controller();
        let mut now = 1_000;
        for _ in 0..40 {
            c.on_congestion_event(now, now + 1);
            now += 1_000;
        }
        assert_eq!(c.window_bytes(), 2_400);
        assert_eq!(c.window_bytes(), c.minimum_window_bytes());
    }

    #[test]
    fn persistent_congestion_collapses_and_restarts_slow_start() {
        let mut c = controller();
        c.slow_start_threshold = 5_000;
        c.window_bytes = 30_000;
        c.on_persistent_congestion();
        assert_eq!(c.window_bytes(), c.minimum_window_bytes());
        assert_eq!(c.slow_start_threshold(), c.minimum_window_bytes());
        assert_eq!(c.recovery_start_micros(), None);
        // Window equals the threshold, so growth follows congestion avoidance:
        // one datagram of window per window of acknowledged data.
        c.on_packets_acked(1_200, Some(50_000)).unwrap();
        assert_eq!(c.window_bytes(), 2_400 + 1_200 * 1_200 / 2_400);
    }

    #[test]
    fn pacing_spreads_a_window_over_1_25_rtts() {
        let c = controller();
        // 1200 bytes at 100 ms srtt with a 12000-byte window: 1000 * 4 / 5 / 10 = 80 µs.
        assert_eq!(c.pacing_interval_micros(1_200, 100_000), 80_000 / 10);
        assert_eq!(c.pacing_interval_micros(0, 100_000), 0);
        // Degenerate inputs still yield a non-zero, bounded delay.
        let tiny = CongestionController::new(1).unwrap();
        assert!(tiny.pacing_interval_micros(1, 1) >= 1);
        assert!(c.pacing_interval_micros(1_200, 0) >= 1);
    }

    #[test]
    fn arithmetic_saturates_instead_of_panicking() {
        let mut c = controller();
        c.on_packets_acked(usize::MAX, Some(1)).unwrap();
        assert!(c.window_bytes() >= usize::MAX - MAX_DATAGRAM_SIZE);
        assert_eq!(c.available_bytes(usize::MAX), 0);
        assert!(!c.can_send(usize::MAX, 1));
        assert!(c.pacing_interval_micros(usize::MAX, u64::MAX) >= 1);
    }

    #[test]
    fn pacer_spaces_datagrams_and_refuses_early_sends() {
        let mut pacer = Pacer::new();
        assert!(pacer.try_consume(0, 300));
        assert_eq!(pacer.next_send_micros(), 300);
        // Early: refused, and the slot is unchanged.
        assert!(!pacer.try_consume(299, 300));
        assert_eq!(pacer.next_send_micros(), 300);
        // Exactly on time: allowed.
        assert!(pacer.try_consume(300, 300));
        assert_eq!(pacer.next_send_micros(), 600);
        // A zero interval still never spins at microsecond 0.
        let mut zero = Pacer::new();
        assert!(zero.try_consume(0, 0));
        assert_eq!(zero.next_send_micros(), 1);
        // Late senders keep their lag unchanged instead of banking credit.
        assert!(pacer.try_consume(10_000, 100));
        assert_eq!(pacer.next_send_micros(), 10_100);
        pacer.reset();
        assert_eq!(pacer.next_send_micros(), 0);
    }
}
