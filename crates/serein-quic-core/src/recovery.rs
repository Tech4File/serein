//! Bounded RFC 9002 QUIC RTT and packet-loss detection primitives.
//!
//! The owner supplies one instance per packet-number space and monotonic
//! microsecond timestamps. This module does not schedule retransmissions, pace
//! packets, implement congestion control, or make the endpoint a complete QUIC
//! transport. Callers must serialize operations and enforce connection-level
//! flow/congestion limits before sending.
use std::collections::BTreeMap;

pub const MAX_TRACKED_ACK_ELICITING_PACKETS: usize = 4096;
pub const INITIAL_RTT_MICROS: u64 = 333_000;
pub const TIMER_GRANULARITY_MICROS: u64 = 1_000;
pub const DEFAULT_MAX_ACK_DELAY_MICROS: u64 = 25_000;
pub const MAX_ACK_RANGES: usize = 256;
const PACKET_THRESHOLD: u64 = 3;
const TIME_THRESHOLD_NUMERATOR: u64 = 9;
const TIME_THRESHOLD_DENOMINATOR: u64 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckRange {
    pub smallest: u64,
    pub largest: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SentPacket {
    pub packet_number: u64,
    pub sent_at_micros: u64,
    pub bytes: usize,
    pub ack_eliciting: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AckOutcome {
    pub acknowledged: Vec<u64>,
    pub lost: Vec<u64>,
    pub bytes_acked: usize,
    pub bytes_lost: usize,
    /// Send time of the largest newly acknowledged packet, when one was in
    /// flight. RFC 9002 §7.3 needs it so acknowledgements from the current
    /// recovery period cannot grow the congestion window.
    pub largest_acked_sent_at_micros: Option<u64>,
    /// Send time of the newest packet declared lost in this outcome. RFC 9002 §7.6
    /// needs it so one recovery period halves the window only once.
    pub largest_lost_sent_at_micros: Option<u64>,
    /// Earliest time at which another packet may be declared lost, if any.
    pub loss_time_micros: Option<u64>,
    pub smoothed_rtt_micros: u64,
    pub rtt_variance_micros: u64,
    pub min_rtt_micros: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    PacketNumberNotIncreasing,
    PacketNumberOutOfRange,
    SentPacketLimit,
    ClockWentBackwards,
    InvalidAckRanges,
    AckForUnsentPacket,
    CounterOverflow,
}

#[derive(Clone, Copy)]
struct InFlight {
    sent_at_micros: u64,
    bytes: usize,
}

/// Per-packet-number-space RTT estimator and loss detector.
///
/// ACK ranges must be supplied in descending order, non-overlapping, and
/// separated by at least one missing packet, matching QUIC ACK semantics.
/// Input is validated before the state is mutated. The bounded in-flight map
/// retains only ACK-eliciting packets; `largest_sent` bounds ACK claims.
pub struct RecoveryState {
    largest_sent: Option<u64>,
    largest_acked: Option<u64>,
    in_flight: BTreeMap<u64, InFlight>,
    bytes_in_flight: usize,
    latest_rtt_micros: Option<u64>,
    min_rtt_micros: Option<u64>,
    smoothed_rtt_micros: u64,
    rtt_variance_micros: u64,
    max_ack_delay_micros: u64,
    application_data_space: bool,
    pto_count: u32,
    last_ack_eliciting_sent_at_micros: Option<u64>,
}

impl RecoveryState {
    pub fn new(application_data_space: bool, max_ack_delay_micros: u64) -> Self {
        Self {
            largest_sent: None,
            largest_acked: None,
            in_flight: BTreeMap::new(),
            bytes_in_flight: 0,
            latest_rtt_micros: None,
            min_rtt_micros: None,
            smoothed_rtt_micros: INITIAL_RTT_MICROS,
            rtt_variance_micros: INITIAL_RTT_MICROS / 2,
            max_ack_delay_micros,
            application_data_space,
            pto_count: 0,
            last_ack_eliciting_sent_at_micros: None,
        }
    }

    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    /// Forget a whole packet number space (RFC 9002 §6.4).
    ///
    /// When the Initial or Handshake keys are discarded, every packet in that space stops
    /// being "in flight": nothing in it can be acknowledged or retransmitted any more, and
    /// leaving it counted would keep the congestion controller blocked on bytes that will
    /// never be acknowledged.
    pub fn discard_space(&mut self) {
        self.in_flight.clear();
        self.bytes_in_flight = 0;
        self.pto_count = 0;
        self.last_ack_eliciting_sent_at_micros = None;
    }

    /// Whether anything in this space is still awaiting acknowledgement.
    pub fn in_flight_packets(&self) -> usize {
        self.in_flight.len()
    }

    pub fn largest_acked(&self) -> Option<u64> {
        self.largest_acked
    }

    pub fn smoothed_rtt_micros(&self) -> u64 {
        self.smoothed_rtt_micros
    }

    pub fn rtt_variance_micros(&self) -> u64 {
        self.rtt_variance_micros
    }

    pub fn min_rtt_micros(&self) -> Option<u64> {
        self.min_rtt_micros
    }

    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    /// Update the peer's validated `max_ack_delay` transport parameter in
    /// microseconds. This is relevant only to Application Data PTO/RTT logic.
    pub fn set_max_ack_delay_micros(&mut self, value: u64) {
        self.max_ack_delay_micros = value;
    }

    /// Record one packet after it is handed to the network sender. Packet
    /// numbers must be strictly increasing within this packet-number space.
    pub fn on_packet_sent(&mut self, packet: SentPacket) -> Result<(), RecoveryError> {
        if packet.packet_number > crate::packet::MAX_QUIC_PACKET_NUMBER {
            return Err(RecoveryError::PacketNumberOutOfRange);
        }
        if self
            .largest_sent
            .is_some_and(|largest| packet.packet_number <= largest)
        {
            return Err(RecoveryError::PacketNumberNotIncreasing);
        }
        if packet.ack_eliciting {
            if self.in_flight.len() >= MAX_TRACKED_ACK_ELICITING_PACKETS {
                return Err(RecoveryError::SentPacketLimit);
            }
            let new_total = self
                .bytes_in_flight
                .checked_add(packet.bytes)
                .ok_or(RecoveryError::CounterOverflow)?;
            self.in_flight.insert(
                packet.packet_number,
                InFlight {
                    sent_at_micros: packet.sent_at_micros,
                    bytes: packet.bytes,
                },
            );
            self.bytes_in_flight = new_total;
            self.last_ack_eliciting_sent_at_micros = Some(packet.sent_at_micros);
        }
        self.largest_sent = Some(packet.packet_number);
        Ok(())
    }

    /// Process an authenticated ACK frame. `now_micros` and send timestamps
    /// must use the same monotonic clock. `ack_delay_micros` is ignored in
    /// Initial/Handshake spaces and capped in Application Data as RFC 9002
    /// requires. Returned packet numbers are signals to the connection layer;
    /// retransmission and congestion-window updates remain its responsibility.
    pub fn on_ack(
        &mut self,
        ranges: &[AckRange],
        ack_delay_micros: u64,
        now_micros: u64,
    ) -> Result<AckOutcome, RecoveryError> {
        validate_ack_ranges(ranges)?;
        let largest = ranges[0].largest;
        let largest_sent = self.largest_sent.ok_or(RecoveryError::AckForUnsentPacket)?;
        if largest > largest_sent {
            return Err(RecoveryError::AckForUnsentPacket);
        }
        if let Some(packet) = self.in_flight.get(&largest) {
            if now_micros < packet.sent_at_micros {
                return Err(RecoveryError::ClockWentBackwards);
            }
        }

        let mut acked = Vec::new();
        let mut bytes_acked = 0usize;
        for (&number, packet) in &self.in_flight {
            if ranges
                .iter()
                .any(|range| number >= range.smallest && number <= range.largest)
            {
                acked.push(number);
                bytes_acked = bytes_acked
                    .checked_add(packet.bytes)
                    .ok_or(RecoveryError::CounterOverflow)?;
            }
        }

        // All validation and fallible arithmetic precedes mutation.
        let largest_acked_in_flight = self.in_flight.get(&largest).copied();
        if let Some(packet) = largest_acked_in_flight {
            let latest = now_micros - packet.sent_at_micros;
            let min_rtt = self.min_rtt_micros.map_or(latest, |old| old.min(latest));
            let ack_delay = if self.application_data_space {
                ack_delay_micros.min(self.max_ack_delay_micros)
            } else {
                0
            };
            let adjusted = if latest.saturating_sub(min_rtt) > ack_delay {
                latest - ack_delay
            } else {
                latest
            };
            self.latest_rtt_micros = Some(latest);
            self.min_rtt_micros = Some(min_rtt);
            if self.min_rtt_micros == Some(latest) && self.largest_acked.is_none() {
                self.smoothed_rtt_micros = adjusted;
                self.rtt_variance_micros = adjusted / 2;
            } else {
                let delta = self.smoothed_rtt_micros.abs_diff(adjusted);
                self.rtt_variance_micros =
                    weighted_average(self.rtt_variance_micros, delta, 3, 1, 4);
                self.smoothed_rtt_micros =
                    weighted_average(self.smoothed_rtt_micros, adjusted, 7, 1, 8);
            }
        }

        for number in &acked {
            if let Some(packet) = self.in_flight.remove(number) {
                self.bytes_in_flight -= packet.bytes;
            }
        }
        if self.largest_acked.is_none_or(|previous| largest > previous) {
            self.largest_acked = Some(largest);
        }
        if !acked.is_empty() {
            self.pto_count = 0;
        }

        let (lost, bytes_lost, loss_time, largest_lost_sent_at) =
            self.detect_lost(largest, now_micros);
        Ok(AckOutcome {
            acknowledged: acked,
            lost,
            bytes_acked,
            bytes_lost,
            largest_acked_sent_at_micros: largest_acked_in_flight
                .map(|packet| packet.sent_at_micros),
            largest_lost_sent_at_micros: largest_lost_sent_at,
            loss_time_micros: loss_time,
            smoothed_rtt_micros: self.smoothed_rtt_micros,
            rtt_variance_micros: self.rtt_variance_micros,
            min_rtt_micros: self.min_rtt_micros,
        })
    }

    /// Process a decoded ACK/ACK_ECN frame without duplicating its range
    /// arithmetic at the transport integration boundary. `ack_delay_exponent`
    /// is the peer's validated transport parameter (0 through 20); ACK delay
    /// units are microseconds as specified by QUIC.
    pub fn on_ack_frame(
        &mut self,
        frame: &crate::Frame,
        ack_delay_exponent: u64,
        now_micros: u64,
    ) -> Result<AckOutcome, RecoveryError> {
        let crate::Frame::Ack {
            largest_acknowledged,
            ack_delay,
            first_ack_range,
            additional_ranges,
            ..
        } = frame
        else {
            return Err(RecoveryError::InvalidAckRanges);
        };
        if ack_delay_exponent > crate::transport_parameters::MAX_ACK_DELAY_EXPONENT {
            return Err(RecoveryError::InvalidAckRanges);
        }
        let delay_scale = 1_u64
            .checked_shl(ack_delay_exponent as u32)
            .ok_or(RecoveryError::InvalidAckRanges)?;
        let delay_micros = ack_delay
            .checked_mul(delay_scale)
            .ok_or(RecoveryError::InvalidAckRanges)?;
        let ranges = ack_frame_ranges(*largest_acknowledged, *first_ack_range, additional_ranges)?;
        self.on_ack(&ranges, delay_micros, now_micros)
    }

    /// Earliest time-threshold loss deadline for outstanding packets below
    /// the largest acknowledged packet, if such a loss timer is active.
    pub fn loss_deadline_micros(&self) -> Option<u64> {
        let largest_acked = self.largest_acked?;
        let threshold = self.loss_delay_micros();
        self.in_flight
            .range(..largest_acked)
            .map(|(_, packet)| packet.sent_at_micros.saturating_add(threshold))
            .min()
    }

    /// PTO deadline while ACK-eliciting packets remain in flight. Loss-time
    /// deadlines take precedence; callers should poll `loss_deadline_micros`
    /// first and use this deadline only when it is absent.
    pub fn pto_deadline_micros(&self) -> Option<u64> {
        if self.in_flight.is_empty() {
            return None;
        }
        self.last_ack_eliciting_sent_at_micros
            .map(|sent| sent.saturating_add(self.pto_duration_micros()))
    }

    /// Remove packets whose time-threshold deadline has expired. The caller
    /// must reschedule/retransmit the returned packet numbers; this state does
    /// not own packet payloads.
    pub fn on_loss_timeout(&mut self, now_micros: u64) -> Option<AckOutcome> {
        let largest_acked = self.largest_acked?;
        let loss_time = self.loss_deadline_micros()?;
        if loss_time > now_micros {
            return None;
        }
        let (lost, bytes_lost, next_loss_time, largest_lost_sent_at) =
            self.detect_lost(largest_acked, now_micros);
        Some(AckOutcome {
            acknowledged: Vec::new(),
            lost,
            bytes_acked: 0,
            bytes_lost,
            largest_acked_sent_at_micros: None,
            largest_lost_sent_at_micros: largest_lost_sent_at,
            loss_time_micros: next_loss_time,
            smoothed_rtt_micros: self.smoothed_rtt_micros,
            rtt_variance_micros: self.rtt_variance_micros,
            min_rtt_micros: self.min_rtt_micros,
        })
    }

    fn loss_delay_micros(&self) -> u64 {
        let rtt_basis = self
            .latest_rtt_micros
            .unwrap_or(self.smoothed_rtt_micros)
            .max(self.smoothed_rtt_micros);
        rtt_basis
            .saturating_mul(TIME_THRESHOLD_NUMERATOR)
            .div_ceil(TIME_THRESHOLD_DENOMINATOR)
            .max(TIMER_GRANULARITY_MICROS)
    }

    /// QUIC's base Probe Timeout (PTO). The caller schedules the timer relative
    /// to the latest ack-eliciting send time and applies exponential backoff.
    pub fn pto_duration_micros(&self) -> u64 {
        let variance = self
            .rtt_variance_micros
            .saturating_mul(4)
            .max(TIMER_GRANULARITY_MICROS);
        let base = self
            .smoothed_rtt_micros
            .saturating_add(variance)
            .saturating_add(if self.application_data_space {
                self.max_ack_delay_micros
            } else {
                0
            });
        base.saturating_mul(1u64.checked_shl(self.pto_count.min(63)).unwrap_or(u64::MAX))
    }

    /// Record a PTO expiration. PTO does not itself mark packets lost; the
    /// connection layer should send a bounded probe and wait for ACK/loss.
    pub fn on_pto_expired(&mut self) {
        self.pto_count = self.pto_count.saturating_add(1);
    }

    fn detect_lost(
        &mut self,
        largest_acked: u64,
        now_micros: u64,
    ) -> (Vec<u64>, usize, Option<u64>, Option<u64>) {
        let time_threshold = self.loss_delay_micros();
        let mut lost = Vec::new();
        let mut bytes_lost = 0usize;
        let mut loss_time = None;
        let mut newest_lost_sent_at: Option<u64> = None;
        for (&number, packet) in &self.in_flight {
            if number >= largest_acked {
                continue;
            }
            let deadline = packet.sent_at_micros.saturating_add(time_threshold);
            if largest_acked.saturating_sub(number) >= PACKET_THRESHOLD || deadline <= now_micros {
                lost.push(number);
                bytes_lost = bytes_lost.saturating_add(packet.bytes);
                newest_lost_sent_at = Some(
                    newest_lost_sent_at.map_or(packet.sent_at_micros, |old: u64| {
                        old.max(packet.sent_at_micros)
                    }),
                );
            } else {
                loss_time = Some(loss_time.map_or(deadline, |old: u64| old.min(deadline)));
            }
        }
        for number in &lost {
            if let Some(packet) = self.in_flight.remove(number) {
                self.bytes_in_flight -= packet.bytes;
            }
        }
        (lost, bytes_lost, loss_time, newest_lost_sent_at)
    }
}

/// Convert the QUIC ACK wire representation into descending inclusive ranges.
/// The input shape follows [`crate::Frame::Ack`]; invalid underflow, overlap,
/// excessive range counts, or packet numbers fail closed.
pub fn ack_frame_ranges(
    largest_acknowledged: u64,
    first_ack_range: u64,
    additional_ranges: &[(u64, u64)],
) -> Result<Vec<AckRange>, RecoveryError> {
    if largest_acknowledged > crate::packet::MAX_QUIC_PACKET_NUMBER
        || first_ack_range > largest_acknowledged
        || additional_ranges.len() + 1 > MAX_ACK_RANGES
    {
        return Err(RecoveryError::InvalidAckRanges);
    }
    let mut smallest = largest_acknowledged - first_ack_range;
    let mut ranges = Vec::with_capacity(additional_ranges.len() + 1);
    ranges.push(AckRange {
        smallest,
        largest: largest_acknowledged,
    });
    for &(gap, range) in additional_ranges {
        let missing_and_gap = gap.checked_add(2).ok_or(RecoveryError::InvalidAckRanges)?;
        smallest = smallest
            .checked_sub(missing_and_gap)
            .ok_or(RecoveryError::InvalidAckRanges)?;
        if range > smallest {
            return Err(RecoveryError::InvalidAckRanges);
        }
        let next_largest = smallest;
        smallest -= range;
        ranges.push(AckRange {
            smallest,
            largest: next_largest,
        });
    }
    validate_ack_ranges(&ranges)?;
    Ok(ranges)
}

fn validate_ack_ranges(ranges: &[AckRange]) -> Result<(), RecoveryError> {
    if ranges.is_empty() || ranges.len() > MAX_ACK_RANGES {
        return Err(RecoveryError::InvalidAckRanges);
    }
    for range in ranges {
        if range.smallest > range.largest || range.largest > crate::packet::MAX_QUIC_PACKET_NUMBER {
            return Err(RecoveryError::InvalidAckRanges);
        }
    }
    for pair in ranges.windows(2) {
        if pair[0].smallest <= pair[1].largest.saturating_add(1) {
            return Err(RecoveryError::InvalidAckRanges);
        }
    }
    Ok(())
}

fn weighted_average(old: u64, new: u64, old_weight: u64, new_weight: u64, divisor: u64) -> u64 {
    old.saturating_mul(old_weight)
        .saturating_add(new.saturating_mul(new_weight))
        / divisor
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(packet_number: u64, sent_at_micros: u64) -> SentPacket {
        SentPacket {
            packet_number,
            sent_at_micros,
            bytes: 1200,
            ack_eliciting: true,
        }
    }

    #[test]
    fn decoded_ack_frame_maps_wire_ranges_and_scaled_delay_into_recovery() {
        let ranges = ack_frame_ranges(12, 2, &[(1, 1), (0, 0)]).unwrap();
        assert_eq!(
            ranges,
            vec![
                AckRange {
                    smallest: 10,
                    largest: 12
                },
                AckRange {
                    smallest: 6,
                    largest: 7
                },
                AckRange {
                    smallest: 4,
                    largest: 4
                },
            ]
        );
        let mut recovery = RecoveryState::new(true, 25_000);
        recovery.on_packet_sent(packet(11, 0)).unwrap();
        recovery
            .on_ack_frame(
                &crate::Frame::Ack {
                    largest_acknowledged: 11,
                    ack_delay: 0,
                    first_ack_range: 0,
                    additional_ranges: vec![],
                    ecn_counts: None,
                },
                3,
                100_000,
            )
            .unwrap();
        recovery.on_packet_sent(packet(12, 100_000)).unwrap();
        let result = recovery
            .on_ack_frame(
                &crate::Frame::Ack {
                    largest_acknowledged: 12,
                    ack_delay: 2,
                    first_ack_range: 0,
                    additional_ranges: vec![],
                    ecn_counts: None,
                },
                3,
                300_000,
            )
            .unwrap();
        assert_eq!(result.min_rtt_micros, Some(100_000));
        assert_eq!(result.smoothed_rtt_micros, 112_498);
    }

    #[test]
    fn malformed_wire_ack_ranges_and_exponents_fail_without_state_change() {
        assert_eq!(
            ack_frame_ranges(1, 2, &[]),
            Err(RecoveryError::InvalidAckRanges)
        );
        assert_eq!(
            ack_frame_ranges(2, 0, &[(0, 1)]),
            Err(RecoveryError::InvalidAckRanges)
        );
        let mut recovery = RecoveryState::new(true, 25_000);
        recovery.on_packet_sent(packet(3, 10)).unwrap();
        let frame = crate::Frame::Ack {
            largest_acknowledged: 3,
            ack_delay: 1,
            first_ack_range: 0,
            additional_ranges: vec![],
            ecn_counts: None,
        };
        assert_eq!(
            recovery.on_ack_frame(&frame, 21, 100),
            Err(RecoveryError::InvalidAckRanges)
        );
        let overflowing_delay = crate::Frame::Ack {
            largest_acknowledged: 3,
            ack_delay: crate::MAX_VARINT,
            first_ack_range: 0,
            additional_ranges: vec![],
            ecn_counts: None,
        };
        assert_eq!(
            recovery.on_ack_frame(&overflowing_delay, 3, 100),
            Err(RecoveryError::InvalidAckRanges)
        );
        assert_eq!(recovery.bytes_in_flight(), 1200);
        assert_eq!(recovery.largest_acked(), None);
    }

    #[test]
    fn first_rtt_sample_initializes_without_subtracting_ack_delay() {
        let mut recovery = RecoveryState::new(true, 20_000);
        recovery.on_packet_sent(packet(0, 1_000)).unwrap();
        let result = recovery
            .on_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 0,
                }],
                99_000,
                101_000,
            )
            .unwrap();
        assert_eq!(result.acknowledged, vec![0]);
        assert_eq!(result.min_rtt_micros, Some(100_000));
        assert_eq!(result.smoothed_rtt_micros, 100_000);
        assert_eq!(result.rtt_variance_micros, 50_000);
        assert_eq!(recovery.bytes_in_flight(), 0);
    }

    #[test]
    fn packet_threshold_loss_and_time_threshold_are_reported_and_removed() {
        let mut recovery = RecoveryState::new(false, 0);
        for number in 0..4 {
            recovery.on_packet_sent(packet(number, 0)).unwrap();
        }
        let outcome = recovery
            .on_ack(
                &[AckRange {
                    smallest: 3,
                    largest: 3,
                }],
                0,
                50_000,
            )
            .unwrap();
        assert_eq!(outcome.acknowledged, vec![3]);
        assert_eq!(outcome.lost, vec![0]);
        assert_eq!(outcome.bytes_lost, 1200);
        assert_eq!(outcome.loss_time_micros, Some(56_250));
        assert_eq!(recovery.bytes_in_flight(), 2400);
    }

    #[test]
    fn invalid_ack_does_not_mutate_packet_or_rtt_state() {
        let mut recovery = RecoveryState::new(true, DEFAULT_MAX_ACK_DELAY_MICROS);
        recovery.on_packet_sent(packet(1, 10)).unwrap();
        assert_eq!(
            recovery.on_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 2
                }],
                0,
                100
            ),
            Err(RecoveryError::AckForUnsentPacket)
        );
        assert_eq!(recovery.bytes_in_flight(), 1200);
        assert_eq!(recovery.min_rtt_micros(), None);
        assert_eq!(recovery.largest_acked(), None);
        assert_eq!(
            recovery.on_ack(
                &[
                    AckRange {
                        smallest: 0,
                        largest: 0
                    },
                    AckRange {
                        smallest: 0,
                        largest: 0
                    }
                ],
                0,
                100
            ),
            Err(RecoveryError::InvalidAckRanges)
        );
        assert_eq!(recovery.bytes_in_flight(), 1200);
    }

    #[test]
    fn packet_numbers_and_inflight_bookkeeping_are_bounded() {
        let mut recovery = RecoveryState::new(false, 0);
        recovery.on_packet_sent(packet(8, 0)).unwrap();
        assert_eq!(
            recovery.on_packet_sent(packet(8, 1)),
            Err(RecoveryError::PacketNumberNotIncreasing)
        );
        assert_eq!(recovery.bytes_in_flight(), 1200);
        for number in 9..(9 + MAX_TRACKED_ACK_ELICITING_PACKETS as u64 - 1) {
            recovery.on_packet_sent(packet(number, 1)).unwrap();
        }
        assert_eq!(recovery.in_flight.len(), MAX_TRACKED_ACK_ELICITING_PACKETS);
        assert_eq!(
            recovery.on_packet_sent(packet(10_000, 2)),
            Err(RecoveryError::SentPacketLimit)
        );
    }

    #[test]
    fn loss_timeout_expires_due_packets_and_preserves_later_deadline() {
        let mut recovery = RecoveryState::new(false, 0);
        for number in 0..4 {
            recovery.on_packet_sent(packet(number, 0)).unwrap();
        }
        recovery
            .on_ack(
                &[AckRange {
                    smallest: 3,
                    largest: 3,
                }],
                0,
                50_000,
            )
            .unwrap();
        assert_eq!(recovery.loss_deadline_micros(), Some(56_250));
        assert!(recovery.on_loss_timeout(56_249).is_none());
        let timeout = recovery.on_loss_timeout(56_250).unwrap();
        assert_eq!(timeout.lost, vec![1, 2]);
        assert_eq!(timeout.bytes_lost, 2400);
        assert_eq!(recovery.bytes_in_flight(), 0);
        assert_eq!(recovery.loss_deadline_micros(), None);
    }

    #[test]
    fn pto_deadline_tracks_last_send_and_backoff_without_inflight_is_none() {
        let mut recovery = RecoveryState::new(false, 0);
        assert_eq!(recovery.pto_deadline_micros(), None);
        recovery.on_packet_sent(packet(0, 10_000)).unwrap();
        let first = recovery.pto_deadline_micros().unwrap();
        assert_eq!(first, 10_000 + recovery.pto_duration_micros());
        recovery.on_pto_expired();
        assert_eq!(
            recovery.pto_deadline_micros(),
            Some(10_000 + recovery.pto_duration_micros())
        );
        recovery
            .on_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 0,
                }],
                0,
                first,
            )
            .unwrap();
        assert_eq!(recovery.pto_deadline_micros(), None);
    }

    #[test]
    fn pto_uses_rtt_variance_ack_delay_and_exponential_backoff() {
        let mut recovery = RecoveryState::new(true, 25_000);
        assert_eq!(
            recovery.pto_duration_micros(),
            333_000 + 4 * 166_500 + 25_000
        );
        recovery.on_pto_expired();
        assert_eq!(
            recovery.pto_duration_micros(),
            2 * (333_000 + 4 * 166_500 + 25_000)
        );
        recovery.on_pto_expired();
        assert_eq!(
            recovery.pto_duration_micros(),
            4 * (333_000 + 4 * 166_500 + 25_000)
        );
    }

    #[test]
    fn application_ack_delay_is_not_subtracted_from_minimum_rtt() {
        let mut recovery = RecoveryState::new(true, 10_000);
        recovery.on_packet_sent(packet(0, 0)).unwrap();
        recovery
            .on_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 0,
                }],
                8_000,
                30_000,
            )
            .unwrap();
        assert_eq!(recovery.min_rtt_micros(), Some(30_000));
        assert_eq!(recovery.smoothed_rtt_micros(), 30_000);
        recovery.on_packet_sent(packet(1, 40_000)).unwrap();
        let outcome = recovery
            .on_ack(
                &[AckRange {
                    smallest: 1,
                    largest: 1,
                }],
                9_000,
                80_000,
            )
            .unwrap();
        assert_eq!(outcome.min_rtt_micros, Some(30_000));
        assert_eq!(outcome.smoothed_rtt_micros, 30_125);
    }
}
