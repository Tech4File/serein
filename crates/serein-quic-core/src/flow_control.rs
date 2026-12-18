//! Connection-level flow control for one QUIC connection (RFC 9000 §4).
//!
//! This is deliberately just accounting: it never buffers, never allocates and
//! never holds call data. Both directions are tracked because they are two
//! different promises:
//!
//! * **Inbound** — `local_limit` is what *we* advertised in
//!   `initial_max_data`. A peer that sends more STREAM bytes than that has
//!   violated the transport contract, and the connection must be closed instead
//!   of quietly accumulating state.
//! * **Outbound** — `peer_limit` is what the *peer* allowed us, learned from its
//!   `initial_max_data` and raised only by `MAX_DATA` frames. Smaller reordered
//!   `MAX_DATA` frames are ignored (§4.1).
//!
//! Counters saturate instead of overflowing, and every quota check happens
//! before the bytes are handed to the caller, so a hostile peer cannot use
//! arithmetic or a race to exceed a limit.

/// Fallback limit used before the peer's transport parameters are validated.
/// It is deliberately zero: a connection may not send stream bytes on credit it
/// has not been granted, so nothing leaves before the peer's own limit is known.
pub const UNKNOWN_PEER_MAX_DATA: u64 = 0;

/// Why connection-level flow control refused something.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowControlError {
    /// The peer sent more STREAM bytes than our advertised `initial_max_data`.
    LocalLimitExceeded { limit: u64, received: u64 },
    /// A `MAX_DATA` frame tried to lower the send limit, which §4.1 forbids.
    PeerLimitRegressed { current: u64, offered: u64 },
    /// Sending these bytes would exceed the peer's advertised limit.
    SendBudgetExhausted { limit: u64, sent: u64, requested: u64 },
}

impl core::fmt::Display for FlowControlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LocalLimitExceeded { limit, received } => write!(
                f,
                "peer exceeded our initial_max_data ({received} > {limit})"
            ),
            Self::PeerLimitRegressed { current, offered } => write!(
                f,
                "peer lowered its MAX_DATA limit ({offered} < {current})"
            ),
            Self::SendBudgetExhausted {
                limit,
                sent,
                requested,
            } => write!(
                f,
                "send would exceed the peer's MAX_DATA ({sent} + {requested} > {limit})"
            ),
        }
    }
}

/// Hard ceiling on the receive window this endpoint will ever advertise. A window is
/// credit, not a buffer, but an unbounded number would let a peer hold an unbounded
/// amount of retransmission state for one connection.
pub const MAX_LOCAL_WINDOW: u64 = 64 * 1024 * 1024;

/// Bidirectional connection-level flow-control accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowControl {
    local_limit: u64,
    /// Step size for each window increase; also the transport parameter we advertise.
    local_window_size: u64,
    received: u64,
    peer_limit: u64,
    peer_limit_known: bool,
    /// Highest `MAX_DATA` the peer has ever advertised. A retransmission or a raise must
    /// never be mistaken for a violation, and a peer's own accounting may re-advertise a
    /// value it already gave us.
    peer_limit_advertised: u64,
    sent: u64,
}

impl FlowControl {
    /// Create the accounting with the limit we advertise to the peer. The peer's
    /// send quota starts at zero until its transport parameters are validated.
    pub const fn new(local_limit: u64) -> Self {
        Self {
            local_limit,
            local_window_size: local_limit,
            received: 0,
            peer_limit: UNKNOWN_PEER_MAX_DATA,
            peer_limit_known: false,
            peer_limit_advertised: 0,
            sent: 0,
        }
    }

    /// What we advertised as `initial_max_data`.
    pub const fn local_limit(&self) -> u64 {
        self.local_limit
    }

    /// STREAM bytes the peer has sent us so far.
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// STREAM bytes we have sent the peer so far.
    pub const fn sent(&self) -> u64 {
        self.sent
    }

    /// The peer's current limit for us. Only meaningful once known.
    pub const fn peer_limit(&self) -> u64 {
        self.peer_limit
    }

    /// Whether the peer's limit has been learned from its transport parameters.
    pub const fn peer_limit_known(&self) -> bool {
        self.peer_limit_known
    }

    /// Remaining bytes we may still send, or zero when the peer granted nothing.
    pub const fn send_remaining(&self) -> u64 {
        self.peer_limit.saturating_sub(self.sent)
    }

    /// Initialize the peer's transport-parameter credit. Use `on_max_data`
    /// for subsequent frames, which can arrive in any order.
    pub fn set_peer_limit(&mut self, limit: u64) -> Result<(), FlowControlError> {
        if self.peer_limit_known && limit < self.peer_limit_advertised {
            return Err(FlowControlError::PeerLimitRegressed {
                current: self.peer_limit,
                offered: limit,
            });
        }
        self.peer_limit_advertised = self.peer_limit_advertised.max(limit);
        // The peer's send limit is what it promised most recently, but never below what it
        // already promised: credit a call has been granted is never withdrawn.
        self.peer_limit = self.peer_limit.max(limit);
        self.peer_limit_known = true;
        Ok(())
    }

    /// Apply a MAX_DATA frame: reordered smaller values are harmless (RFC 9000 §4.1).
    pub fn on_max_data(&mut self, limit: u64) {
        self.peer_limit = self.peer_limit.max(limit);
        self.peer_limit_advertised = self.peer_limit_advertised.max(limit);
        self.peer_limit_known = true;
    }

    /// Grow the receive window by one window's worth and return the new limit.
    ///
    /// RFC 9000 §4.1 asks a receiver to raise `MAX_DATA` as the peer consumes the window
    /// instead of advertising one fixed number for the life of the connection. The ceiling is
    /// what keeps this honest: credit only ever grows by a bounded window at a time, so a
    /// peer cannot be handed an unbounded budget in one frame.
    pub fn grow_local_window(&mut self) -> u64 {
        let next = self
            .local_limit
            .saturating_add(self.local_window_size);
        self.local_limit = next.min(MAX_LOCAL_WINDOW);
        self.local_limit
    }

    /// The window size added on each growth step.
    pub const fn local_window(&self) -> u64 {
        self.local_window_size
    }

    /// Charge inbound STREAM payload against our advertised limit.
    pub fn on_received(&mut self, bytes: u64) -> Result<(), FlowControlError> {
        let received = self.received.saturating_add(bytes);
        if received > self.local_limit {
            return Err(FlowControlError::LocalLimitExceeded {
                limit: self.local_limit,
                received,
            });
        }
        self.received = received;
        Ok(())
    }

    /// Charge outbound STREAM payload against the peer's advertised limit. The
    /// quota is only consumed when the whole charge fits, so a refused send never
    /// partially spends the budget.
    pub fn try_send(&mut self, bytes: u64) -> Result<(), FlowControlError> {
        let sent = self.sent.saturating_add(bytes);
        if sent > self.peer_limit {
            return Err(FlowControlError::SendBudgetExhausted {
                limit: self.peer_limit,
                sent: self.sent,
                requested: bytes,
            });
        }
        self.sent = sent;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_bytes_are_capped_by_our_advertised_limit() {
        let mut flow = FlowControl::new(1_000);
        assert_eq!(flow.on_received(400), Ok(()));
        assert_eq!(flow.on_received(600), Ok(()));
        assert_eq!(flow.received(), 1_000);
        assert_eq!(
            flow.on_received(1),
            Err(FlowControlError::LocalLimitExceeded {
                limit: 1_000,
                received: 1_001
            })
        );
        // The refused byte is not counted.
        assert_eq!(flow.received(), 1_000);
        // Saturating arithmetic cannot wrap a hostile byte count into a pass.
        assert!(flow.on_received(u64::MAX).is_err());
    }

    #[test]
    fn reordered_max_data_never_reduces_credit() {
        let mut flow = FlowControl::new(100);
        flow.set_peer_limit(100).unwrap();
        flow.on_max_data(200);
        flow.on_max_data(150);
        assert_eq!(flow.peer_limit(), 200);
        assert!(flow.try_send(200).is_ok());
    }

    #[test]
    fn outbound_bytes_start_at_zero_credit_until_the_peer_limit_is_known() {
        let mut flow = FlowControl::new(1_000);
        assert!(!flow.peer_limit_known());
        assert_eq!(flow.send_remaining(), 0);
        assert!(matches!(
            flow.try_send(1),
            Err(FlowControlError::SendBudgetExhausted {
                limit: 0,
                sent: 0,
                requested: 1
            })
        ));
        flow.set_peer_limit(2_000).unwrap();
        assert!(flow.peer_limit_known());
        assert_eq!(flow.try_send(1_500), Ok(()));
        assert_eq!(flow.send_remaining(), 500);
        // A refused send must not partially spend the remaining budget.
        assert!(flow.try_send(501).is_err());
        assert_eq!(flow.send_remaining(), 500);
        assert_eq!(flow.try_send(500), Ok(()));
        assert_eq!(flow.send_remaining(), 0);
        assert!(flow.try_send(1).is_err());
    }

    #[test]
    fn a_peer_limit_can_rise_but_never_fall() {
        let mut flow = FlowControl::new(1_000);
        flow.set_peer_limit(4_000).unwrap();
        flow.set_peer_limit(4_000).unwrap();
        flow.set_peer_limit(8_000).unwrap();
        assert_eq!(flow.peer_limit(), 8_000);
        assert_eq!(
            flow.set_peer_limit(7_999),
            Err(FlowControlError::PeerLimitRegressed {
                current: 8_000,
                offered: 7_999
            })
        );
        assert_eq!(flow.peer_limit(), 8_000);
    }

    #[test]
    fn independent_directions_do_not_share_a_budget() {
        let mut flow = FlowControl::new(10_000);
        flow.set_peer_limit(100).unwrap();
        assert_eq!(flow.on_received(9_999), Ok(()));
        // Our receive headroom does not grant send credit, and vice versa.
        assert!(flow.try_send(101).is_err());
        assert_eq!(flow.try_send(100), Ok(()));
        assert_eq!(flow.received(), 9_999);
        assert_eq!(flow.sent(), 100);
    }

    #[test]
    fn zero_length_charges_are_harmless() {
        let mut flow = FlowControl::new(0);
        assert_eq!(flow.on_received(0), Ok(()));
        assert!(flow.try_send(0).is_ok(), "zero bytes always fit");
        assert_eq!(flow.sent(), 0);
    }

    #[test]
    fn max_data_is_a_monotonic_counter_and_a_withdrawal_is_refused() {
        let mut flow = FlowControl::new(1_000);
        flow.set_peer_limit(5_000).unwrap();
        assert_eq!(flow.send_remaining(), 5_000);
        flow.try_send(4_000).unwrap();
        // Re-advertising the same value is idempotent; a raise grows the budget.
        flow.set_peer_limit(5_000).unwrap();
        flow.set_peer_limit(9_000).unwrap();
        assert_eq!(flow.send_remaining(), 5_000);
        // RFC 9000 §4.6: credit already granted may never be taken back.
        assert!(flow.set_peer_limit(1).is_err());
        // The refusal must not have spent or withdrawn anything.
        assert_eq!(flow.peer_limit(), 9_000);
        assert_eq!(flow.send_remaining(), 5_000);
    }

    #[test]
    fn the_receive_window_grows_in_bounded_steps() {
        let mut flow = FlowControl::new(1_000);
        assert_eq!(flow.grow_local_window(), 2_000);
        assert_eq!(flow.grow_local_window(), 3_000);
        // Credit is bounded: however many times it is raised it stops at the ceiling, so a
        // long call cannot hand the peer an unbounded budget.
        for _ in 0..200_000 {
            flow.grow_local_window();
        }
        assert_eq!(flow.local_limit(), MAX_LOCAL_WINDOW);
        assert_eq!(flow.grow_local_window(), MAX_LOCAL_WINDOW);
    }
}
