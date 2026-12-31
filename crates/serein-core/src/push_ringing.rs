//! Push ringing: who may be woken, and what a wake-up is allowed to carry.
//!
//! A ringing call only reaches a device that is currently connected and polling. Every
//! other device of the callee — the phone in a pocket, the tablet on a desk — has to be
//! woken by the operating system's push service. That makes ringing the one place where a
//! third party (Apple, Google) is *required* to carry a message for this product, so two
//! rules decide the design:
//!
//! 1. **The push payload carries no identity and no content.** It is a fixed 18 bytes:
//!    `version | kind | nonce(16)`. No call id, no user id, no caller name, no media mode,
//!    no keys. The device presents the nonce to the server over its own authenticated
//!    session and only then learns which call is ringing. A push provider that logs every
//!    payload learns that *some* Serein device was woken, nothing more — and a payload
//!    captured from the wire cannot be replayed into another account's call.
//!
//! 2. **Ringing is decided, not assumed.** Waking a device that cannot answer is not a
//!    harmless no-op: it vibrates a phone in someone's pocket, lights a lock screen, and
//!    teaches users to distrust the ring. So every candidate device is classified before
//!    any push is attempted, and the reason for a suppression is recorded rather than
//!    silently dropped.
//!
//! The rules here are shared by the server (which decides) and by anything that needs to
//! predict the decision, so "why did my phone not ring?" has one answer in one place.

/// Push payload version. A device that sees any other value must ignore the payload.
pub const RING_PUSH_VERSION: u8 = 1;
/// `version(1) | kind(1) | nonce(16)`. Deliberately fixed: no variable-length fields, so
/// nothing can be smuggled into a payload a third party stores.
pub const RING_PUSH_BYTES: usize = 18;
/// Nonce length in bytes.
pub const RING_PUSH_NONCE_BYTES: usize = 16;
/// The only defined kind: "a call is ringing, ask the server which one".
pub const RING_PUSH_KIND_INVITE: u8 = 1;
/// Bounded ringing attempts per device inside one window. A flapping account, a retrying
/// caller, or a bug must not be able to turn one invitation into a stream of wake-ups.
pub const MAX_RING_PUSHES_PER_WINDOW: u8 = 3;
/// The window those attempts are counted in.
pub const RING_PUSH_WINDOW_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingPushError {
    /// Not exactly [`RING_PUSH_BYTES`] long.
    InvalidLength,
    /// Version byte is not [`RING_PUSH_VERSION`].
    UnknownVersion,
    /// Kind byte is not a defined kind.
    UnknownKind,
    /// A nonce of all zeros is never valid: it means the generator failed, and a
    /// predictable nonce would let a third party correlate wake-ups.
    ZeroNonce,
}

impl RingPushError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidLength => "ring push body has the wrong length",
            Self::UnknownVersion => "ring push version is not supported",
            Self::UnknownKind => "ring push kind is not supported",
            Self::ZeroNonce => "ring push nonce is empty",
        }
    }
}

/// A decoded ring wake-up. Opaque to the operating system, meaningful only to the server
/// that minted the nonce.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingPush {
    pub kind: u8,
    pub nonce: [u8; RING_PUSH_NONCE_BYTES],
}

/// Build the exact payload handed to a push provider.
pub fn encode_ring_push(nonce: &[u8; RING_PUSH_NONCE_BYTES]) -> [u8; RING_PUSH_BYTES] {
    let mut body = [0_u8; RING_PUSH_BYTES];
    body[0] = RING_PUSH_VERSION;
    body[1] = RING_PUSH_KIND_INVITE;
    body[2..].copy_from_slice(nonce);
    body
}

/// Parse a ring payload. Used by the server when a device presents the nonce, and by
/// tests that pin the wire format.
pub fn decode_ring_push(body: &[u8]) -> Result<RingPush, RingPushError> {
    if body.len() != RING_PUSH_BYTES {
        return Err(RingPushError::InvalidLength);
    }
    if body[0] != RING_PUSH_VERSION {
        return Err(RingPushError::UnknownVersion);
    }
    if body[1] != RING_PUSH_KIND_INVITE {
        return Err(RingPushError::UnknownKind);
    }
    let mut nonce = [0_u8; RING_PUSH_NONCE_BYTES];
    nonce.copy_from_slice(&body[2..]);
    if nonce == [0_u8; RING_PUSH_NONCE_BYTES] {
        return Err(RingPushError::ZeroNonce);
    }
    Ok(RingPush {
        kind: RING_PUSH_KIND_INVITE,
        nonce,
    })
}

/// How well a platform can be woken while it is not running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeSupport {
    /// A push can start ringing even with the app closed (iOS/Android with a token).
    WhenLocked,
    /// The device can be woken, but only while something of ours is already running on it: a
    /// browser tab whose service worker is alive. A push is the correct action — it is how a
    /// backgrounded tab learns that a call is ringing — but it is not the same claim as
    /// "this will ring a phone in a pocket", and the capability wording must say so.
    WakeWhenWorkerAlive,
    /// The device is running our own client and learns about an invitation from its own session,
    /// so a wake-up is noise rather than a wake-up: the desktop companion.
    ForegroundOnly,
    /// No push path exists at all (an app that never registered a service worker, or an
    /// unidentified platform). Fail closed: an unknown platform is never rung.
    None,
}

impl WakeSupport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WhenLocked => "when_locked",
            Self::WakeWhenWorkerAlive => "wake_when_worker_alive",
            Self::ForegroundOnly => "foreground_only",
            Self::None => "none",
        }
    }
}

/// Why a device was not woken. Every suppression has a name so it can be logged,
/// counted, and shown to a support engineer without guessing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingSuppression {
    /// The invitation is expired or was withdrawn; there is nothing to ring for.
    InviteGone,
    /// This device already answered the call, so it is the ringer, not the rang.
    SeatAlreadyHeld,
    /// The account is inside a different call. One account holds one active call.
    AccountBusy,
    /// This physical device is already in another call.
    DeviceInOtherCall,
    /// No push endpoint is registered for this device.
    NoPushEndpoint,
    /// Reachable only while the app (or the browser tab's service worker) is alive, so a
    /// wake-up would not arrive at a closed app. Named separately from [`Self::CannotWake`]
    /// because it is a different fact with a different fix, and an operator reading a log
    /// should not have to guess which one happened.
    WakeNeedsLiveApp,
    /// No wake-up path exists for this platform at all: an app that never registered a
    /// service worker, or a platform the server does not recognise. Fails closed.
    CannotWake,
    /// Too many wake-ups for this device inside the current window.
    RateLimited,
}

impl RingSuppression {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InviteGone => "invite_gone",
            Self::SeatAlreadyHeld => "seat_already_held",
            Self::AccountBusy => "account_busy",
            Self::DeviceInOtherCall => "device_in_other_call",
            Self::NoPushEndpoint => "no_push_endpoint",
            Self::WakeNeedsLiveApp => "wake_needs_live_app",
            Self::CannotWake => "cannot_wake",
            Self::RateLimited => "rate_limited",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingDecision {
    /// Wake this device with a [`RingPush`].
    Push,
    /// Do not wake it, for the stated reason.
    Suppress(RingSuppression),
}

impl RingDecision {
    pub fn is_push(self) -> bool {
        matches!(self, Self::Push)
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Suppress(reason) => reason.as_str(),
        }
    }
}

/// Everything the decision depends on, gathered by the caller. Keeping this a plain
/// struct means the rule can be tested without a hub, a clock or a network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingFacts {
    /// The invitation is still pending for this account (not expired, not withdrawn).
    pub invite_pending: bool,
    /// This device already holds the account's seat in this call.
    pub device_holds_seat: bool,
    /// The account is inside a different call.
    pub account_busy_elsewhere: bool,
    /// This device is inside a different call, whatever the account is doing.
    pub device_in_other_call: bool,
    /// A push endpoint is registered and fresh for this device.
    pub push_endpoint_registered: bool,
    pub wake_support: WakeSupport,
    /// Wake-ups already attempted for this device inside the current window.
    pub pushes_in_window: u8,
}

/// Decide whether one device should be woken.
///
/// The order matters and is deliberate: the cheapest and most decisive reasons come
/// first, so the reason reported is the one that actually stopped the ring rather than
/// whichever fact happened to be checked first.
pub fn ring_decision(facts: &RingFacts) -> RingDecision {
    use RingDecision::{Push, Suppress};
    if !facts.invite_pending {
        return Suppress(RingSuppression::InviteGone);
    }
    if facts.device_holds_seat {
        return Suppress(RingSuppression::SeatAlreadyHeld);
    }
    if facts.account_busy_elsewhere {
        return Suppress(RingSuppression::AccountBusy);
    }
    if facts.device_in_other_call {
        return Suppress(RingSuppression::DeviceInOtherCall);
    }
    if !facts.push_endpoint_registered {
        return Suppress(RingSuppression::NoPushEndpoint);
    }
    // A browser tab is pushed: that is how a backgrounded tab learns about a call. It is the
    // companion that is suppressed here, because a running companion already has the invitation
    // in its own session and a stopped one cannot be helped by a push.
    if facts.wake_support == WakeSupport::ForegroundOnly {
        return Suppress(RingSuppression::WakeNeedsLiveApp);
    }
    if !matches!(
        facts.wake_support,
        WakeSupport::WhenLocked | WakeSupport::WakeWhenWorkerAlive
    ) {
        return Suppress(RingSuppression::CannotWake);
    }
    if facts.pushes_in_window >= MAX_RING_PUSHES_PER_WINDOW {
        return Suppress(RingSuppression::RateLimited);
    }
    Push
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> RingFacts {
        RingFacts {
            invite_pending: true,
            device_holds_seat: false,
            account_busy_elsewhere: false,
            device_in_other_call: false,
            push_endpoint_registered: true,
            wake_support: WakeSupport::WhenLocked,
            pushes_in_window: 0,
        }
    }

    #[test]
    fn a_plain_pending_invite_on_a_reachable_device_is_pushed() {
        assert_eq!(ring_decision(&ready()), RingDecision::Push);
        assert!(ring_decision(&ready()).is_push());
        assert_eq!(ring_decision(&ready()).reason(), "push");
    }

    #[test]
    fn the_payload_carries_nothing_but_a_version_kind_and_nonce() {
        let nonce = [7_u8; RING_PUSH_NONCE_BYTES];
        let body = encode_ring_push(&nonce);
        assert_eq!(body.len(), RING_PUSH_BYTES);
        assert_eq!(body[0], RING_PUSH_VERSION);
        assert_eq!(body[1], RING_PUSH_KIND_INVITE);
        assert_eq!(
            decode_ring_push(&body),
            Ok(RingPush {
                kind: RING_PUSH_KIND_INVITE,
                nonce
            })
        );
        // Nothing user-, call- or mode-shaped can fit in a fixed 18-byte envelope.
        assert_eq!(RING_PUSH_BYTES, 18);
    }

    #[test]
    fn malformed_payloads_are_rejected() {
        let mut body = encode_ring_push(&[1_u8; RING_PUSH_NONCE_BYTES]);
        assert_eq!(
            decode_ring_push(&body[..RING_PUSH_BYTES - 1]),
            Err(RingPushError::InvalidLength)
        );
        assert_eq!(
            decode_ring_push(&[body.as_ref(), &[0]].concat()),
            Err(RingPushError::InvalidLength)
        );
        assert_eq!(decode_ring_push(&[]), Err(RingPushError::InvalidLength));

        body[0] = 2;
        assert_eq!(decode_ring_push(&body), Err(RingPushError::UnknownVersion));
        body[0] = RING_PUSH_VERSION;
        body[1] = 9;
        assert_eq!(decode_ring_push(&body), Err(RingPushError::UnknownKind));
        body[1] = RING_PUSH_KIND_INVITE;
        body[2..].fill(0);
        assert_eq!(decode_ring_push(&body), Err(RingPushError::ZeroNonce));
    }

    #[test]
    fn a_finished_or_withdrawn_invite_is_never_rung() {
        let mut facts = ready();
        facts.invite_pending = false;
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::InviteGone)
        );
    }

    #[test]
    fn the_device_that_already_answered_is_not_rung() {
        let mut facts = ready();
        facts.device_holds_seat = true;
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::SeatAlreadyHeld)
        );
    }

    #[test]
    fn a_busy_account_is_suppressed_before_any_device_rule() {
        let mut facts = ready();
        facts.account_busy_elsewhere = true;
        facts.push_endpoint_registered = false;
        // The account-level reason is the one reported: the device rules are irrelevant
        // while the account itself cannot take a second call.
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::AccountBusy)
        );
    }

    #[test]
    fn a_device_inside_another_call_is_suppressed() {
        let mut facts = ready();
        facts.device_in_other_call = true;
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::DeviceInOtherCall)
        );
    }

    #[test]
    fn unreachable_and_unwakeable_devices_are_suppressed_with_distinct_reasons() {
        let mut no_endpoint = ready();
        no_endpoint.push_endpoint_registered = false;
        assert_eq!(
            ring_decision(&no_endpoint),
            RingDecision::Suppress(RingSuppression::NoPushEndpoint)
        );

        // The two "not when locked" cases are distinct, deliberately:
        //   companion  → suppressed, because a push adds nothing to a client that polls
        //   browser    → PUSHED, because a backgrounded tab has no session to poll with
        assert_eq!(
            ring_decision(&RingFacts {
                wake_support: WakeSupport::ForegroundOnly,
                ..ready()
            }),
            RingDecision::Suppress(RingSuppression::WakeNeedsLiveApp),
        );
        assert_eq!(
            ring_decision(&RingFacts {
                wake_support: WakeSupport::WakeWhenWorkerAlive,
                ..ready()
            }),
            RingDecision::Push,
            "a live browser worker is exactly what a wake-up is for",
        );
        let wake_support = WakeSupport::None;
        assert_eq!(
            ring_decision(&RingFacts {
                wake_support,
                ..ready()
            }),
            RingDecision::Suppress(RingSuppression::CannotWake),
            "wake support {wake_support:?} must not be pushed"
        );
    }

    #[test]
    fn ringing_is_rate_limited_per_device() {
        let mut facts = ready();
        facts.pushes_in_window = MAX_RING_PUSHES_PER_WINDOW - 1;
        assert_eq!(ring_decision(&facts), RingDecision::Push);
        facts.pushes_in_window = MAX_RING_PUSHES_PER_WINDOW;
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::RateLimited)
        );
        facts.pushes_in_window = u8::MAX;
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::RateLimited)
        );
    }
}
