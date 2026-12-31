//! Push delivery boundary.
//!
//! The hub decides *whether* a device may be woken (shared core: `push_ringing`). This
//! module owns the other half — turning a decision into a transport call — and the rule
//! that keeps the product honest: **a wake-up that was not delivered is never reported as
//! delivered.**
//!
//! `push_provider::ProviderTransport` is the real implementation, with three providers
//! behind one method: APNs, FCM, and **Web Push** (RFC 8291 + RFC 8292, no Google or Apple
//! account needed). [`NoProviderTransport`] remains for a process started with no
//! credentials at all, and `RingingReport` never counts an attempt it did not deliver.
//! The capability document names what actually loaded
//! (`configured_webpush_only_pending_first_delivery`, …), and that word stays
//! `pending_first_delivery` until a real device is woken by real hardware.
//!
//! The payload is the fixed 18-byte envelope from `serein_core::push_ringing`: a version,
//! a kind, and a nonce. No account, no call, no name, no media mode. Whatever the provider
//! stores is useless to anyone else, and the device exchanges the nonce for its invitation
//! over its own authenticated session.
#[cfg(test)]
use crate::call_hub::CallHub;
use crate::call_hub::{PushPlatform, RingPlanEntry};
use serein_core::push_ringing::{encode_ring_push, RingPushError, RING_PUSH_NONCE_BYTES};
use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PushDeliveryError {
    /// No provider is configured in this deployment. Nothing was sent.
    ProviderUnavailable,
    /// The provider was reachable but refused the message (bad token, uninstalled app,
    /// quota). The device is not ringing.
    #[allow(dead_code)] // constructed by provider integrations, not by this build
    Rejected,
    /// The provider could not be reached. The device is not ringing.
    #[allow(dead_code)] // constructed by provider integrations, not by this build
    Unreachable,
}

impl PushDeliveryError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProviderUnavailable => "provider_unavailable",
            Self::Rejected => "rejected",
            Self::Unreachable => "unreachable",
        }
    }
}

/// The one thing a provider integration has to implement.
///
/// `payload` is the complete wire payload: 18 bytes, no identifiers. A transport must
/// send it verbatim and must not add a call id, a caller name or an account id to the
/// provider's own metadata fields — that would undo the point of the envelope.
pub trait PushTransport: Send + Sync {
    fn provider(&self) -> &'static str;
    fn deliver(
        &self,
        device_id: Uuid,
        platform: PushPlatform,
        payload: &[u8],
    ) -> Result<(), PushDeliveryError>;
}

/// The transport this build ships: none. Every attempt fails honestly, so the server can
/// never claim a device was rung when it was not.
pub struct NoProviderTransport;

impl PushTransport for NoProviderTransport {
    fn provider(&self) -> &'static str {
        "none"
    }

    fn deliver(
        &self,
        _device_id: Uuid,
        _platform: PushPlatform,
        _payload: &[u8],
    ) -> Result<(), PushDeliveryError> {
        Err(PushDeliveryError::ProviderUnavailable)
    }
}

/// What one ringing pass actually achieved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingingReport {
    /// Devices the hub said should be woken.
    pub attempted: usize,
    /// Wake-ups the provider accepted.
    pub delivered: usize,
    /// Wake-ups the provider refused or never received.
    pub failed: usize,
    /// Suppression reason -> how many devices were skipped for it.
    pub suppressed: BTreeMap<&'static str, usize>,
    /// Delivery failures, grouped by reason.
    pub failures: BTreeMap<&'static str, usize>,
    /// The wake-ups the provider actually accepted, as `(device, nonce)`. The caller records
    /// these so a device holding the nonce can exchange it for its invitation; nothing here
    /// names a call.
    pub wakeups: Vec<DeliveredWakeup>,
}

/// One accepted wake-up: which device, and the opaque nonce its push carried.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveredWakeup {
    pub device_id: Uuid,
    pub nonce_b64: String,
}

impl RingingReport {
    /// True only when at least one wake-up was actually accepted by a provider.
    pub fn any_delivered(&self) -> bool {
        self.delivered > 0
    }
}

/// Deliver an already-computed plan. Split out so a caller that has a plan (for logging,
/// or a test) does not have to ask the hub twice.
pub fn deliver_plan(transport: &dyn PushTransport, plan: &[RingPlanEntry]) -> RingingReport {
    let mut report = RingingReport::default();
    for entry in plan {
        let Some(reason) = entry.suppression() else {
            report.attempted += 1;
            let Some(nonce_b64) = entry.nonce_b64.as_deref() else {
                // A `Push` decision without a nonce is a bug, not something to paper
                // over: count it as a failure and send nothing.
                report.failed += 1;
                *report.failures.entry("missing_nonce").or_insert(0) += 1;
                continue;
            };
            let payload = match decode_nonce(nonce_b64) {
                Ok(nonce) => encode_ring_push(&nonce),
                Err(_) => {
                    report.failed += 1;
                    *report.failures.entry("missing_nonce").or_insert(0) += 1;
                    continue;
                }
            };
            let Some(platform) = entry.platform else {
                report.failed += 1;
                *report.failures.entry("missing_platform").or_insert(0) += 1;
                continue;
            };
            match transport.deliver(entry.device_id, platform, &payload) {
                Ok(()) => {
                    report.delivered += 1;
                    // Only a provider-accepted push is reported as a delivered wake-up. A failed
                    // send is never counted as a delivery here — it may still be retried
                    // (`push_retry`), but that retry has to succeed on its own terms before the
                    // device is told it can claim a call.
                    report.wakeups.push(DeliveredWakeup {
                        device_id: entry.device_id,
                        nonce_b64: nonce_b64.to_owned(),
                    });
                }
                Err(error) => {
                    report.failed += 1;
                    *report.failures.entry(error.as_str()).or_insert(0) += 1;
                }
            }
            continue;
        };
        *report.suppressed.entry(reason.as_str()).or_insert(0) += 1;
    }
    report
}

/// Decode the URL-safe, unpadded base64 nonce the hub put in the plan.
fn decode_nonce(value: &str) -> Result<[u8; RING_PUSH_NONCE_BYTES], RingPushError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let raw = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| RingPushError::InvalidLength)?;
    if raw.len() != RING_PUSH_NONCE_BYTES || raw.iter().all(|byte| *byte == 0) {
        return Err(RingPushError::InvalidLength);
    }
    let mut nonce = [0_u8; RING_PUSH_NONCE_BYTES];
    nonce.copy_from_slice(&raw);
    Ok(nonce)
}

/// A transport that records what it was asked to send. Test-only: it makes it possible
/// to assert the payload a hypothetical provider would receive.
#[cfg(test)]
pub struct RecordingTransport {
    pub sent: Mutex<Vec<(Uuid, PushPlatform, Vec<u8>)>>,
    pub result: Result<(), PushDeliveryError>,
}

#[cfg(test)]
impl RecordingTransport {
    pub fn accepting() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            result: Ok(()),
        }
    }

    pub fn rejecting(error: PushDeliveryError) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            result: Err(error),
        }
    }

    pub fn sent_count(&self) -> usize {
        self.sent.lock().map(|sent| sent.len()).unwrap_or(0)
    }
}

#[cfg(test)]
impl PushTransport for RecordingTransport {
    fn provider(&self) -> &'static str {
        "recording"
    }

    fn deliver(
        &self,
        device_id: Uuid,
        platform: PushPlatform,
        payload: &[u8],
    ) -> Result<(), PushDeliveryError> {
        if let Ok(mut sent) = self.sent.lock() {
            sent.push((device_id, platform, payload.to_vec()));
        }
        self.result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_hub::MediaMode;

    fn ids() -> (Uuid, Uuid, Uuid, Uuid) {
        (
            Uuid::from_u128(1),
            Uuid::from_u128(11),
            Uuid::from_u128(2),
            Uuid::from_u128(22),
        )
    }

    #[test]
    fn without_a_provider_nothing_is_ever_reported_as_delivered() {
        let (caller, caller_device, callee, callee_device) = ids();
        let hub = CallHub::default();
        hub.register_push_endpoint(callee_device, PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(callee, vec![callee_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let report = deliver_plan(&NoProviderTransport, &hub.begin_ringing(call).unwrap());
        assert_eq!(report.attempted, 1);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.failed, 1);
        assert!(!report.any_delivered());
        assert_eq!(report.failures.get("provider_unavailable"), Some(&1));
        assert!(report.suppressed.is_empty());
    }

    #[test]
    fn a_wake_up_is_exactly_eighteen_bytes_with_no_identifiers_in_it() {
        let (caller, caller_device, callee, callee_device) = ids();
        let hub = CallHub::default();
        hub.register_push_endpoint(callee_device, PushPlatform::Ios)
            .unwrap();
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(callee, vec![callee_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let transport = RecordingTransport::accepting();
        let report = deliver_plan(&transport, &hub.begin_ringing(call).unwrap());
        assert_eq!(report.delivered, 1);
        assert_eq!(transport.sent_count(), 1);
        let sent = transport.sent.lock().unwrap();
        let (device, platform, payload) = &sent[0];
        assert_eq!(*device, callee_device);
        assert_eq!(*platform, PushPlatform::Ios);
        assert_eq!(
            payload.len(),
            serein_core::push_ringing::RING_PUSH_BYTES,
            "the provider must receive the fixed envelope and nothing else"
        );
        // The call id, the caller id and the callee id appear nowhere in the payload.
        for uuid in [call, caller, callee, caller_device, callee_device] {
            let bytes = uuid.as_bytes();
            assert!(
                !payload.windows(bytes.len()).any(|window| window == bytes),
                "payload must not leak an identifier"
            );
        }
        // It still round-trips to the nonce the device will present.
        let decoded = serein_core::push_ringing::decode_ring_push(payload).unwrap();
        assert_eq!(hub.claim_ring(callee_device, &decoded.nonce), Ok(call));
    }

    #[test]
    fn a_rejected_wake_up_is_a_failure_not_a_delivery() {
        let (caller, caller_device, callee, callee_device) = ids();
        let hub = CallHub::default();
        hub.register_push_endpoint(callee_device, PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(callee, vec![callee_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let transport = RecordingTransport::rejecting(PushDeliveryError::Rejected);
        let report = deliver_plan(&transport, &hub.begin_ringing(call).unwrap());
        assert_eq!(report.attempted, 1);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(report.failures.get("rejected"), Some(&1));
        assert!(!report.any_delivered());
    }

    #[test]
    fn suppressed_devices_are_counted_by_reason_and_never_handed_to_the_provider() {
        let (caller, caller_device, callee, callee_device) = ids();
        let hub = CallHub::default();
        // No endpoint registered: the device must be suppressed, not attempted.
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(callee, vec![callee_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let transport = RecordingTransport::accepting();
        let report = deliver_plan(&transport, &hub.begin_ringing(call).unwrap());
        assert_eq!(report.attempted, 0);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.suppressed.get("no_push_endpoint"), Some(&1));
        assert_eq!(transport.sent_count(), 0);
    }

    #[test]
    fn a_plan_without_a_nonce_or_platform_is_a_failure_not_a_silent_success() {
        let device = Uuid::from_u128(22);
        let missing_nonce = RingPlanEntry {
            device_id: device,
            user_id: Uuid::from_u128(2),
            platform: Some(PushPlatform::Android),
            decision: serein_core::push_ringing::RingDecision::Push,
            nonce_b64: None,
        };
        let missing_platform = RingPlanEntry {
            device_id: device,
            user_id: Uuid::from_u128(2),
            platform: None,
            decision: serein_core::push_ringing::RingDecision::Push,
            nonce_b64: Some({
                use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
                URL_SAFE_NO_PAD.encode([1_u8; RING_PUSH_NONCE_BYTES])
            }),
        };
        let transport = RecordingTransport::accepting();
        let report = deliver_plan(&transport, &[missing_nonce, missing_platform]);
        assert_eq!(report.attempted, 2);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.failed, 2);
        assert_eq!(report.failures.get("missing_nonce"), Some(&1));
        assert_eq!(report.failures.get("missing_platform"), Some(&1));
        assert_eq!(transport.sent_count(), 0);
    }
}
