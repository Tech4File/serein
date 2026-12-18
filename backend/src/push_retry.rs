//! Retry queue for ring wake-ups.
//!
//! A wake-up is only useful while its invitation is still claimable. `INVITATION_TTL` is 120
//! seconds and `RING_PUSH_WINDOW_MS` throttles a device to one push a minute, so the whole
//! budget for retrying a transient provider failure is measured in *seconds*, not minutes:
//! three attempts inside about half a minute (1s, 3s, 7s of backoff). A push that arrives
//! after the call is over is worse than a push that never arrives — it makes a phone ring for
//! a call nobody is on.
//!
//! Three rules this module exists to enforce:
//!
//! 1. **Retry only what might succeed.** `Rejected` (bad token, uninstalled app, a browser
//!    service refusing an unsigned POST) and `ProviderUnavailable` (no credentials in this
//!    deployment) are terminal for that device; retrying them burns time and delays the
//!    ring nobody will get. Only `Unreachable` is retried.
//! 2. **One entry per device.** A call asks for one ring per device; a second attempt replaces
//!    the pending one rather than stacking, and the newest nonce wins because the older one is
//!    never claimable once superseded.
//! 3. **Everything expires.** An entry whose invitation window has passed is dropped without a
//!    send and counted as `expired`, never as a delivery.
//!
//! The queue is a pure data structure with an injected `now`, so the timing rules are tested
//! without sleeping; [`RetryQueue::drive`] is the async loop that a server joins at startup.

use crate::push_delivery::{DeliveredWakeup, PushDeliveryError, PushTransport, RingingReport};
use crate::call_hub::PushPlatform;
use std::collections::BTreeMap;
use uuid::Uuid;

/// Backoff before each attempt, in seconds. Sum is 7s, well inside the 120s invitation TTL
/// and the 60s ring window.
pub const RETRY_DELAYS_SECS: &[u64] = &[1, 2, 4];

/// Total attempts per device, first try included.
pub const MAX_ATTEMPTS: usize = 1 + RETRY_DELAYS_SECS.len();

/// How long after a ring was decided an entry is still worth sending.
///
/// The invitation lives 120s; a push sent at 119s may be opened at 125s. Half the window is a
/// deliberately conservative cut: past it, the phone rings to tell someone about a call they
/// can no longer join.
pub const RING_FRESHNESS_SECS: u64 = 60;

/// One pending or finished retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRing {
    /// The call this ring belongs to, held only in this bounded in-memory queue.
    pub call_id: Uuid,
    pub device_id: Uuid,
    pub platform: PushPlatform,
    /// The already-encoded 18-byte envelope. The queue re-sends the same bytes; it never
    /// rebuilds the payload, so a retry cannot leak a new identifier.
    pub payload: Vec<u8>,
    pub nonce_b64: String,
    /// `attempted` counts sends that were made (successful or not). Starts at 1: the first
    /// attempt happened before the entry was queued.
    pub attempted: usize,
    /// Seconds since the envelope was decided, measured by the caller's clock.
    pub first_attempt_epoch_secs: u64,
    /// When the next attempt is due.
    pub next_attempt_epoch_secs: u64,
}

impl PendingRing {
    #[cfg(test)]
    pub fn is_exhausted(&self) -> bool {
        self.attempted >= MAX_ATTEMPTS
    }
}

/// Counters the server exposes in its capability/status view so an operator can see retry
/// behaviour instead of guessing at it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RetryStats {
    /// Filled in by [`RetryQueue::stats`]; the queue holds it so the document needs no second lock.
    pub pending_len: usize,
    pub queued: usize,
    pub retried: usize,
    pub delivered_on_retry: usize,
    pub expired: usize,
    pub exhausted: usize,
    pub superseded: usize,
    /// Terminal failures, by reason, as counted by the first attempt.
    pub not_retryable: BTreeMap<&'static str, usize>,
}

/// The queue itself. Keyed by device so a device never has two competing rings.
#[derive(Default)]
pub struct RetryQueue {
    pending: BTreeMap<Uuid, PendingRing>,
    stats: RetryStats,
}

impl RetryQueue {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Counters for the status document, with the current queue depth filled in.
    pub fn stats(&self) -> RetryStats {
        let mut stats = self.stats.clone();
        stats.pending_len = self.pending.len();
        stats
    }

    /// Seed the queue from a delivery report: one entry per device whose send failed in a way
    /// that might succeed later.
    ///
    /// `report.wakeups` must be the *delivered* subset — a device that already rang is not
    /// queued again, because a second ring for a call the user is answering is noise.
    pub fn absorb(
        &mut self,
        call_id: Uuid,
        report: &RingingReport,
        plan_payloads: &[(Uuid, PushPlatform, Vec<u8>)],
        nonces: &[(Uuid, String)],
        now: u64,
    ) -> usize {
        let delivered: Vec<Uuid> = report.wakeups.iter().map(|w| w.device_id).collect();
        let mut queued = 0;
        for (device_id, platform, payload) in plan_payloads {
            if delivered.contains(device_id) {
                continue;
            }
            let Some(nonce_b64) = nonces.iter().find(|(id, _)| id == device_id).map(|(_, n)| n.clone()) else {
                continue;
            };
            self.stats.queued += 1;
            if self.pending.contains_key(device_id) {
                self.stats.superseded += 1;
            }
            self.pending.insert(
                *device_id,
                PendingRing {
                    call_id,
                    device_id: *device_id,
                    platform: *platform,
                    payload: payload.clone(),
                    nonce_b64,
                    attempted: 1,
                    first_attempt_epoch_secs: now,
                    next_attempt_epoch_secs: now + RETRY_DELAYS_SECS[0],
                },
            );
            queued += 1;
        }
        queued
    }

    /// Queue a ring outright, for a caller that already knows the send did not happen.
    #[cfg(test)]
    pub fn enqueue(&mut self, entry: PendingRing, now: u64) {
        if self.pending.insert(entry.device_id, entry).is_some() {
            self.stats.superseded += 1;
        }
        self.stats.queued += 1;
        let _ = now;
    }

    /// Drop everything that is no longer worth sending. Called before each drain so `due`
    /// never has to reason about time.
    pub fn expire(&mut self, now: u64) {
        let stale: Vec<Uuid> = self
            .pending
            .iter()
            .filter(|(_, entry)| now.saturating_sub(entry.first_attempt_epoch_secs) >= RING_FRESHNESS_SECS)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.pending.remove(&id);
            self.stats.expired += 1;
        }
    }

    /// The entries whose next attempt is due, in device order.
    pub fn due(&self, now: u64) -> Vec<PendingRing> {
        self.pending
            .values()
            .filter(|entry| entry.next_attempt_epoch_secs <= now)
            .cloned()
            .collect()
    }

    /// Record the outcome of one retry attempt.
    ///
    /// Returns `true` when the entry left the queue. A failure that is still retryable stays,
    /// with its next attempt pushed back; a success or a terminal failure leaves.
    pub fn finish(&mut self, entry: &PendingRing, outcome: Result<(), PushDeliveryError>, now: u64) -> bool {
        // Delivery can finish after another invitation supersedes this device's
        // queue slot. Never remove or reschedule the replacement.
        if self.pending.get(&entry.device_id) != Some(entry) {
            return false;
        }
        match outcome {
            Ok(()) => {
                self.pending.remove(&entry.device_id);
                self.stats.retried += 1;
                self.stats.delivered_on_retry += 1;
                true
            }
            // `entry.attempted` counts the sends already made, so the attempt that just
            // failed is number `entry.attempted + 1`. Only extend while one more is allowed
            // *and* lands inside the freshness window.
            Err(PushDeliveryError::Unreachable)
                if entry.attempted + 1 < MAX_ATTEMPTS
                    && now.saturating_sub(entry.first_attempt_epoch_secs) < RING_FRESHNESS_SECS =>
            {
                let delay = RETRY_DELAYS_SECS[entry.attempted.min(RETRY_DELAYS_SECS.len() - 1)];
                if let Some(stored) = self.pending.get_mut(&entry.device_id) {
                    stored.attempted += 1;
                    stored.next_attempt_epoch_secs = now + delay;
                }
                self.stats.retried += 1;
                false
            }
            Err(error) => {
                self.pending.remove(&entry.device_id);
                self.stats.retried += 1;
                if error == PushDeliveryError::Unreachable {
                    self.stats.exhausted += 1;
                } else {
                    *self.stats.not_retryable.entry(error.as_str()).or_insert(0) += 1;
                }
                true
            }
        }
    }

    /// One step of the loop: expire, then attempt everything due. Returns the wake-ups that
    /// were accepted on this pass, which the caller records exactly as it records first
    /// attempts, so a retried ring produces a claimable nonce.
    pub fn drain(&mut self, transport: &dyn PushTransport, now: u64) -> Vec<(Uuid, Vec<DeliveredWakeup>)> {
        self.expire(now);
        let mut by_call: BTreeMap<Uuid, Vec<DeliveredWakeup>> = BTreeMap::new();
        for entry in self.due(now) {
            let outcome = transport.deliver(entry.device_id, entry.platform, &entry.payload);
            let accepted = outcome.is_ok();
            self.finish(&entry, outcome, now);
            if accepted {
                by_call.entry(entry.call_id).or_default().push(DeliveredWakeup {
                    device_id: entry.device_id,
                    nonce_b64: entry.nonce_b64,
                });
            }
        }
        by_call.into_iter().collect()
    }

    /// Run until the process stops. Ticks once a second: the shortest backoff is 1s, so this
    /// never misses a due entry by more than a second, and an idle tick costs nothing.
    pub async fn drive(
        &mut self,
        transport: std::sync::Arc<dyn PushTransport>,
        on_delivered: std::sync::Arc<dyn Fn(Uuid, Vec<DeliveredWakeup>) + Send + Sync>,
    ) {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            ticker.tick().await;
            let now = crate::push_provider::unix_now();
            for (call_id, wakeups) in self.drain(transport.as_ref(), now) {
                on_delivered(call_id, wakeups);
            }
        }
    }
}

impl RetryStats {
    /// The retry section of the capability document.
    ///
    /// `pending` and the counters are deliberately separate: "4 queued, 3 delivered, 1 expired"
    /// is a usable sentence, whereas one number could be read as success either way.
    pub fn document(&self) -> serde_json::Value {
        serde_json::json!({
            "pending": self.pending_len,
            "queued_total": self.queued,
            "retries_sent": self.retried,
            "delivered_on_retry": self.delivered_on_retry,
            "expired_before_delivery": self.expired,
            "attempts_exhausted": self.exhausted,
            "superseded_by_newer_ring": self.superseded,
            "not_retryable": self.not_retryable.iter().map(|(reason, count)| (reason.to_string(), *count)).collect::<BTreeMap<String, usize>>(),
            "max_attempts": MAX_ATTEMPTS,
            "delays_seconds": RETRY_DELAYS_SECS,
            "freshness_seconds": RING_FRESHNESS_SECS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_delivery::RecordingTransport;

    fn entry(device_id: Uuid, now: u64) -> PendingRing {
        PendingRing {
            call_id: Uuid::nil(),
            device_id,
            platform: PushPlatform::Android,
            payload: vec![1_u8; 18],
            nonce_b64: "bm9uY2U".to_owned(),
            attempted: 1,
            first_attempt_epoch_secs: now,
            next_attempt_epoch_secs: now + RETRY_DELAYS_SECS[0],
        }
    }

    #[test]
    fn backoff_fits_inside_the_invitation_window() {
        let total: u64 = RETRY_DELAYS_SECS.iter().sum();
        assert_eq!(cumulative_last_attempt(), total);
        assert!(
            cumulative_last_attempt() < RING_FRESHNESS_SECS,
            "the last retry must land while the invitation is still claimable"
        );
        assert!(RING_FRESHNESS_SECS < crate::call_hub::INVITATION_TTL.as_secs());
    }

    fn cumulative_last_attempt() -> u64 {
        let mut at = 0;
        for delay in RETRY_DELAYS_SECS {
            at += delay;
        }
        at
    }

    #[test]
    fn nothing_is_due_before_its_backoff_elapses() {
        let mut queue = RetryQueue::new();
        let device = Uuid::nil();
        queue.enqueue(entry(device, 1_000), 1_000);
        assert!(queue.due(1_000).is_empty());
        assert_eq!(queue.due(1_001).len(), 1);
    }

    #[test]
    fn an_unreachable_provider_is_retried_and_a_success_leaves_the_queue() {
        let mut queue = RetryQueue::new();
        let device = Uuid::nil();
        queue.enqueue(entry(device, 1_000), 1_000);
        let pending = queue.due(1_001).remove(0);
        assert!(!queue.finish(&pending, Err(PushDeliveryError::Unreachable), 1_001));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.stats().retried, 1);
        // Second attempt succeeds.
        let again = queue.due(1_003).remove(0);
        assert_eq!(again.attempted, 2);
        assert!(queue.finish(&again, Ok(()), 1_003));
        assert!(queue.is_empty());
        assert_eq!(queue.stats().delivered_on_retry, 1);
    }

    #[test]
    fn a_rejected_push_is_never_retried() {
        // A browser service refusing an unsigned POST, or an uninstalled app: retrying this is
        // pure delay for a ring the device will never get.
        let mut queue = RetryQueue::new();
        queue.enqueue(entry(Uuid::nil(), 1_000), 1_000);
        let pending = queue.due(1_001).remove(0);
        assert!(queue.finish(&pending, Err(PushDeliveryError::Rejected), 1_001));
        assert!(queue.is_empty());
        assert_eq!(queue.stats().not_retryable.get("rejected"), Some(&1));
    }

    #[test]
    fn a_deployment_with_no_credentials_is_not_retried_either() {
        let mut queue = RetryQueue::new();
        queue.enqueue(entry(Uuid::nil(), 1_000), 1_000);
        let pending = queue.due(1_001).remove(0);
        assert!(queue.finish(&pending, Err(PushDeliveryError::ProviderUnavailable), 1_001));
        assert_eq!(queue.stats().not_retryable.get("provider_unavailable"), Some(&1));
    }

    #[test]
    fn attempts_stop_at_the_configured_maximum() {
        // One second of clock per step, with a provider that never comes back: the queue must
        // exhaust its budget and go quiet, not spin forever.
        let transport = RecordingTransport::rejecting(PushDeliveryError::Unreachable);
        let mut queue = RetryQueue::new();
        let mut open = entry(Uuid::nil(), 1_000);
        assert!(!open.is_exhausted());
        open.next_attempt_epoch_secs = 1_000;
        queue.enqueue(open, 1_000);
        for step in 0..RING_FRESHNESS_SECS {
            queue.drain(&transport, 1_000 + step);
        }
        assert!(queue.is_empty(), "the queue must drain, not spin");
        assert_eq!(queue.stats().exhausted, 1);
        assert_eq!(queue.stats().delivered_on_retry, 0);
        // The first attempt happened before queueing, so the queue itself sends MAX_ATTEMPTS - 1.
        assert_eq!(transport.sent_count(), MAX_ATTEMPTS - 1);
    }

    #[test]
    fn a_stale_ring_expires_instead_of_ringing_a_finished_call() {
        let mut queue = RetryQueue::new();
        queue.enqueue(entry(Uuid::nil(), 1_000), 1_000);
        queue.expire(1_000 + RING_FRESHNESS_SECS);
        assert!(queue.is_empty());
        assert_eq!(queue.stats().expired, 1);
        let delivered = queue.drain(&RecordingTransport::accepting(), 1_000 + RING_FRESHNESS_SECS + 1);
        assert!(delivered.is_empty());
        assert_eq!(queue.stats().delivered_on_retry, 0);
    }

    #[test]
    fn a_second_ring_for_the_same_device_supersedes_the_first() {
        let mut queue = RetryQueue::new();
        let device = Uuid::nil();
        queue.enqueue(entry(device, 1_000), 1_000);
        let mut newer = entry(device, 1_000);
        newer.nonce_b64 = "bmV3ZXI".to_owned();
        queue.enqueue(newer, 1_000);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.stats().superseded, 1);
        assert_eq!(queue.due(1_001)[0].nonce_b64, "bmV3ZXI");
    }

    #[test]
    fn a_retry_that_lands_reports_the_same_nonce_so_the_device_can_still_claim() {
        let transport = RecordingTransport::accepting();
        let mut queue = RetryQueue::new();
        let device = Uuid::new_v4();
        queue.enqueue(entry(device, 1_000), 1_000);
        let delivered = queue.drain(&transport, 1_001);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, Uuid::nil(), "the batch names the call, in memory only");
        assert_eq!(delivered[0].1[0].device_id, device);
        assert_eq!(delivered[0].1[0].nonce_b64, "bm9uY2U");
        // Exactly one send went out, with the original 18-byte payload.
        let sent = transport.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].2, vec![1_u8; 18]);
    }

    #[test]
    fn an_idle_drain_sends_nothing() {
        let transport = RecordingTransport::accepting();
        let mut queue = RetryQueue::new();
        assert!(queue.drain(&transport, 5_000).is_empty());
        assert_eq!(transport.sent_count(), 0);
    }
}
