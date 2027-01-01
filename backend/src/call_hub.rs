//! Volatile call invitation and membership state for the existing Serein API process.
//!
//! This module intentionally stores no call records in the database and owns no
//! media keys or plaintext. Its bounded media-frame queue is process-local and
//! transient; it is an adapter target for the required QUIC/MOQT service, not a
//! network listener or an HTTP call fallback.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand_core::RngCore;
use serde::Serialize;
use serein_core::call_control::{
    decode_call_setup_body, CallControlKind, CallSetupBody, SignedCallControl,
};
use serein_core::call_room_candidate::{
    room_candidate_commitment, RoomEpochTip, RoomMember, RoomTrackRoute,
};
use serein_core::call_room_control::{
    RoomCandidateAnnouncement, RoomCommitBody, RoomKeyEnvelopeBody, RoomReadyBody,
};
use serein_core::push_ringing::{
    ring_decision, RingDecision, RingFacts, RingSuppression, WakeSupport,
};
// Only the hub's own tests encode a setup body; the runtime path never does.
#[cfg(test)]
use serein_core::call_control::{
    encode_call_setup_body, CALL_SETUP_BODY_VERSION, KEYFRAME_REASON_AFTER_FAILURE,
    KEYFRAME_REASON_FIRST_FRAME, KEYFRAME_REASON_PERIODIC_REFRESH,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MAX_CALL_PARTICIPANTS: usize = 16;
pub const MAX_ACTIVE_CALLS_PER_USER: usize = 4;
pub const MAX_PENDING_CALLS_PER_DEVICE: usize = 16;
pub const MAX_EVENTS_PER_DEVICE: usize = 64;
pub const MAX_TOTAL_QUEUED_EVENTS: usize = 65_536;
pub const MAX_QUEUED_EVENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EVENT_BASE_BYTES: usize = 4096;
pub const MAX_EVENT_QUEUE_DEVICES: usize = 20_000;
pub const MAX_CALL_CONTROL_BYTES: usize = 64 * 1024;
pub const MAX_REPLAYED_CONTROLS_PER_CALL: usize = 4096;
pub const MAX_TOTAL_REPLAYED_CONTROLS: usize = 32_768;
pub const CALL_MEDIA_HEADER_BYTES: usize = 69;
pub const CALL_MEDIA_LAYER_TAG_BYTES: usize = 32;
pub const MAX_CALL_MEDIA_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CALL_AUDIO_PLAINTEXT_BYTES: usize = 64 * 1024;
pub const MAX_MEDIA_FRAMES_PER_DEVICE: usize = 128;
pub const MAX_MEDIA_QUEUE_BYTES_PER_DEVICE: usize = 4 * 1024 * 1024;
pub const MAX_TOTAL_MEDIA_QUEUE_FRAMES: usize = 8192;
pub const MAX_TOTAL_MEDIA_QUEUE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MEDIA_BYTES_PER_SENDER_SECOND: usize = 16 * 1024 * 1024;
pub const MAX_MEDIA_FRAMES_PER_SENDER_SECOND: usize = 240;
/// A keyframe demand is an *event*, not state: the same two-byte body may legitimately be
/// sent again every time the receiver loses its reference frames. It is still rate-bounded,
/// because a peer that asks once per frame would otherwise turn one control channel into a
/// reflector. One demand per ~120 ms is generous for a 15 fps stream.
pub const MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND: u32 = 8;
pub const MEDIA_FRAME_TTL: Duration = Duration::from_secs(2);
/// A staged room-epoch candidate must gather all pairwise key grants and
/// readiness proofs inside this bounded window; otherwise the old epoch stays
/// active and the candidate number is retired.
pub const ROOM_STAGE_TTL: Duration = Duration::from_secs(60);
/// The product's two-minute ringing deadline for each pending invite.
pub const INVITATION_TTL: Duration = Duration::from_secs(120);
/// Maximum time from a winning answer to authenticated endpoint setup.
pub const SETUP_TTL: Duration = Duration::from_secs(60);
/// Bounded reconnect grace for one joined device. Product requirement: the room
/// keeps the seat warm and shows "Reconnecting… / user is offline and waiting"
/// for this long, then removes that member officially.
pub const REJOIN_PENDING_TTL: Duration = Duration::from_secs(20);
pub const CALL_TTL: Duration = Duration::from_secs(4 * 60 * 60);
pub const EVENT_TTL: Duration = Duration::from_secs(5 * 60);
/// Bounded registry of device push endpoints. Volatile and process-local by design: a
/// push token is a credential for waking somebody's phone, so it is never written to the
/// database, never logged, and never included in an event or a capability document.
pub const MAX_PUSH_ENDPOINTS: usize = 20_000;
/// A registered endpoint stops being trusted after a day. A token that stopped being
/// refreshed belongs to a device that has not run this build recently, and ringing it
/// would be a guess.
pub const PUSH_ENDPOINT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Bounded ring-attempt bookkeeping, one entry per device ever considered for a push.
pub const MAX_RING_HISTORY_DEVICES: usize = 20_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaMode {
    Audio,
    Video,
}

/// The platform a registered push endpoint belongs to. It decides whether a wake-up is
/// possible at all, so an unknown or unregistered platform is never rung.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushPlatform {
    Android,
    Ios,
    /// The first-party desktop companion. It only rings while it is running, and while
    /// it is running it learns about the invitation from its own session — a push would
    /// be noise, so it is suppressed with a reason instead of being guessed at.
    DesktopCompanion,
    /// A browser tab. It can be woken by a Web Push message **only while its service worker
    /// is alive** — a closed tab is unreachable, which is why this is `ForegroundOnly` and
    /// not `WhenLocked`. A tab that never registered a worker is suppressed as `cannot_wake`.
    Browser,
}

impl PushPlatform {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "android" => Some(Self::Android),
            "ios" => Some(Self::Ios),
            "desktop_companion" => Some(Self::DesktopCompanion),
            "browser" | "web" => Some(Self::Browser),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::DesktopCompanion => "desktop_companion",
            Self::Browser => "browser",
        }
    }

    /// How far this platform's push channel can be trusted to wake a device.
    fn wake_support(self) -> WakeSupport {
        match self {
            Self::Android | Self::Ios => WakeSupport::WhenLocked,
            // A live tab's service worker receives the push; a closed tab is unreachable. Both
            // facts have to be in the type or the capability wording lies in one direction.
            Self::Browser => WakeSupport::WakeWhenWorkerAlive,
            Self::DesktopCompanion => WakeSupport::ForegroundOnly,
        }
    }
}

/// One device's ringing eligibility, with the reason attached. Returned by
/// [`CallHub::begin_ringing`] so the caller can deliver exactly the pushes the hub
/// decided on and log exactly the suppressions it refused.
#[derive(Clone, Debug, PartialEq)]
pub struct RingPlanEntry {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub platform: Option<PushPlatform>,
    pub decision: RingDecision,
    /// Present only when `decision` is `Push`: the opaque nonce the device presents to
    /// claim its invitation. The push payload itself carries nothing else.
    pub nonce_b64: Option<String>,
}

impl RingPlanEntry {
    /// Whether this entry is a wake-up the transport should attempt.
    pub fn is_push(&self) -> bool {
        self.decision.is_push()
    }

    /// The suppression reason, or `None` when the device will be rung.
    pub fn suppression(&self) -> Option<RingSuppression> {
        match self.decision {
            RingDecision::Push => None,
            RingDecision::Suppress(reason) => Some(reason),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Invite,
    Calling,
    Control,
    Declined,
    ParticipantConnecting,
    ParticipantJoined,
    SetupFailed,
    ParticipantLeft,
    /// An existing member invited a new contact into the live call.
    ParticipantInvited,
    /// A joined member's transport dropped; the room waits inside the bounded
    /// reconnect grace and nobody else is affected.
    ParticipantReconnecting,
    /// The reconnecting member's authenticated session came back inside grace.
    ParticipantReconnected,
    /// Another device of the same account claimed this call's single seat. Sent
    /// only to that account's *other* devices, which must stop ringing and yield:
    /// one account never holds two seats in one call.
    SeatTaken,
    /// This account took a seat in a different call, so this pending invitation was
    /// withdrawn by the hub. Sent to the withdrawn account's devices (stop ringing)
    /// and to the remaining members of the call it was withdrawn from.
    InviteWithdrawn,
    /// The hub refused to place a call. `sender_user_id` names the account that is
    /// already inside another call; the caller's UI must not sit waiting for a call
    /// that was never created.
    CallRefused,
    /// The room was torn down because a security violation could not be
    /// contained; every member must start a new call with fresh keys.
    SecurityEnded,
    Ended,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CallEvent {
    pub kind: EventKind,
    pub call_id: Uuid,
    pub caller_user_id: Uuid,
    pub caller_device_id: Uuid,
    pub media_mode: MediaMode,
    pub membership_epoch: u64,
    /// Public, call-scoped nonce bound into both endpoint handshake transcripts.
    pub relay_nonce_b64: String,
    pub participants: Vec<ParticipantView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_payload_b64: Option<String>,
}

/// A single transient, already double-encrypted media frame removed from the
/// destination device's volatile queue. It is never persisted or logged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutedMediaFrame {
    pub call_id: Uuid,
    pub membership_epoch: u64,
    pub sender_device_id: Uuid,
    pub recipient_device_id: Uuid,
    pub media_mode: MediaMode,
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveMediaCall {
    pub call_id: Uuid,
    pub membership_epoch: u64,
    pub media_mode: MediaMode,
    pub joined_members: Vec<(Uuid, Uuid)>,
    /// When set, the room has committed to endpoint sender-key media for this
    /// epoch and the recipient-bound 1:1 format is retired, even at two members.
    pub room_tip: Option<RoomEpochTip>,
    /// True once any room epoch has committed; never falls back to 1:1 framing.
    pub room_required: bool,
}

impl ActiveMediaCall {
    /// Build the signature context for a prospective invite, not a joined relay.
    /// The dispatcher separately authorizes the target account and device in the directory.
    pub fn add_member_route(
        &self,
        inviter_user: Uuid,
        inviter_device: Uuid,
        target_user: Uuid,
        target_device: Uuid,
    ) -> Result<ControlRoute, HubError> {
        if !self
            .joined_members
            .contains(&(inviter_user, inviter_device))
        {
            return Err(HubError::WrongDevice);
        }
        if target_user.is_nil()
            || target_device.is_nil()
            || self
                .joined_members
                .iter()
                .any(|&(user, device)| user == target_user || device == target_device)
        {
            return Err(HubError::InvalidInput);
        }
        Ok(ControlRoute {
            membership_epoch: self.membership_epoch,
            sender_device_id: inviter_device,
            recipient_device_id: target_device,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MediaFrameRoute {
    pub call_id: Uuid,
    pub sender_device_id: Uuid,
    pub recipient_device_id: Uuid,
    pub media_mode: MediaMode,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlRoute {
    pub membership_epoch: u64,
    pub sender_device_id: Uuid,
    pub recipient_device_id: Uuid,
}

pub struct ControlPayload {
    pub nonce: [u8; 32],
    pub payload_b64: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipantView {
    pub user_id: Uuid,
    pub device_id: Option<Uuid>,
    pub joined: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubError {
    InvalidInput,
    Capacity,
    NotFound,
    NotParticipant,
    WrongDevice,
    InvalidState,
    /// The account is already inside another call. One account holds one active call
    /// across all of its devices; the caller/callee must leave it first.
    AccountBusy,
}

#[derive(Clone)]
struct Member {
    user_id: Uuid,
    allowed_devices: Vec<Uuid>,
    /// Device that atomically won the answer race; not yet an active member.
    accepted_device: Option<Uuid>,
    joined_device: Option<Uuid>,
    invited: bool,
    invite_expires: Option<Instant>,
    setup_expires: Option<Instant>,
    /// Set while a joined device is inside the bounded reconnect grace.
    rejoin_expires: Option<Instant>,
    /// The joined member who invited this account into the room. The hub uses it
    /// only to ask the read-only contact directory whether that inviter/contact
    /// pair is still accepted; it never persists or exposes it as a call record.
    invited_by: Option<Uuid>,
    /// Opaque per-invitation nonce embedded in a push payload. It names no account and
    /// no call, so a push provider that stores every payload learns nothing; the device
    /// exchanges it for the call id over its own authenticated session.
    ring_nonce: Option<[u8; 16]>,
    /// Set once the seat was handed back to this account's other devices because
    /// the first answerer never completed setup. The hand-off happens at most once
    /// per member, so a flapping account cannot convert one invitation into an
    /// unbounded stream of rings.
    seat_reoffer_used: bool,
}
struct Call {
    id: Uuid,
    caller_user_id: Uuid,
    caller_device_id: Uuid,
    mode: MediaMode,
    epoch: u64,
    relay_nonce: [u8; 32],
    members: HashMap<Uuid, Member>,
    /// Last committed room sender-key tip. `None` means the first candidate
    /// establishes the endpoint-authenticated predecessor tip.
    room_tip: Option<RoomEpochTip>,
    /// Once a room epoch has committed, this call never falls back to the
    /// recipient-bound 1:1 media format, even if the room shrinks to two.
    room_required: bool,
    /// At most one staged room transition at a time. Pending invitations and
    /// candidate preparation never change the active media epoch.
    room_stage: Option<RoomStage>,
    /// Committed sender-key routing plan for the active room epoch. `None`
    /// means the call still uses recipient-bound 1:1 media only.
    room_routes: Option<RoomCommittedRoutes>,
    /// Bounded duplicate-suppression fingerprints for verified control retries.
    replayed_controls: HashSet<(Uuid, Uuid, [u8; 32])>,
    /// Call/epoch-scoped signed nonces prevent payload variants from replaying.
    accepted_control_nonces: HashSet<(u64, Uuid, Uuid, [u8; 32])>,
    /// Directional pre-join handshake progress, scoped to exact device pairs.
    setup_key_shares: HashSet<(Uuid, Uuid)>,
    setup_transcript_signatures: HashMap<(Uuid, Uuid), [u8; 32]>,
    setup_key_confirmations: HashSet<(Uuid, Uuid)>,
    media_replay: HashMap<(u64, Uuid, Uuid, MediaMode), MediaReplayWindow>,
    media_rates: HashMap<Uuid, MediaRate>,
    /// Sender-key room media replay state, keyed by epoch/sender/kind/profile.
    room_media_replay: HashMap<(u64, Uuid, u8, u16), MediaReplayWindow>,
    room_media_rates: HashMap<Uuid, MediaRate>,
    /// Per-sender budget for joined keyframe demands (kind 12). Unlike the other
    /// controls these repeat legitimately, so they need a rate bucket rather than
    /// content deduplication.
    keyframe_rates: HashMap<Uuid, KeyframeRate>,
    created: Instant,
}
/// Bounded, volatile room-epoch staging. The hub records only public candidate
/// metadata, per-pair grant receipts and readiness signatures. It never holds a
/// sender key or plaintext and never signs media.
#[derive(Clone)]
struct RoomCommittedRoutes {
    epoch: u64,
    commitment: [u8; 32],
    routes: Vec<RoomTrackRoute>,
}

struct RoomStage {
    predecessor: RoomEpochTip,
    target_epoch: u64,
    commitment: [u8; 32],
    roster: Vec<RoomMember>,
    routes: Vec<RoomTrackRoute>,
    /// Ordered sender -> recipient key envelopes already relayed for this candidate.
    grants: HashSet<(Uuid, Uuid)>,
    /// Device -> fixed-width readiness signature for this exact commitment.
    ready: HashMap<Uuid, [u8; 64]>,
    expires: Instant,
}

struct QueuedEvent {
    event: CallEvent,
    queued_at: Instant,
    charge_bytes: usize,
}
struct QueuedMediaFrame {
    frame: RoutedMediaFrame,
    queued_at: Instant,
}

/// One signed, recipient-free sender-key room frame queued for a subscriber
/// device after hub fan-out. Replaced by the next media tick; never persisted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomRoutedFrame {
    pub call_id: Uuid,
    pub membership_epoch: u64,
    pub sender_device_id: Uuid,
    pub sender_user_id: Uuid,
    pub media_kind: u8,
    pub codec_profile: u16,
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

struct QueuedRoomMediaFrame {
    frame: RoomRoutedFrame,
    queued_at: Instant,
}
struct KeyframeRate {
    started: Instant,
    count: u32,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum JoinedControlPolicy {
    /// State-like control: an identical signed payload is an idempotent retry.
    SignedContentDedup,
    /// Event-like control: an identical body is a new event, bounded by rate.
    KeyframeDemand,
}
#[derive(Clone, Copy)]
struct MediaReplayWindow {
    highest: Option<u64>,
    bitmap: u64,
}
impl MediaReplayWindow {
    fn classify(self, sequence: u64) -> MediaReplayDecision {
        match self.highest {
            None => MediaReplayDecision::Fresh,
            Some(highest) if sequence > highest => MediaReplayDecision::Fresh,
            Some(highest) => {
                let distance = highest - sequence;
                if distance >= 64 {
                    MediaReplayDecision::TooOld
                } else if self.bitmap & (1_u64 << distance) != 0 {
                    MediaReplayDecision::Duplicate
                } else {
                    MediaReplayDecision::Fresh
                }
            }
        }
    }
    fn commit(&mut self, sequence: u64) {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bitmap = 1;
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.bitmap = if shift >= 64 {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.highest = Some(sequence);
            }
            Some(highest) => self.bitmap |= 1_u64 << (highest - sequence),
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum MediaReplayDecision {
    Fresh,
    Duplicate,
    TooOld,
}
struct MediaRate {
    started: Instant,
    bytes: usize,
    frames: usize,
}
#[derive(Default)]
struct State {
    calls: HashMap<Uuid, Call>,
    events: HashMap<Uuid, VecDeque<QueuedEvent>>,
    queued_events: usize,
    queued_bytes: usize,
    replayed_control_count: usize,
    media_queues: HashMap<Uuid, VecDeque<QueuedMediaFrame>>,
    queued_media_frames: usize,
    queued_media_bytes: usize,
    /// Subscriber device -> bounded sender-key room frames fanned out to it.
    room_media_queues: HashMap<Uuid, VecDeque<QueuedRoomMediaFrame>>,
    queued_room_media_frames: usize,
    queued_room_media_bytes: usize,
    /// device -> registered push endpoint (platform + registration time).
    push_endpoints: HashMap<Uuid, PushEndpoint>,
    /// device -> wake-ups attempted inside the current window.
    ring_windows: HashMap<Uuid, RingWindow>,
    /// device -> (call, invited account, nonce) for every wake-up that was *delivered*.
    ///
    /// A device that was woken has no hub connection, so it never received the `invite`
    /// event queued for it while it was asleep. Redemption therefore has to be able to
    /// answer with the invitation itself, or the phone rings and the app has nothing to
    /// show — the failure that looks like "a call came in and vanished". The entry names
    /// one invitation, is bound to one device, and dies with the invitation.
    delivered_rings: HashMap<Uuid, DeliveredRing>,
}

#[derive(Clone, Copy, Default)]
struct DeliveredRing {
    call_id: Uuid,
    user_id: Uuid,
    nonce: [u8; 16],
}

#[derive(Clone, Copy)]
struct PushEndpoint {
    platform: PushPlatform,
    registered: Instant,
}

#[derive(Clone, Copy)]
struct RingWindow {
    started: Instant,
    pushes: u8,
}

/// A process-local hub. The mutex is never held across I/O and every retained
/// queue/session has a strict limit. Restarting the backend loses all call state.
pub struct CallHub {
    state: Mutex<State>,
    max_calls: usize,
    rejoin_grace: Duration,
}

impl Default for CallHub {
    fn default() -> Self {
        Self::new(512)
    }
}
/// The device of `user_id` that is genuinely inside the room, if any. The caller
/// device is inside the room from the moment the call is created; every other
/// member gets here only after authenticated per-pair setup.
fn joined_device_of(call: &Call, user_id: Uuid) -> Option<Uuid> {
    call.members
        .get(&user_id)
        .and_then(|member| member.joined_device)
}

/// The accepted device of `user_id` that is still inside its setup window and has
/// not joined yet.
fn pending_device_of(call: &Call, user_id: Uuid, now: Instant) -> Option<Uuid> {
    let member = call.members.get(&user_id)?;
    if member.joined_device.is_some() {
        return None;
    }
    let accepted = member.accepted_device?;
    member
        .setup_expires
        .filter(|deadline| now < *deadline)
        .map(|_| accepted)
}

/// The single call an account is actually inside right now, if any.
///
/// An account counts as occupied once it is joined, or once it has claimed a seat
/// and is completing setup. Merely *ringing* is not occupancy, so a second caller
/// can still reach an account that has not answered. This is derived from live member
/// state on every check instead of an index, so it cannot desynchronise: the moment a
/// member is removed — leave, end, decline, cancel, setup expiry, hand-off, reconnect
/// grace expiry, device or account revocation, security teardown — the account is free
/// for every one of its devices again.
/// Whether this physical device is joined or accepted-pending inside any *other* call.
/// A device inside a call cannot meaningfully ring for a second one.
fn device_in_other_call(state: &State, device_id: Uuid, except: Uuid) -> bool {
    state.calls.values().any(|call| {
        call.id != except
            && call.members.values().any(|member| {
                member.joined_device == Some(device_id) || member.accepted_device == Some(device_id)
            })
    })
}

/// Record one wake-up attempt inside the device's bounded window.
fn note_ring_attempt(state: &mut State, device_id: Uuid, now: Instant) {
    let window_ms = Duration::from_millis(serein_core::push_ringing::RING_PUSH_WINDOW_MS);
    if !state.ring_windows.contains_key(&device_id)
        && state.ring_windows.len() >= MAX_RING_HISTORY_DEVICES
    {
        // Evict the stalest window rather than growing without bound.
        if let Some(oldest) = state
            .ring_windows
            .iter()
            .min_by_key(|(_, window)| window.started)
            .map(|(device, _)| *device)
        {
            state.ring_windows.remove(&oldest);
        }
    }
    let window = state.ring_windows.entry(device_id).or_insert(RingWindow {
        started: now,
        pushes: 0,
    });
    if now.saturating_duration_since(window.started) >= window_ms {
        window.started = now;
        window.pushes = 0;
    }
    window.pushes = window.pushes.saturating_add(1);
}

/// A per-invitation nonce that is never all zeros: a zero nonce means the generator
/// failed, and it must never be treated as a valid wake-up capability.
fn nonzero_ring_nonce() -> [u8; 16] {
    let mut nonce = [0_u8; 16];
    while nonce == [0_u8; 16] {
        rand_core::OsRng.fill_bytes(&mut nonce);
    }
    nonce
}

fn account_occupancy(state: &State, user_id: Uuid, except: Option<Uuid>) -> Option<(Uuid, Uuid)> {
    state.calls.values().find_map(|call| {
        if Some(call.id) == except {
            return None;
        }
        let member = call.members.get(&user_id)?;
        let device = member.joined_device.or(member.accepted_device)?;
        Some((call.id, device))
    })
}

/// Resolve which member owns a device that is either joined or accepted-pending.
/// Returns the owner and whether that device is joined.
fn setup_device_owner(call: &Call, device_id: Uuid, now: Instant) -> Option<(Uuid, bool)> {
    for member in call.members.values() {
        if member.joined_device == Some(device_id) {
            return Some((member.user_id, true));
        }
    }
    for member in call.members.values() {
        if member.joined_device.is_none()
            && member.accepted_device == Some(device_id)
            && member.setup_expires.is_some_and(|deadline| now < deadline)
        {
            return Some((member.user_id, false));
        }
    }
    None
}

/// A setup message always runs between exactly one joined device and exactly one
/// accepted-but-not-joined device, in either direction. Returns
/// `(joined_user, joined_device, pending_user, pending_device)` in that fixed
/// order, so the caller of this helper never has to care which side spoke first.
///
/// This is what lets a group be grown from a live call: the late joiner pairs with
/// the caller *and* with every member already inside the room, instead of only
/// with the original caller.
fn resolve_setup_pair(
    call: &Call,
    sender_user_id: Uuid,
    sender_device_id: Uuid,
    recipient_user_id: Uuid,
    recipient_device_id: Uuid,
    now: Instant,
) -> Option<(Uuid, Uuid, Uuid, Uuid)> {
    if sender_user_id == recipient_user_id {
        return None;
    }
    let sender_joined = joined_device_of(call, sender_user_id) == Some(sender_device_id);
    let sender_pending = pending_device_of(call, sender_user_id, now) == Some(sender_device_id);
    let recipient_joined = joined_device_of(call, recipient_user_id) == Some(recipient_device_id);
    let recipient_pending =
        pending_device_of(call, recipient_user_id, now) == Some(recipient_device_id);
    match (
        sender_joined,
        sender_pending,
        recipient_joined,
        recipient_pending,
    ) {
        (true, _, _, true) => Some((
            sender_user_id,
            sender_device_id,
            recipient_user_id,
            recipient_device_id,
        )),
        (_, true, true, _) => Some((
            recipient_user_id,
            recipient_device_id,
            sender_user_id,
            sender_device_id,
        )),
        _ => None,
    }
}

impl CallHub {
    pub fn new(max_calls: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_calls,
            rejoin_grace: REJOIN_PENDING_TTL,
        }
    }

    /// Same hub with an explicit reconnect grace. Only tests need this; the
    /// product value is [`REJOIN_PENDING_TTL`].
    pub fn with_rejoin_grace(max_calls: usize, rejoin_grace: Duration) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_calls,
            rejoin_grace,
        }
    }

    pub fn create(
        &self,
        caller_user_id: Uuid,
        caller_device_id: Uuid,
        targets: Vec<(Uuid, Vec<Uuid>)>,
        mode: MediaMode,
    ) -> Result<Uuid, HubError> {
        let id = Uuid::new_v4();
        self.create_with_id(id, caller_user_id, caller_device_id, targets, mode)?;
        Ok(id)
    }

    /// Create a volatile call with a client-proposed, cryptographically random
    /// call ID that is already bound into the caller's signed QUIC request.
    pub fn create_with_id(
        &self,
        id: Uuid,
        caller_user_id: Uuid,
        caller_device_id: Uuid,
        targets: Vec<(Uuid, Vec<Uuid>)>,
        mode: MediaMode,
    ) -> Result<(), HubError> {
        if id.is_nil()
            || caller_user_id.is_nil()
            || caller_device_id.is_nil()
            || targets.is_empty()
            || targets.len() >= MAX_CALL_PARTICIPANTS
        {
            return Err(HubError::InvalidInput);
        }
        let mut seen = HashSet::new();
        let mut seen_devices = HashSet::from([caller_device_id]);
        for (user, devices) in &targets {
            if user.is_nil()
                || *user == caller_user_id
                || !seen.insert(*user)
                || devices.is_empty()
                || devices.len() > 32
                || devices.iter().any(Uuid::is_nil)
            {
                return Err(HubError::InvalidInput);
            }
            if devices.iter().any(|device| !seen_devices.insert(*device)) {
                return Err(HubError::InvalidInput);
            }
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        if state.calls.len() >= self.max_calls
            || state
                .calls
                .values()
                .filter(|call| call.members.contains_key(&caller_user_id))
                .count()
                >= MAX_ACTIVE_CALLS_PER_USER
        {
            return Err(HubError::Capacity);
        }
        for (_, devices) in &targets {
            for device in devices {
                let pending = state
                    .calls
                    .values()
                    .filter(|call| {
                        call.members
                            .values()
                            .any(|member| member.invited && member.allowed_devices.contains(device))
                    })
                    .count();
                if pending >= MAX_PENDING_CALLS_PER_DEVICE {
                    return Err(HubError::Capacity);
                }
            }
        }
        if state.calls.contains_key(&id) {
            return Err(HubError::InvalidInput);
        }
        // One active call per account across all of that account's devices. The
        // refusal is pushed back to the caller as a CallRefused event naming the busy
        // account, because a dispatch error alone would leave the caller's UI waiting
        // for a call the hub never created.
        if let Some(busy_account) = account_occupancy(&state, caller_user_id, None)
            .map(|_| caller_user_id)
            .or_else(|| {
                targets
                    .iter()
                    .map(|(user, _)| *user)
                    .find(|user| account_occupancy(&state, *user, None).is_some())
            })
        {
            let mut nonce = [0_u8; 32];
            while nonce == [0; 32] {
                rand_core::OsRng.fill_bytes(&mut nonce);
            }
            let event = CallEvent {
                kind: EventKind::CallRefused,
                call_id: id,
                caller_user_id,
                caller_device_id,
                media_mode: mode,
                membership_epoch: 1,
                relay_nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
                participants: vec![ParticipantView {
                    user_id: caller_user_id,
                    device_id: Some(caller_device_id),
                    joined: true,
                }],
                sender_user_id: Some(busy_account),
                sender_device_id: None,
                control_payload_b64: None,
            };
            enqueue(&mut state, caller_device_id, event)?;
            return Err(HubError::AccountBusy);
        }
        let mut members = HashMap::new();
        members.insert(
            caller_user_id,
            Member {
                user_id: caller_user_id,
                allowed_devices: vec![caller_device_id],
                accepted_device: Some(caller_device_id),
                joined_device: Some(caller_device_id),
                invited: false,
                ring_nonce: None,
                invite_expires: None,
                setup_expires: None,
                rejoin_expires: None,
                invited_by: None,
                seat_reoffer_used: false,
            },
        );
        for (user_id, devices) in targets {
            members.insert(
                user_id,
                Member {
                    user_id,
                    allowed_devices: devices,
                    accepted_device: None,
                    joined_device: None,
                    invited: true,
                    ring_nonce: Some(nonzero_ring_nonce()),
                    invite_expires: Some(now + INVITATION_TTL),
                    setup_expires: None,
                    rejoin_expires: None,
                    invited_by: Some(caller_user_id),
                    seat_reoffer_used: false,
                },
            );
        }
        let mut relay_nonce = [0_u8; 32];
        while relay_nonce == [0; 32] {
            rand_core::OsRng.fill_bytes(&mut relay_nonce);
        }
        let call = Call {
            id,
            caller_user_id,
            caller_device_id,
            mode,
            epoch: 1,
            relay_nonce,
            members,
            room_tip: None,
            room_required: false,
            room_stage: None,
            room_routes: None,
            replayed_controls: HashSet::new(),
            accepted_control_nonces: HashSet::new(),
            setup_key_shares: HashSet::new(),
            setup_transcript_signatures: HashMap::new(),
            setup_key_confirmations: HashSet::new(),
            media_replay: HashMap::new(),
            media_rates: HashMap::new(),
            room_media_replay: HashMap::new(),
            room_media_rates: HashMap::new(),
            keyframe_rates: HashMap::new(),
            created: now,
        };
        let invite_event = make_event(&call, EventKind::Invite);
        let caller_event = make_event(&call, EventKind::Calling);
        let invite_devices = call
            .members
            .values()
            .filter(|member| member.invited)
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        let mut event_devices = invite_devices.clone();
        event_devices.push(caller_device_id);
        ensure_event_capacity(&state, &event_devices)?;
        for device in invite_devices {
            enqueue(&mut state, device, invite_event.clone())?;
        }
        enqueue(&mut state, caller_device_id, caller_event)?;
        state.calls.insert(id, call);
        Ok(())
    }

    // ---------------------------------------------------------------- push ringing

    /// Register (or refresh) the OS push endpoint for one device.
    ///
    /// The token itself never enters this process: the caller keeps it and hands the hub
    /// only the platform, which is all the ringing decision needs. That way a database
    /// dump, a core dump or a log line cannot leak a credential that wakes somebody's
    /// phone.
    pub fn register_push_endpoint(
        &self,
        device_id: Uuid,
        platform: PushPlatform,
    ) -> Result<(), HubError> {
        if device_id.is_nil() {
            return Err(HubError::InvalidInput);
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        if !state.push_endpoints.contains_key(&device_id)
            && state.push_endpoints.len() >= MAX_PUSH_ENDPOINTS
        {
            return Err(HubError::Capacity);
        }
        state.push_endpoints.insert(
            device_id,
            PushEndpoint {
                platform,
                registered: now,
            },
        );
        Ok(())
    }

    /// Forget a device's push endpoint (user turned notifications off, or signed out).
    pub fn clear_push_endpoint(&self, device_id: Uuid) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        state.push_endpoints.remove(&device_id);
        state.ring_windows.remove(&device_id);
        state.delivered_rings.remove(&device_id);
        Ok(())
    }

    /// How one device is registered, if at all. Used by the status surface; never
    /// returns a token because the hub never holds one.
    pub fn push_endpoint_platform(&self, device_id: Uuid) -> Option<PushPlatform> {
        let now = Instant::now();
        let mut state = self.state.lock().ok()?;
        expire(&mut state, now);
        state
            .push_endpoints
            .get(&device_id)
            .map(|endpoint| endpoint.platform)
    }

    /// Classify every invited device of a call and record an attempt for the ones that
    /// will be woken.
    ///
    /// Delivery itself is not done here: the hub holds no socket, no provider client and
    /// no credentials. It decides, and the caller delivers exactly what was decided.
    /// `Push` entries consume one slot of the device's ring window, because an attempt is
    /// an attempt even when the provider rejects it — otherwise a broken transport would
    /// retry forever.
    pub fn begin_ringing(&self, call_id: Uuid) -> Result<Vec<RingPlanEntry>, HubError> {
        self.begin_ringing_for(call_id, None)
    }

    /// Classify only the pending invitation of one invited account. A live-call
    /// AddMember control must not re-ring another invitee that is still pending.
    pub fn begin_ringing_for(
        &self,
        call_id: Uuid,
        only_user_id: Option<Uuid>,
    ) -> Result<Vec<RingPlanEntry>, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        if !state.calls.contains_key(&call_id) {
            return Err(HubError::NotFound);
        }

        // Gather every fact first, so nothing is decided while a mutable borrow is held.
        let mut candidates = Vec::new();
        {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            for member in call.members.values().filter(|member| {
                member.invited && only_user_id.is_none_or(|user_id| user_id == member.user_id)
            }) {
                let invite_pending = member.invite_expires.is_some_and(|deadline| now < deadline);
                let account_busy =
                    account_occupancy(&state, member.user_id, Some(call_id)).is_some();
                for device in &member.allowed_devices {
                    let endpoint = state
                        .push_endpoints
                        .get(device)
                        .filter(|endpoint| {
                            now.saturating_duration_since(endpoint.registered) < PUSH_ENDPOINT_TTL
                        })
                        .copied();
                    let pushes_in_window = state
                        .ring_windows
                        .get(device)
                        .filter(|window| {
                            now.saturating_duration_since(window.started)
                                < Duration::from_millis(
                                    serein_core::push_ringing::RING_PUSH_WINDOW_MS,
                                )
                        })
                        .map_or(0, |window| window.pushes);
                    let facts = RingFacts {
                        invite_pending,
                        device_holds_seat: member.accepted_device == Some(*device)
                            || member.joined_device == Some(*device),
                        account_busy_elsewhere: account_busy,
                        device_in_other_call: device_in_other_call(&state, *device, call_id),
                        push_endpoint_registered: endpoint.is_some(),
                        wake_support: endpoint.map_or(WakeSupport::None, |endpoint| {
                            endpoint.platform.wake_support()
                        }),
                        pushes_in_window,
                    };
                    candidates.push((
                        *device,
                        member.user_id,
                        endpoint.map(|endpoint| endpoint.platform),
                        member.ring_nonce,
                        facts,
                    ));
                }
            }
        }
        candidates.sort_by_key(|(device, _, _, _, _)| *device);

        let mut plan = Vec::with_capacity(candidates.len());
        for (device_id, user_id, platform, nonce, facts) in candidates {
            let decision = ring_decision(&facts);
            let mut nonce_b64 = None;
            if decision.is_push() {
                if let Some(nonce) = nonce {
                    note_ring_attempt(&mut state, device_id, now);
                    nonce_b64 = Some(URL_SAFE_NO_PAD.encode(nonce));
                    // Recorded at decision time for a push the shared rules approved. If the
                    // provider then rejects it, nothing is lost: the device never claims and
                    // the entry expires with the invitation it names.
                    state.delivered_rings.insert(
                        device_id,
                        DeliveredRing {
                            call_id,
                            user_id,
                            nonce,
                        },
                    );
                }
            }
            plan.push(RingPlanEntry {
                device_id,
                user_id,
                platform,
                decision,
                nonce_b64,
            });
        }
        Ok(plan)
    }

    /// Snapshot the invitation in the same critical section as nonce and account
    /// validation. A concurrent answer/cancel can never produce a claim with just
    /// a stale call ID. A retry may read the same still-pending invitation; it does
    /// not acquire the seat, which requires a signed QUIC/MOQT answer.
    pub fn claim_ring_event(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        nonce: &[u8; 16],
    ) -> Result<CallEvent, HubError> {
        if user_id.is_nil() || device_id.is_nil() || *nonce == [0; 16] {
            return Err(HubError::InvalidInput);
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let planned = state
            .delivered_rings
            .get(&device_id)
            .filter(|ring| ring.user_id == user_id && &ring.nonce == nonce)
            .ok_or(HubError::NotFound)?;
        let call = state
            .calls
            .get(&planned.call_id)
            .ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotFound)?;
        if !member.invited
            || !member.allowed_devices.contains(&device_id)
            || member.invite_expires.is_none_or(|deadline| now >= deadline)
            || member.ring_nonce.as_ref() != Some(nonce)
        {
            return Err(HubError::NotFound);
        }
        Ok(make_event(call, EventKind::Invite))
    }

    /// Exchange the opaque nonce from a push payload for the call that is ringing.
    ///
    /// This is the only thing a push can do. The device must already be authenticated as
    /// itself, the invitation must still be pending, and the nonce must belong to *that*
    /// device's invitation in *that* account — so a payload intercepted from the wire, or
    /// replayed by a different device, resolves to nothing.
    ///
    /// Two sources, in this order: the live invitation (a device that is connected), then the
    /// record written when a wake-up was delivered (a device that was asleep and has no queue).
    /// A repeated claim by the *same* rightful device resolves again rather than failing: a
    /// dropped response must not cost a ringing call, and the nonce is worthless to anyone else.
    pub fn claim_ring(&self, device_id: Uuid, nonce: &[u8; 16]) -> Result<Uuid, HubError> {
        if device_id.is_nil() || *nonce == [0_u8; 16] {
            return Err(HubError::InvalidInput);
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        for call in state.calls.values() {
            for member in call.members.values() {
                if member.invited
                    && member.invite_expires.is_some_and(|deadline| now < deadline)
                    && member.allowed_devices.contains(&device_id)
                    && member.ring_nonce.as_ref() == Some(nonce)
                {
                    return Ok(call.id);
                }
            }
        }
        // A woken device has no hub connection, so the loop above cannot see it. The delivered
        // record can, and it is consulted *after* the live path so a connected device's nonce
        // always wins. Both paths require the same invitation facts, so a record that outlived
        // its invitation resolves to nothing instead of to a stale call.
        if let Some(ring) = state.delivered_rings.get(&device_id).copied() {
            if ring.nonce == *nonce {
                if let Some(call) = state.calls.get(&ring.call_id) {
                    if let Some(member) = call.members.get(&ring.user_id) {
                        if member.invited
                            && member.invite_expires.is_some_and(|deadline| now < deadline)
                            && member.allowed_devices.contains(&device_id)
                        {
                            return Ok(ring.call_id);
                        }
                    }
                }
            }
        }
        Err(HubError::NotFound)
    }

    /// The invitation a woken device is entitled to see, for the claim response.
    ///
    /// Returns the same event the hub queues for a connected device, so every client has one
    /// shape to parse and the answering path is identical whether the phone was awake or
    /// asleep. `None` means the call, the membership or the invitation is gone.
    pub fn claimable_invitation(&self, device_id: Uuid, call_id: Uuid) -> Option<CallEvent> {
        let now = Instant::now();
        let mut state = self.state.lock().ok()?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id)?;
        let member = call
            .members
            .values()
            .find(|member| member.allowed_devices.contains(&device_id))?;
        if !member.invited || member.invite_expires.is_none_or(|deadline| now >= deadline) {
            return None;
        }
        Some(make_event(call, EventKind::Invite))
    }

    /// Drop the delivered-ring record once its nonce has been redeemed, so the map cannot
    /// grow per device for the life of the process.
    pub fn forget_delivered_ring(&self, device_id: Uuid, call_id: Uuid) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        matches!(
            state.delivered_rings.remove(&device_id),
            Some(ring) if ring.call_id == call_id
        )
    }

    pub fn accept(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> Result<(), HubError> {
        self.accept_with_intent(call_id, user_id, device_id, false)
    }

    /// The mode a call currently carries. Used by the dispatcher to negotiate the
    /// answering device's accept intent against what was actually offered.
    pub fn call_media_mode(&self, call_id: Uuid) -> Result<MediaMode, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        state
            .calls
            .get(&call_id)
            .map(|call| call.mode)
            .ok_or(HubError::NotFound)
    }

    /// Answer a call, stating whether this device can carry video.
    ///
    /// `audio_only` is the answerer's honest capability, not a preference: when a video
    /// call is answered audio-only the call itself becomes an audio call before any
    /// event is built, so both endpoints see the downgrade in `media_mode` instead of a
    /// "video" label over an audio stream.
    pub fn accept_with_intent(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
        audio_only: bool,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let eligible = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let invitee = eligible
            .members
            .get(&user_id)
            .ok_or(HubError::NotParticipant)?;
        if !invitee.allowed_devices.contains(&device_id) {
            return Err(HubError::WrongDevice);
        }
        // One active call per account. Answering here means this account (on any of
        // its devices) is inside another call, which is refused before any state moves.
        if let Some((busy_call, _)) = account_occupancy(&state, user_id, Some(call_id)) {
            let _ = busy_call;
            return Err(HubError::AccountBusy);
        }
        // One seat per account. A retry from the device that already holds the seat
        // is idempotent (the answer may have been re-sent over a lossy path); a
        // second device of the same account is a rival claimant and is refused
        // without disturbing the seat that already won.
        if let Some(held_by) = invitee.accepted_device {
            return if held_by == device_id
                && invitee.setup_expires.is_some_and(|deadline| now < deadline)
            {
                Ok(())
            } else {
                Err(HubError::InvalidState)
            };
        }
        if !invitee.invited {
            return Err(HubError::InvalidState);
        }
        // Video unless the answering device stated it has no video path. This is set
        // before any event is built so the downgrade is visible on both sides. In an
        // established group, a late audio-only answerer must not downgrade the video
        // path already in use by the other joined members.
        let downgrade_mode = if audio_only {
            if eligible.mode != MediaMode::Video {
                return Err(HubError::InvalidInput);
            }
            eligible
                .members
                .values()
                .filter(|member| member.joined_device.is_some())
                .count()
                < 2
        } else {
            false
        };
        let event_devices = eligible
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &event_devices)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        if downgrade_mode {
            call.mode = MediaMode::Audio;
        }
        let member = call
            .members
            .get_mut(&user_id)
            .ok_or(HubError::NotParticipant)?;
        member.invited = false;
        // The invitation deadline is deliberately kept: it bounds how long the seat
        // may be handed back to this account's other devices if this answerer never
        // completes authenticated setup.
        member.accepted_device = Some(device_id);
        member.setup_expires = Some(now + SETUP_TTL);
        let losing_devices = member
            .allowed_devices
            .iter()
            .copied()
            .filter(|other| *other != device_id)
            .collect::<Vec<_>>();
        // Claiming the invite is not authenticated setup and does not make this
        // device an active media member. The epoch advances only on setup completion.
        let event = make_event(call, EventKind::ParticipantConnecting);
        let mut seat_event = make_event(call, EventKind::SeatTaken);
        seat_event.sender_user_id = Some(user_id);
        seat_event.sender_device_id = Some(device_id);
        for device in event_devices.into_iter().collect::<HashSet<_>>() {
            // The account's other devices are told the seat is gone instead of being
            // told a peer is connecting, so they can never mistake this for their own
            // progression into the call.
            if losing_devices.contains(&device) {
                continue;
            }
            enqueue(&mut state, device, event.clone())?;
        }
        for device in losing_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, seat_event.clone())?;
        }
        // This account is now busy in this call, so every other pending invitation it
        // still holds is withdrawn. Without this the account would keep ringing calls
        // it can no longer answer, and their callers would wait out the full invite.
        withdraw_pending_invitations(&mut state, user_id, call_id)?;
        Ok(())
    }

    /// Invite one authorized accepted contact into an already-live call. The
    /// invitation does not become a joined seat and does not advance the media
    /// epoch. The dispatcher has already verified the inviter's signed control,
    /// the exact recipient device and the accepted inviter/contact relationship.
    /// Kept off the production wire until group media clients are complete.
    #[cfg(test)]
    pub fn invite_to_active_call(
        &self,
        call_id: Uuid,
        inviter_user_id: Uuid,
        inviter_device_id: Uuid,
        target_user_id: Uuid,
        target_devices: Vec<Uuid>,
    ) -> Result<(), HubError> {
        self.invite_to_active_call_from_device(
            call_id,
            inviter_user_id,
            inviter_device_id,
            target_user_id,
            target_devices,
            Uuid::nil(),
        )
    }

    /// Production invitation entry point. `addressed_device` is the exact target
    /// device named by the inviter's signed AddMember envelope; it must be in the
    /// hub-resolved eligible device list. Every eligible device is still rung, and
    /// the first authenticated answer claims the single account seat atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn invite_to_active_call_from_device(
        &self,
        call_id: Uuid,
        inviter_user_id: Uuid,
        inviter_device_id: Uuid,
        target_user_id: Uuid,
        target_devices: Vec<Uuid>,
        addressed_device: Uuid,
    ) -> Result<(), HubError> {
        let unique_targets: HashSet<Uuid> = target_devices.iter().copied().collect();
        if target_user_id.is_nil()
            || target_devices.is_empty()
            || target_devices.len() > 32
            || unique_targets.len() != target_devices.len()
            || target_devices.iter().any(Uuid::is_nil)
            || (!addressed_device.is_nil() && !target_devices.contains(&addressed_device))
        {
            return Err(HubError::InvalidInput);
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let inviter = call
            .members
            .get(&inviter_user_id)
            .ok_or(HubError::NotParticipant)?;
        // Only a device that is actually inside the room may grow it.
        if inviter.joined_device != Some(inviter_device_id) {
            return Err(HubError::WrongDevice);
        }
        if target_user_id == inviter_user_id || call.members.contains_key(&target_user_id) {
            return Err(HubError::InvalidInput);
        }
        // An account that is already inside another call cannot join this one, so the
        // invite is refused here rather than delivered as a ring nobody can answer.
        if account_occupancy(&state, target_user_id, Some(call_id)).is_some() {
            return Err(HubError::AccountBusy);
        }
        if call.members.len() >= MAX_CALL_PARTICIPANTS {
            return Err(HubError::Capacity);
        }
        // One device may hold only one seat in a room, and duplicate contacts are
        // never added twice.
        let seated = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<HashSet<_>>();
        if target_devices.iter().any(|device| seated.contains(device)) {
            return Err(HubError::InvalidInput);
        }
        for device in &target_devices {
            let pending = state
                .calls
                .values()
                .filter(|call| {
                    call.members
                        .values()
                        .any(|member| member.invited && member.allowed_devices.contains(device))
                })
                .count();
            if pending >= MAX_PENDING_CALLS_PER_DEVICE {
                return Err(HubError::Capacity);
            }
        }
        let mut event_devices = target_devices.clone();
        event_devices.extend(seated.iter().copied());
        ensure_event_capacity(&state, &event_devices)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.members.insert(
            target_user_id,
            Member {
                user_id: target_user_id,
                allowed_devices: target_devices.clone(),
                accepted_device: None,
                joined_device: None,
                invited: true,
                ring_nonce: Some(nonzero_ring_nonce()),
                invite_expires: Some(now + INVITATION_TTL),
                setup_expires: None,
                rejoin_expires: None,
                invited_by: Some(inviter_user_id),
                seat_reoffer_used: false,
            },
        );
        let mut invite_event = make_event(call, EventKind::Invite);
        // A live-call invitation identifies the member that actually invited this
        // contact. Existing 1:1 invites use the room creator as that member.
        invite_event.sender_user_id = Some(inviter_user_id);
        invite_event.sender_device_id = Some(inviter_device_id);
        let mut room_event = make_event(call, EventKind::ParticipantInvited);
        room_event.sender_user_id = Some(inviter_user_id);
        let room_devices = call
            .members
            .values()
            .filter(|member| member.joined_device.is_some())
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<HashSet<_>>();
        for device in target_devices {
            enqueue(&mut state, device, invite_event.clone())?;
        }
        for device in room_devices {
            enqueue(&mut state, device, room_event.clone())?;
        }
        Ok(())
    }

    /// A joined device's transport dropped. The seat is kept warm inside the
    /// bounded reconnect grace and every other member is told to show
    /// `Reconnecting… / user is offline and waiting`. Nothing else changes: no
    /// epoch advance, no media retransmission, and the room survives even if this
    /// member never returns.
    pub fn note_device_disconnected(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if member.joined_device != Some(device_id) {
            return Err(HubError::WrongDevice);
        }
        // Only the other members need to know; the subject device knows itself.
        let peers = call
            .members
            .values()
            .filter(|peer| peer.user_id != user_id && peer.joined_device.is_some())
            .flat_map(|peer| peer.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &peers)?;
        let grace = self.rejoin_grace;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let member = call
            .members
            .get_mut(&user_id)
            .ok_or(HubError::NotParticipant)?;
        member.rejoin_expires = Some(now + grace);
        let mut event = make_event(call, EventKind::ParticipantReconnecting);
        event.sender_user_id = Some(user_id);
        for device in peers {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
    }

    /// The reconnecting device proved its session again inside the grace.
    pub fn note_device_reconnected(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if member.joined_device != Some(device_id) || member.rejoin_expires.is_none() {
            return Err(HubError::InvalidState);
        }
        let peers = call
            .members
            .values()
            .filter(|peer| peer.user_id != user_id)
            .flat_map(|peer| peer.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &peers)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let member = call
            .members
            .get_mut(&user_id)
            .ok_or(HubError::NotParticipant)?;
        member.rejoin_expires = None;
        let mut event = make_event(call, EventKind::ParticipantReconnected);
        event.sender_user_id = Some(user_id);
        for device in peers {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
    }

    /// Start the bounded reconnect grace for a device whose transport dropped.
    /// A device holds at most one seat and the dispatcher does not track which
    /// room that was, so every live call is scanned. Returns the number of rooms
    /// that actually reacted; a device that was not inside any room is a no-op.
    pub fn note_device_disconnected_everywhere(&self, user_id: Uuid, device_id: Uuid) -> usize {
        self.device_calls(user_id, device_id)
            .into_iter()
            .filter(|call_id| {
                self.note_device_disconnected(*call_id, user_id, device_id)
                    .is_ok()
            })
            .count()
    }

    /// Clear the reconnect grace after the same device authenticated again on a
    /// new transport. Returns the number of rooms that heard about it.
    pub fn note_device_reconnected_everywhere(&self, user_id: Uuid, device_id: Uuid) -> usize {
        self.device_calls(user_id, device_id)
            .into_iter()
            .filter(|call_id| {
                self.note_device_reconnected(*call_id, user_id, device_id)
                    .is_ok()
            })
            .count()
    }

    /// Every live call in which this exact device holds the seat.
    fn device_calls(&self, user_id: Uuid, device_id: Uuid) -> Vec<Uuid> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        expire(&mut state, Instant::now());
        state
            .calls
            .values()
            .filter(|call| {
                call.members
                    .get(&user_id)
                    .is_some_and(|member| member.joined_device == Some(device_id))
            })
            .map(|call| call.id)
            .collect()
    }

    /// Active volatile call IDs for continuous server-side authorization rechecks.
    pub fn active_call_ids(&self) -> Vec<Uuid> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        expire(&mut state, Instant::now());
        state.calls.keys().copied().collect()
    }

    /// True only while `(user_id, device_id)` is currently authorized on `call_id`
    /// (caller device or an invited/accepted/joined member's allowed device).
    pub fn is_active_call_device(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        expire(&mut state, Instant::now());
        state
            .calls
            .get(&call_id)
            .and_then(|call| call.members.get(&user_id))
            .is_some_and(|member| {
                member.joined_device == Some(device_id)
                    || member.accepted_device == Some(device_id)
                    || member.allowed_devices.contains(&device_id)
            })
    }

    /// Allowed device IDs for `target_user_id` inside active `call_id`, if present.
    pub fn call_member_allowed_devices(
        &self,
        call_id: Uuid,
        target_user_id: Uuid,
    ) -> Option<Vec<Uuid>> {
        let mut state = self.state.lock().ok()?;
        expire(&mut state, Instant::now());
        let member = state.calls.get(&call_id)?.members.get(&target_user_id)?;
        Some(member.allowed_devices.iter().copied().collect())
    }

    /// Deliberate room teardown after a security violation that cannot be
    /// contained — for example a joined device replaying another device's
    /// identity, a member device that no longer matches its signed session,
    /// or a contact pair that was removed/blocked during a live call.
    /// The room is removed, every member is told it ended for security reasons,
    /// and the returned device IDs are the ones the transport layer must close.
    /// Nothing is written anywhere: the next call starts in a fresh room with
    /// freshly generated endpoint keys.
    pub fn end_for_security_violation(&self, call_id: Uuid) -> Result<Vec<Uuid>, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let devices = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        let event = make_event(call, EventKind::SecurityEnded);
        remove_call(&mut state, call_id);
        for device in &devices {
            // Teardown must release state even if a bounded queue is full.
            let _ = enqueue(&mut state, *device, event.clone());
        }
        Ok(devices)
    }

    /// Complete the membership transition only after the QUIC/MOQT session has
    /// authenticated the endpoint and verified both endpoint key confirmations.
    /// This hub method is deliberately not exposed through HTTP or a client API.
    pub fn complete_authenticated_setup(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), HubError> {
        if self.try_complete_authenticated_setup(call_id, user_id, device_id)? {
            Ok(())
        } else {
            Err(HubError::InvalidState)
        }
    }

    /// Join a member only when its pairwise setup is complete with **every** device
    /// that is already inside the room. Returns `Ok(false)` while the member is
    /// still waiting for one of those pairs — normal for a group member that sets
    /// up against several peers in sequence — and `Ok(true)` when this call made
    /// the membership transition. Calling it for a device that already joined is a
    /// no-op, so the transport layer can safely attempt both endpoints of a pair.
    pub fn try_complete_authenticated_setup(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<bool, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let eligible = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        if eligible.room_required {
            // A committed sender-key room admits members only through a staged
            // room epoch; legacy pairwise setup must not drift the epoch/roster.
            return Err(HubError::InvalidState);
        }
        let member = eligible
            .members
            .get(&user_id)
            .ok_or(HubError::NotParticipant)?;
        if member.joined_device == Some(device_id) {
            return Ok(false);
        }
        if member.accepted_device != Some(device_id) {
            return Err(if member.accepted_device.is_some() {
                HubError::WrongDevice
            } else {
                HubError::InvalidState
            });
        }
        if member.setup_expires.is_none_or(|deadline| now >= deadline) {
            return Err(HubError::InvalidState);
        }
        let accepted_device = member.accepted_device.ok_or(HubError::InvalidState)?;
        // Every device already inside the room is a required peer: the caller
        // device plus the joined device of every other member. A group member is
        // only "in" once each of those pairs completed both shares, an identical
        // transcript signature and both key confirmations. The hub still never
        // sees a media key — only public shares, signatures and confirmations.
        let peers = eligible
            .members
            .values()
            .filter(|peer| peer.user_id != user_id)
            .filter_map(|peer| peer.joined_device)
            .collect::<Vec<_>>();
        if peers.is_empty() {
            return Err(HubError::InvalidState);
        }
        let pairs_ready = peers.iter().all(|peer| {
            let forward = (*peer, accepted_device);
            let backward = (accepted_device, *peer);
            let shares = eligible.setup_key_shares.contains(&forward)
                && eligible.setup_key_shares.contains(&backward);
            let signatures = eligible.setup_transcript_signatures.contains_key(&forward)
                && eligible.setup_transcript_signatures.contains_key(&backward)
                && eligible.setup_transcript_signatures.get(&forward)
                    == eligible.setup_transcript_signatures.get(&backward);
            let confirmations = eligible.setup_key_confirmations.contains(&forward)
                && eligible.setup_key_confirmations.contains(&backward);
            shares && signatures && confirmations
        });
        if !pairs_ready {
            return Ok(false);
        }
        let event_devices = eligible
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &event_devices)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let member = call
            .members
            .get_mut(&user_id)
            .ok_or(HubError::NotParticipant)?;
        member.joined_device = Some(device_id);
        member.setup_expires = None;
        call.epoch = call.epoch.checked_add(1).ok_or(HubError::Capacity)?;
        // This legacy pairwise setup admitted the member outside a staged room
        // epoch, so any committed sender-key tip no longer describes the roster.
        call.room_tip = None;
        call.room_stage = None;
        call.room_routes = None;
        call.media_replay.clear();
        call.media_rates.clear();
        call.room_media_replay.clear();
        call.room_media_rates.clear();
        call.keyframe_rates.clear();
        let event = make_event(call, EventKind::ParticipantJoined);
        for device in event_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(true)
    }

    /// Deliver a non-fatal refusal notice to the inviting device when an
    /// active-call AddMember target is already occupied in another call.
    pub fn notify_call_refused(
        &self,
        call_id: Uuid,
        recipient_device_id: Uuid,
        target_user_id: Uuid,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        expire(&mut state, Instant::now());
        let Some(call) = state.calls.get(&call_id) else {
            return;
        };
        let mut refused = make_event(call, EventKind::CallRefused);
        refused.sender_user_id = Some(target_user_id);
        let _ = enqueue(&mut state, recipient_device_id, refused);
    }

    /// Abort setup from the device that won the answer race. A failure belongs
    /// to that invitee and must not tear down an already active group call.
    pub fn cancel_setup(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if member.accepted_device != Some(device_id) || member.setup_expires.is_none() {
            return Err(if member.accepted_device.is_some() {
                HubError::WrongDevice
            } else {
                HubError::InvalidState
            });
        }
        let all_devices = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &all_devices)?;
        let (event, should_end) = {
            let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
            // This device never joined: its failed setup must not invalidate active tracks
            // or committed room routes. Clear a pending stage only if this account was in it.
            call.members.remove(&user_id);
            if call.room_stage.as_ref().is_some_and(|stage| {
                stage
                    .roster
                    .iter()
                    .any(|member| member.account == *user_id.as_bytes())
            }) {
                call.room_stage = None;
            }
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            let mut event = make_event(call, EventKind::SetupFailed);
            event.sender_user_id = Some(user_id);
            event.sender_device_id = Some(device_id);
            (event, should_end)
        };
        if should_end {
            remove_call(&mut state, call_id);
        }
        for device in all_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
    }

    pub fn decline(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if !member.invited {
            return Err(HubError::InvalidState);
        }
        if !member.allowed_devices.contains(&device_id) {
            return Err(HubError::WrongDevice);
        }
        let all_devices = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &all_devices)?;
        let (event, no_other_activity) = {
            let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
            // Declining changes the invitation roster, not joined media membership.
            call.members.remove(&user_id);
            call.room_stage = None;
            let mut event = make_event(call, EventKind::Declined);
            event.sender_user_id = Some(user_id);
            event.sender_device_id = Some(device_id);
            let no_other_activity = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            (event, no_other_activity)
        };
        if no_other_activity {
            remove_call(&mut state, call_id);
        }
        for device in all_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
    }

    pub fn leave(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if member.joined_device != Some(device_id) {
            return Err(HubError::WrongDevice);
        }
        let all_devices = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<Vec<_>>();
        ensure_event_capacity(&state, &all_devices)?;
        let (event, should_end) = {
            let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
            call.members.remove(&user_id);
            call.room_stage = None;
            call.room_routes = None;
            call.room_tip = None;
            call.epoch = call.epoch.checked_add(1).ok_or(HubError::Capacity)?;
            call.media_replay.clear();
            call.media_rates.clear();
            call.room_media_replay.clear();
            call.room_media_rates.clear();
            call.keyframe_rates.clear();
            // The original caller is an ordinary member on leave. A third party may
            // still keep talking after the caller departs; an explicit end is separate.
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            let mut event = make_event(
                call,
                if should_end {
                    EventKind::Ended
                } else {
                    EventKind::ParticipantLeft
                },
            );
            event.sender_user_id = Some(user_id);
            event.sender_device_id = Some(device_id);
            (event, should_end)
        };
        if should_end {
            remove_call(&mut state, call_id);
        }
        for device in all_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
    }

    pub fn end(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if member.joined_device != Some(device_id) {
            return Err(HubError::WrongDevice);
        }
        if call.caller_user_id != user_id || call.caller_device_id != device_id {
            return Err(HubError::InvalidState);
        }
        end_call(&mut state, call_id, EventKind::Ended)
    }

    /// Snapshot a pending invite route before verifying a signed answer/decline.
    /// The route binds the exact invited device to the original caller device;
    /// the subsequent CallHub transition still atomically checks the claim.
    pub fn invitation_route(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<ControlRoute, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let invitee = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if !invitee.invited {
            return Err(HubError::InvalidState);
        }
        if !invitee.allowed_devices.contains(&device_id) {
            return Err(HubError::WrongDevice);
        }
        // A late invitee answers the member who actually invited it into the room,
        // not necessarily the original caller. The original caller is still used
        // for initial 1:1 invitations because their `invited_by` is the caller.
        let inviter_user_id = invitee.invited_by.unwrap_or(call.caller_user_id);
        let inviter_device_id = if inviter_user_id == call.caller_user_id {
            call.caller_device_id
        } else {
            call.members
                .get(&inviter_user_id)
                .and_then(|inviter| inviter.joined_device)
                .ok_or(HubError::InvalidState)?
        };
        Ok(ControlRoute {
            membership_epoch: call.epoch,
            sender_device_id: device_id,
            recipient_device_id: inviter_device_id,
        })
    }

    /// Resolve the two-party, pre-join route for the exact device that won an
    /// invite. Group setup intentionally fails closed until a group handshake
    /// and epoch-rekey protocol is implemented.
    /// Resolve the route for a setup-stage (pre-join) message. A setup pair is one
    /// joined device and one accepted-but-not-joined device, in either direction;
    /// in a group the joined device can be the caller or any member that already
    /// completed its own setup, so a late joiner can pair with the whole room.
    pub fn prejoin_control_route(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
    ) -> Result<(Uuid, ControlRoute), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        if !call.members.contains_key(&sender_user_id) {
            return Err(HubError::NotParticipant);
        }
        let (recipient_user_id, _) =
            setup_device_owner(call, recipient_device_id, now).ok_or(HubError::WrongDevice)?;
        resolve_setup_pair(
            call,
            sender_user_id,
            sender_device_id,
            recipient_user_id,
            recipient_device_id,
            now,
        )
        .ok_or(HubError::WrongDevice)?;
        Ok((
            recipient_user_id,
            ControlRoute {
                membership_epoch: call.epoch,
                sender_device_id,
                recipient_device_id,
            },
        ))
    }

    /// Relay signed key shares and confirmations while the accepted endpoint is
    /// still Connecting. Returns true only when both exact devices have sent a
    /// confirmation after both directional shares were accepted by this hub.
    /// The endpoint protocol must verify transcript signatures and both key
    /// layers before it emits a confirmation; the hub never sees a media key.
    pub fn relay_verified_prejoin_control(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        recipient_user_id: Uuid,
        route: ControlRoute,
        kind: CallControlKind,
        payload: ControlPayload,
    ) -> Result<bool, HubError> {
        let ControlPayload { nonce, payload_b64 } = payload;
        if !matches!(
            kind,
            CallControlKind::KeyShare | CallControlKind::KeyConfirmation
        ) {
            return Err(HubError::InvalidInput);
        }
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if decoded.is_empty()
            || decoded.len() > MAX_CALL_CONTROL_BYTES
            || URL_SAFE_NO_PAD.encode(&decoded) != payload_b64
            || nonce == [0; 32]
        {
            return Err(HubError::InvalidInput);
        }
        let envelope = SignedCallControl::decode(&decoded).map_err(|_| HubError::InvalidInput)?;
        if envelope.kind() != kind
            || envelope.call_id() != call_id.as_bytes()
            || envelope.membership_epoch() != route.membership_epoch
            || envelope.sender_device_id() != route.sender_device_id.as_bytes()
            || envelope.recipient_device_id() != route.recipient_device_id.as_bytes()
            || envelope.nonce() != &nonce
        {
            return Err(HubError::InvalidInput);
        }
        let (_phase, setup_body) =
            decode_call_setup_body(kind, envelope.body()).map_err(|_| HubError::InvalidInput)?;
        let payload_digest: [u8; 32] = Sha256::digest(&decoded).into();
        let replay_key = (sender_user_id, recipient_user_id, payload_digest);
        let nonce_key = (
            route.membership_epoch,
            route.sender_device_id,
            route.recipient_device_id,
            nonce,
        );
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        if call.epoch != route.membership_epoch {
            return Err(HubError::InvalidState);
        }
        // Exactly one joined device and one accepted-pending device, in either
        // direction. The joined side may be the caller or a member that is already
        // inside the room, which is how a late joiner sets up with every peer.
        let (_, joined_device, _, accepted) = resolve_setup_pair(
            call,
            sender_user_id,
            route.sender_device_id,
            recipient_user_id,
            route.recipient_device_id,
            now,
        )
        .ok_or(HubError::WrongDevice)?;
        if call.replayed_controls.contains(&replay_key) {
            if call.room_stage.is_some() || call.room_required {
                return Ok(false);
            }
            return Ok(call
                .setup_key_confirmations
                .contains(&(joined_device, accepted))
                && call
                    .setup_key_confirmations
                    .contains(&(accepted, joined_device)));
        }
        if call.accepted_control_nonces.contains(&nonce_key) {
            return Err(HubError::InvalidInput);
        }
        if call.replayed_controls.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || call.accepted_control_nonces.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || state.replayed_control_count >= MAX_TOTAL_REPLAYED_CONTROLS
        {
            return Err(HubError::Capacity);
        }
        let direction = (route.sender_device_id, route.recipient_device_id);
        match &setup_body {
            CallSetupBody::PublicShares { .. } | CallSetupBody::VideoPublicShares { .. } => {
                if call.setup_key_shares.contains(&direction) {
                    return Err(HubError::InvalidState);
                }
            }
            CallSetupBody::TranscriptSignature {
                transcript_hash, ..
            } => {
                let other_hash = call
                    .setup_transcript_signatures
                    .get(&(route.recipient_device_id, route.sender_device_id));
                if other_hash.is_some_and(|expected| expected != transcript_hash)
                    || !call.setup_key_shares.contains(&(joined_device, accepted))
                    || !call.setup_key_shares.contains(&(accepted, joined_device))
                    || call.setup_transcript_signatures.contains_key(&direction)
                {
                    return Err(HubError::InvalidState);
                }
            }
            // A reconnect proof is never a setup-stage message: the kind gate at
            // the top of this function already rejected it, and this arm keeps that
            // invariant explicit if the gate is ever relaxed.
            CallSetupBody::RejoinProof { .. } => return Err(HubError::InvalidInput),
            // Neither is a media-readiness declaration or proof: readiness is only
            // meaningful between two devices that are already joined.
            CallSetupBody::MediaReadinessDeclare { .. }
            | CallSetupBody::MediaReadinessProof { .. }
            | CallSetupBody::KeyframeRequest { .. } => return Err(HubError::InvalidInput),
            CallSetupBody::KeyConfirmation(_) => {
                if !call
                    .setup_transcript_signatures
                    .contains_key(&(joined_device, accepted))
                    || !call
                        .setup_transcript_signatures
                        .contains_key(&(accepted, joined_device))
                    || call
                        .setup_transcript_signatures
                        .get(&(joined_device, accepted))
                        != call
                            .setup_transcript_signatures
                            .get(&(accepted, joined_device))
                    || call.setup_key_confirmations.contains(&direction)
                {
                    return Err(HubError::InvalidState);
                }
            }
        }
        let mut event = make_event(call, EventKind::Control);
        event.sender_user_id = Some(sender_user_id);
        event.sender_device_id = Some(route.sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(&state, &[route.recipient_device_id])?;
        enqueue(&mut state, route.recipient_device_id, event)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.replayed_controls.insert(replay_key);
        call.accepted_control_nonces.insert(nonce_key);
        match setup_body {
            CallSetupBody::PublicShares { .. } | CallSetupBody::VideoPublicShares { .. } => {
                call.setup_key_shares.insert(direction);
            }
            CallSetupBody::TranscriptSignature {
                transcript_hash, ..
            } => {
                call.setup_transcript_signatures
                    .insert(direction, transcript_hash);
            }
            CallSetupBody::KeyConfirmation(_) => {
                call.setup_key_confirmations.insert(direction);
            }
            CallSetupBody::RejoinProof { .. } => return Err(HubError::InvalidInput),
            // Readiness and video keyframe demands are relayed as joined-only
            // control, never as setup material: the hub records no video state.
            CallSetupBody::MediaReadinessDeclare { .. }
            | CallSetupBody::MediaReadinessProof { .. }
            | CallSetupBody::KeyframeRequest { .. } => return Err(HubError::InvalidInput),
        }
        state.replayed_control_count += 1;
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        if call.room_stage.is_some() || call.room_required {
            // Staged/committed sender-key rooms admit members only through
            // `commit_room_stage`; never trigger legacy pairwise promotion.
            return Ok(false);
        }
        Ok(call
            .setup_key_confirmations
            .contains(&(joined_device, accepted))
            && call
                .setup_key_confirmations
                .contains(&(accepted, joined_device)))
    }

    /// Route an authenticated caller end/cancel action to a specifically
    /// authorized invitee device, including before that invite has been answered.
    /// This separate route deliberately does not relax `control_route`, which is
    /// used for setup/key relay and requires both endpoints to have joined.
    pub fn caller_end_route(
        &self,
        call_id: Uuid,
        caller_user_id: Uuid,
        caller_device_id: Uuid,
        invitee_user_id: Uuid,
        invitee_device_id: Uuid,
    ) -> Result<ControlRoute, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let caller = call
            .members
            .get(&caller_user_id)
            .ok_or(HubError::NotParticipant)?;
        let invitee = call
            .members
            .get(&invitee_user_id)
            .ok_or(HubError::NotParticipant)?;
        if call.caller_user_id != caller_user_id
            || call.caller_device_id != caller_device_id
            || caller.joined_device != Some(caller_device_id)
        {
            return Err(HubError::WrongDevice);
        }
        let invitee_device_is_current = invitee.allowed_devices.contains(&invitee_device_id)
            && (invitee.invited
                || invitee.accepted_device == Some(invitee_device_id)
                || invitee.joined_device == Some(invitee_device_id));
        if !invitee_device_is_current {
            return Err(HubError::WrongDevice);
        }
        Ok(ControlRoute {
            membership_epoch: call.epoch,
            sender_device_id: caller_device_id,
            recipient_device_id: invitee_device_id,
        })
    }

    /// Snapshot exact route context before signature verification. The caller
    /// must pass this snapshot back to `relay_verified_control`, which checks it
    /// atomically against current membership to reject races with joins/leaves.
    pub fn control_route(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
    ) -> Result<ControlRoute, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        if sender.joined_device != Some(sender_device_id) {
            return Err(HubError::WrongDevice);
        }
        if sender_user_id == recipient_user_id {
            return Err(HubError::InvalidInput);
        }
        let recipient_device_id = recipient.joined_device.ok_or(HubError::InvalidState)?;
        Ok(ControlRoute {
            membership_epoch: call.epoch,
            sender_device_id,
            recipient_device_id,
        })
    }

    /// Route only after the API has decoded the canonical signed envelope,
    /// verified its registered device key, and matched its call/epoch/device
    /// context to `route`. The final membership comparison and nonce insertion
    /// happen under the hub lock, closing the verification-to-enqueue race.
    pub fn relay_verified_control(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        recipient_user_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        self.relay_joined_control(
            call_id,
            sender_user_id,
            recipient_user_id,
            route,
            ControlPayload { nonce, payload_b64 },
            JoinedControlPolicy::SignedContentDedup,
        )
    }

    /// Relay one joined video keyframe demand (kind 12).
    ///
    /// This exists because a keyframe demand is an *event*: the identical two-byte body
    /// ("profile 1, reason 2") is the correct thing to send every time the receiver loses
    /// its reference frames. The generic joined relay deduplicates by signed content, which
    /// is right for state-like controls (a repeated readiness declaration says nothing new)
    /// and wrong here — it would silently swallow the second and every later demand, so a
    /// call that recovered from one decode failure could never recover from a second.
    ///
    /// What is enforced instead:
    ///
    /// * the envelope really is kind 12 and its body really is the canonical demand;
    /// * the same signed envelope cannot be replayed (single-use nonce per epoch/route);
    /// * one sender device gets `MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND` demands a second.
    ///
    /// The demand carries no media, no key and no identifier beyond the signed envelope's
    /// own routing fields, and the hub still learns nothing about the video stream.
    pub fn relay_verified_keyframe_request(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        recipient_user_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        let envelope = SignedCallControl::decode(&decoded).map_err(|_| HubError::InvalidInput)?;
        if envelope.kind() != CallControlKind::KeyframeRequest {
            return Err(HubError::InvalidInput);
        }
        decode_call_setup_body(CallControlKind::KeyframeRequest, envelope.body())
            .map_err(|_| HubError::InvalidInput)?;
        self.relay_joined_control(
            call_id,
            sender_user_id,
            recipient_user_id,
            route,
            ControlPayload { nonce, payload_b64 },
            JoinedControlPolicy::KeyframeDemand,
        )
    }

    fn relay_joined_control(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        recipient_user_id: Uuid,
        route: ControlRoute,
        payload: ControlPayload,
        policy: JoinedControlPolicy,
    ) -> Result<(), HubError> {
        let ControlPayload { nonce, payload_b64 } = payload;
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if decoded.is_empty()
            || decoded.len() > MAX_CALL_CONTROL_BYTES
            || URL_SAFE_NO_PAD.encode(&decoded) != payload_b64
            || nonce == [0; 32]
        {
            return Err(HubError::InvalidInput);
        }
        let payload_digest: [u8; 32] = Sha256::digest(&decoded).into();
        let replay_key = (sender_user_id, recipient_user_id, payload_digest);
        let nonce_key = (
            route.membership_epoch,
            route.sender_device_id,
            route.recipient_device_id,
            nonce,
        );
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        if sender.joined_device != Some(route.sender_device_id)
            || recipient.joined_device != Some(route.recipient_device_id)
            || call.epoch != route.membership_epoch
        {
            return Err(HubError::InvalidState);
        }
        // A repeat of state-like control is an idempotent no-op. A keyframe demand is
        // never treated that way: see `relay_verified_keyframe_request`.
        if policy == JoinedControlPolicy::SignedContentDedup
            && call.replayed_controls.contains(&replay_key)
        {
            return Ok(());
        }
        if call.accepted_control_nonces.contains(&nonce_key) {
            return Err(HubError::InvalidInput);
        }
        if call.replayed_controls.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || call.accepted_control_nonces.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || state.replayed_control_count >= MAX_TOTAL_REPLAYED_CONTROLS
        {
            return Err(HubError::Capacity);
        }
        if policy == JoinedControlPolicy::KeyframeDemand {
            let rate = state
                .calls
                .get(&call_id)
                .and_then(|call| call.keyframe_rates.get(&route.sender_device_id))
                .filter(|rate| {
                    now.saturating_duration_since(rate.started) < Duration::from_secs(1)
                });
            if rate.is_some_and(|rate| rate.count >= MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND) {
                return Err(HubError::Capacity);
            }
        }
        let mut event = make_event(call, EventKind::Control);
        event.sender_user_id = Some(sender_user_id);
        event.sender_device_id = Some(route.sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(&state, &[route.recipient_device_id])?;
        enqueue(&mut state, route.recipient_device_id, event)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let inserted_replay = match policy {
            JoinedControlPolicy::SignedContentDedup => call.replayed_controls.insert(replay_key),
            JoinedControlPolicy::KeyframeDemand => {
                let rate =
                    call.keyframe_rates
                        .entry(route.sender_device_id)
                        .or_insert(KeyframeRate {
                            started: now,
                            count: 0,
                        });
                if now.saturating_duration_since(rate.started) >= Duration::from_secs(1) {
                    rate.started = now;
                    rate.count = 0;
                }
                rate.count = rate.count.saturating_add(1);
                false
            }
        };
        call.accepted_control_nonces.insert(nonce_key);
        if inserted_replay {
            state.replayed_control_count += 1;
        }
        Ok(())
    }

    /// Relay a canonical endpoint reconnect proof between the two joined devices of
    /// an established call.
    ///
    /// The hub never sees a media key: it re-decodes the signed envelope, proves the
    /// body really is a rejoin proof (type tag `0x52`, non-zero attempt nonce, non-zero
    /// tag), requires both exact devices to be currently joined under the current
    /// membership epoch, and then relays it opaquely like any other joined-call
    /// control. Proof tags are single-use per (epoch, sender, recipient, envelope
    /// nonce); duplicates are idempotent, conflicting nonces are rejected.
    pub fn relay_verified_rejoin_proof(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        recipient_user_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if URL_SAFE_NO_PAD.encode(&decoded) != payload_b64 {
            return Err(HubError::InvalidInput);
        }
        let envelope = SignedCallControl::decode(&decoded).map_err(|_| HubError::InvalidInput)?;
        // Bind the signed context to the route inside the hub lock path as well as
        // in the API layer, so a proof signed for another call, epoch, device pair,
        // or envelope nonce can never be relayed.
        if envelope.kind() != CallControlKind::RejoinProof
            || envelope.call_id() != call_id.as_bytes()
            || envelope.membership_epoch() != route.membership_epoch
            || envelope.sender_device_id() != route.sender_device_id.as_bytes()
            || envelope.recipient_device_id() != route.recipient_device_id.as_bytes()
            || envelope.nonce() != &nonce
        {
            return Err(HubError::InvalidInput);
        }
        match decode_call_setup_body(CallControlKind::RejoinProof, envelope.body())
            .map_err(|_| HubError::InvalidInput)?
        {
            (
                _,
                CallSetupBody::RejoinProof {
                    nonce: proof_nonce, ..
                },
            ) => {
                if proof_nonce == [0; 32] {
                    return Err(HubError::InvalidInput);
                }
            }
            _ => return Err(HubError::InvalidInput),
        }
        self.relay_verified_control(
            call_id,
            sender_user_id,
            recipient_user_id,
            route,
            nonce,
            payload_b64,
        )
    }

    /// Enqueue one canonical SCMF frame for an exact active participant device.
    /// The frame is already encrypted in both endpoint-only application layers;
    /// the hub verifies only its public routing header and never opens ciphertext.
    /// Duplicate retries are idempotently dropped. Return `true` only when queued.
    pub fn relay_media_frame(&self, frame: RoutedMediaFrame) -> Result<bool, HubError> {
        let RoutedMediaFrame {
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            media_mode,
            sequence,
            ref ciphertext,
        } = frame;
        if call_id.is_nil()
            || sender_device_id.is_nil()
            || recipient_device_id.is_nil()
            || sender_device_id == recipient_device_id
            || !valid_media_wire_frame(
                ciphertext,
                call_id,
                sender_device_id,
                recipient_device_id,
                media_mode,
                sequence,
            )
        {
            return Err(HubError::InvalidInput);
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let sender = call
            .members
            .values()
            .find(|member| member.joined_device == Some(sender_device_id))
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .values()
            .find(|member| member.joined_device == Some(recipient_device_id))
            .ok_or(HubError::NotParticipant)?;
        if sender.user_id == recipient.user_id {
            return Err(HubError::InvalidInput);
        }
        if call.epoch != membership_epoch
            || call.mode == MediaMode::Audio && media_mode == MediaMode::Video
            || call.room_required
        {
            return Err(HubError::InvalidState);
        }
        let replay_key = (
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            media_mode,
        );
        if let Some(window) = call.media_replay.get(&replay_key) {
            match window.classify(sequence) {
                MediaReplayDecision::Duplicate => return Ok(false),
                MediaReplayDecision::TooOld => return Err(HubError::InvalidInput),
                MediaReplayDecision::Fresh => {}
            }
        }
        let rate = call.media_rates.get(&sender_device_id);
        let (used_bytes, used_frames) = rate
            .filter(|rate| now.saturating_duration_since(rate.started) < Duration::from_secs(1))
            .map_or((0, 0), |rate| (rate.bytes, rate.frames));
        if used_bytes.saturating_add(ciphertext.len()) > MAX_MEDIA_BYTES_PER_SENDER_SECOND
            || used_frames >= MAX_MEDIA_FRAMES_PER_SENDER_SECOND
        {
            return Err(HubError::Capacity);
        }
        let queue = state.media_queues.get(&recipient_device_id);
        let recipient_bytes = queue.map_or(0, |items| {
            items.iter().map(|item| item.frame.ciphertext.len()).sum()
        });
        // Media is deadline-bound and lossy. If the transient forwarding queue is
        // full, drop this newest frame instead of turning congestion into reliable
        // backpressure or retaining stale media for later delivery. Do not commit
        // its replay sequence/rate charge so a fresh retry can be accepted later.
        if queue.is_none() && state.media_queues.len() >= MAX_EVENT_QUEUE_DEVICES
            || queue.is_some_and(|items| items.len() >= MAX_MEDIA_FRAMES_PER_DEVICE)
            || recipient_bytes.saturating_add(ciphertext.len()) > MAX_MEDIA_QUEUE_BYTES_PER_DEVICE
            || state.queued_media_frames >= MAX_TOTAL_MEDIA_QUEUE_FRAMES
            || state.queued_media_bytes.saturating_add(ciphertext.len())
                > MAX_TOTAL_MEDIA_QUEUE_BYTES
        {
            return Ok(false);
        }
        let frame_bytes = ciphertext.len();
        state
            .media_queues
            .entry(recipient_device_id)
            .or_default()
            .push_back(QueuedMediaFrame {
                frame,
                queued_at: now,
            });
        state.queued_media_frames += 1;
        state.queued_media_bytes += frame_bytes;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.media_replay
            .entry(replay_key)
            .or_insert(MediaReplayWindow {
                highest: None,
                bitmap: 0,
            })
            .commit(sequence);
        let rate = call
            .media_rates
            .entry(sender_device_id)
            .or_insert(MediaRate {
                started: now,
                bytes: 0,
                frames: 0,
            });
        if now.saturating_duration_since(rate.started) >= Duration::from_secs(1) {
            rate.started = now;
            rate.bytes = 0;
            rate.frames = 0;
        }
        rate.bytes += frame_bytes;
        rate.frames += 1;
        Ok(true)
    }

    /// Drain up to the bounded per-device frame count. A frame is returned only
    /// if its call epoch and exact sender/recipient membership are still current.
    pub fn poll_media_frames(
        &self,
        device_id: Uuid,
        limit: usize,
    ) -> Result<Vec<RoutedMediaFrame>, HubError> {
        if device_id.is_nil() || limit == 0 {
            return Ok(Vec::new());
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let (drained, is_empty) = match state.media_queues.get_mut(&device_id) {
            Some(queue) => {
                let count = queue.len().min(limit.min(MAX_MEDIA_FRAMES_PER_DEVICE));
                (queue.drain(..count).collect::<Vec<_>>(), queue.is_empty())
            }
            None => return Ok(Vec::new()),
        };
        let drained_count = drained.len();
        let mut delivered = Vec::new();
        let mut removed_bytes = 0usize;
        for item in drained {
            removed_bytes = removed_bytes.saturating_add(item.frame.ciphertext.len());
            let valid = state.calls.get(&item.frame.call_id).is_some_and(|call| {
                call.epoch == item.frame.membership_epoch
                    && call
                        .members
                        .values()
                        .any(|member| member.joined_device == Some(item.frame.sender_device_id))
                    && call
                        .members
                        .values()
                        .any(|member| member.joined_device == Some(item.frame.recipient_device_id))
                    && item.frame.recipient_device_id == device_id
            });
            if valid {
                delivered.push(item.frame);
            }
        }
        state.queued_media_frames = state.queued_media_frames.saturating_sub(drained_count);
        state.queued_media_bytes = state.queued_media_bytes.saturating_sub(removed_bytes);
        if is_empty {
            state.media_queues.remove(&device_id);
        }
        Ok(delivered)
    }

    /// Fan out one signed, recipient-free sender-key room frame to every
    /// authorized subscriber device of the exact committed route. The frame is
    /// opaque to the hub: only its public signed room header is validated.
    /// Returns `true` when at least one subscriber queue accepted it.
    pub fn relay_room_media_frame(&self, frame: RoomRoutedFrame) -> Result<bool, HubError> {
        let call_id = frame.call_id;
        let membership_epoch = frame.membership_epoch;
        let sender_device_id = frame.sender_device_id;
        let sender_user_id = frame.sender_user_id;
        let media_kind = frame.media_kind;
        let codec_profile = frame.codec_profile;
        let sequence = frame.sequence;
        let ciphertext_len = frame.ciphertext.len();
        if call_id.is_nil()
            || sender_device_id.is_nil()
            || sender_user_id.is_nil()
            || ciphertext_len == 0
            || ciphertext_len > MAX_CALL_MEDIA_FRAME_BYTES
        {
            return Err(HubError::InvalidInput);
        }
        let (header, header_sequence) =
            serein_core::call_room_media::parse_room_frame_header(&frame.ciphertext)
                .map_err(|_| HubError::InvalidInput)?;
        if header.call_id != *call_id.as_bytes()
            || header.membership_epoch != membership_epoch
            || header.sender_device_id != *sender_device_id.as_bytes()
            || header.media_kind != media_kind
            || header.codec_profile != codec_profile
            || header_sequence != sequence
        {
            return Err(HubError::InvalidInput);
        }
        let media_mode = if media_kind == 1 {
            MediaMode::Audio
        } else {
            MediaMode::Video
        };
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let replay_key = (
            membership_epoch,
            sender_device_id,
            media_kind,
            codec_profile,
        );
        let recipients: Vec<Uuid> = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let sender = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            if sender.joined_device != Some(sender_device_id) {
                return Err(HubError::WrongDevice);
            }
            if call.epoch != membership_epoch
                || call.mode == MediaMode::Audio && media_mode == MediaMode::Video
            {
                return Err(HubError::InvalidState);
            }
            let routes = call
                .room_routes
                .as_ref()
                .filter(|routes| routes.epoch == membership_epoch)
                .ok_or(HubError::InvalidState)?;
            if routes.commitment != header.roster_digest {
                return Err(HubError::InvalidState);
            }
            let route = routes
                .routes
                .iter()
                .find(|route| {
                    route.sender == header.sender_device_id
                        && route.kind == media_kind
                        && route.profile == codec_profile
                })
                .ok_or(HubError::InvalidInput)?;
            let joined_devices: HashSet<Uuid> = call
                .members
                .values()
                .filter_map(|member| member.joined_device)
                .collect();
            if let Some(window) = call.room_media_replay.get(&replay_key) {
                match window.classify(sequence) {
                    MediaReplayDecision::Duplicate => return Ok(false),
                    MediaReplayDecision::TooOld => return Err(HubError::InvalidInput),
                    MediaReplayDecision::Fresh => {}
                }
            }
            let rate = call.room_media_rates.get(&sender_device_id);
            let (used_bytes, used_frames) = rate
                .filter(|rate| now.saturating_duration_since(rate.started) < Duration::from_secs(1))
                .map_or((0, 0), |rate| (rate.bytes, rate.frames));
            if used_bytes.saturating_add(ciphertext_len) > MAX_MEDIA_BYTES_PER_SENDER_SECOND
                || used_frames >= MAX_MEDIA_FRAMES_PER_SENDER_SECOND
            {
                return Err(HubError::Capacity);
            }
            route
                .recipients
                .iter()
                .map(|bytes| Uuid::from_bytes(*bytes))
                .filter(|device| joined_devices.contains(device) && *device != sender_device_id)
                .collect()
        };
        let frame_bytes = ciphertext_len;
        let mut queued_any = false;
        for recipient_device_id in recipients {
            let queue = state.room_media_queues.get(&recipient_device_id);
            let recipient_bytes = queue.map_or(0, |items| {
                items.iter().map(|item| item.frame.ciphertext.len()).sum()
            });
            if queue.is_none() && state.room_media_queues.len() >= MAX_EVENT_QUEUE_DEVICES
                || queue.is_some_and(|items| items.len() >= MAX_MEDIA_FRAMES_PER_DEVICE)
                || recipient_bytes.saturating_add(frame_bytes) > MAX_MEDIA_QUEUE_BYTES_PER_DEVICE
                || state.queued_room_media_frames >= MAX_TOTAL_MEDIA_QUEUE_FRAMES
                || state.queued_room_media_bytes.saturating_add(frame_bytes)
                    > MAX_TOTAL_MEDIA_QUEUE_BYTES
            {
                continue;
            }
            state
                .room_media_queues
                .entry(recipient_device_id)
                .or_default()
                .push_back(QueuedRoomMediaFrame {
                    frame: frame.clone(),
                    queued_at: now,
                });
            state.queued_room_media_frames += 1;
            state.queued_room_media_bytes += frame_bytes;
            queued_any = true;
        }
        if !queued_any {
            return Ok(false);
        }
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.room_media_replay
            .entry(replay_key)
            .or_insert(MediaReplayWindow {
                highest: None,
                bitmap: 0,
            })
            .commit(sequence);
        let rate = call
            .room_media_rates
            .entry(sender_device_id)
            .or_insert(MediaRate {
                started: now,
                bytes: 0,
                frames: 0,
            });
        if now.saturating_duration_since(rate.started) >= Duration::from_secs(1) {
            rate.started = now;
            rate.bytes = 0;
            rate.frames = 0;
        }
        rate.bytes += frame_bytes;
        rate.frames += 1;
        Ok(true)
    }

    /// Drain bounded sender-key room frames queued for one subscriber device.
    /// A frame is returned only while its call, epoch, sender and authorized
    /// room route are still current.
    pub fn poll_room_media_frames(
        &self,
        device_id: Uuid,
        limit: usize,
    ) -> Result<Vec<RoomRoutedFrame>, HubError> {
        if device_id.is_nil() || limit == 0 {
            return Ok(Vec::new());
        }
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let (drained, is_empty) = match state.room_media_queues.get_mut(&device_id) {
            Some(queue) => {
                let count = queue.len().min(limit.min(MAX_MEDIA_FRAMES_PER_DEVICE));
                (queue.drain(..count).collect::<Vec<_>>(), queue.is_empty())
            }
            None => return Ok(Vec::new()),
        };
        let drained_count = drained.len();
        let mut delivered = Vec::new();
        let mut removed_bytes = 0usize;
        for item in drained {
            removed_bytes = removed_bytes.saturating_add(item.frame.ciphertext.len());
            let valid = state.calls.get(&item.frame.call_id).is_some_and(|call| {
                if call.epoch != item.frame.membership_epoch {
                    return false;
                }
                let sender_joined = call
                    .members
                    .values()
                    .any(|member| member.joined_device == Some(item.frame.sender_device_id));
                let recipient_joined = call
                    .members
                    .values()
                    .any(|member| member.joined_device == Some(device_id));
                let route_valid = call.room_routes.as_ref().is_some_and(|routes| {
                    routes.epoch == item.frame.membership_epoch
                        && routes.routes.iter().any(|route| {
                            route.sender == *item.frame.sender_device_id.as_bytes()
                                && route.kind == item.frame.media_kind
                                && route.profile == item.frame.codec_profile
                                && route
                                    .recipients
                                    .iter()
                                    .any(|recipient| recipient == device_id.as_bytes())
                        })
                });
                sender_joined && recipient_joined && route_valid
            });
            if valid {
                delivered.push(item.frame);
            }
        }
        state.queued_room_media_frames =
            state.queued_room_media_frames.saturating_sub(drained_count);
        state.queued_room_media_bytes = state.queued_room_media_bytes.saturating_sub(removed_bytes);
        if is_empty {
            state.room_media_queues.remove(&device_id);
        }
        Ok(delivered)
    }

    /// Authorize a sender-scoped room track for publish or subscribe against
    /// the committed route plan and current joined membership.
    #[allow(clippy::too_many_arguments)]
    pub fn room_track_authorized(
        &self,
        call_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
        track_call: [u8; 16],
        track_epoch: u64,
        track_sender: [u8; 16],
        media_kind: u8,
        codec_profile: u16,
        publish: bool,
    ) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        if call.epoch != track_epoch || *call_id.as_bytes() != track_call {
            return Err(HubError::InvalidState);
        }
        let routes = call
            .room_routes
            .as_ref()
            .filter(|routes| routes.epoch == track_epoch)
            .ok_or(HubError::InvalidState)?;
        let requester = call.members.get(&user_id).ok_or(HubError::NotParticipant)?;
        if requester.joined_device != Some(device_id) {
            return Err(HubError::WrongDevice);
        }
        let sender_joined = call
            .members
            .values()
            .any(|member| member.joined_device == Some(Uuid::from_bytes(track_sender)));
        if !sender_joined {
            return Err(HubError::WrongDevice);
        }
        let route = routes
            .routes
            .iter()
            .find(|route| {
                route.sender == track_sender
                    && route.kind == media_kind
                    && route.profile == codec_profile
            })
            .ok_or(HubError::InvalidInput)?;
        if publish {
            if Uuid::from_bytes(track_sender) != device_id {
                return Err(HubError::WrongDevice);
            }
            return Ok(());
        }
        if !route
            .recipients
            .iter()
            .any(|recipient| recipient == device_id.as_bytes())
        {
            return Err(HubError::WrongDevice);
        }
        Ok(())
    }

    /// Legacy opaque relay is retained only by its isolated hub unit tests; the
    /// production API must use the verified method above.
    #[cfg(test)]
    pub fn relay_control(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        payload_b64: String,
    ) -> Result<(), HubError> {
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if decoded.is_empty()
            || decoded.len() > MAX_CALL_CONTROL_BYTES
            || URL_SAFE_NO_PAD.encode(&decoded) != payload_b64
        {
            return Err(HubError::InvalidInput);
        }
        let digest: [u8; 32] = Sha256::digest(&decoded).into();
        let replay_key = (sender_user_id, recipient_user_id, digest);
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        if sender.joined_device != Some(sender_device_id) {
            return Err(HubError::WrongDevice);
        }
        let recipient_device_id = recipient.joined_device.ok_or(HubError::InvalidState)?;
        if sender_user_id == recipient_user_id {
            return Err(HubError::InvalidInput);
        }
        if call.replayed_controls.contains(&replay_key) {
            return Ok(());
        }
        if call.replayed_controls.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || state.replayed_control_count >= MAX_TOTAL_REPLAYED_CONTROLS
        {
            return Err(HubError::Capacity);
        }
        let mut event = make_event(call, EventKind::Control);
        event.sender_user_id = Some(sender_user_id);
        event.sender_device_id = Some(sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(&state, &[recipient_device_id])?;
        enqueue(&mut state, recipient_device_id, event)?;
        state
            .calls
            .get_mut(&call_id)
            .ok_or(HubError::NotFound)?
            .replayed_controls
            .insert(replay_key);
        state.replayed_control_count += 1;
        Ok(())
    }

    pub fn poll(&self, device_id: Uuid) -> Result<Vec<CallEvent>, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let (drained, is_empty, charge_bytes) = match state.events.get_mut(&device_id) {
            Some(events) => {
                let count = events.len().min(MAX_EVENTS_PER_DEVICE);
                let queued = events.drain(..count).collect::<Vec<_>>();
                let drained = queued
                    .iter()
                    .map(|item| item.event.clone())
                    .collect::<Vec<_>>();
                let charge_bytes = queued.iter().map(|item| item.charge_bytes).sum::<usize>();
                (drained, events.is_empty(), charge_bytes)
            }
            None => return Ok(Vec::new()),
        };
        state.queued_events = state.queued_events.saturating_sub(drained.len());
        state.queued_bytes = state.queued_bytes.saturating_sub(charge_bytes);
        if is_empty {
            state.events.remove(&device_id);
        }
        Ok(drained)
    }

    pub fn reap_expired(&self) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        Ok(())
    }

    pub fn revoke_device(&self, device_id: Uuid) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let calls = state
            .calls
            .values()
            .filter(|call| {
                call.caller_device_id == device_id
                    || call
                        .members
                        .values()
                        .any(|member| member.allowed_devices.contains(&device_id))
            })
            .map(|call| call.id)
            .collect::<Vec<_>>();
        // A revoked device must not keep a live wake-up credential.
        state.push_endpoints.remove(&device_id);
        state.ring_windows.remove(&device_id);
        state.delivered_rings.remove(&device_id);
        for call_id in calls {
            if state
                .calls
                .get(&call_id)
                .is_some_and(|call| call.caller_device_id == device_id)
            {
                force_end_call(&mut state, call_id, EventKind::Ended, device_id);
                continue;
            }
            let user = state.calls.get(&call_id).and_then(|call| {
                call.members
                    .values()
                    .find(|member| member.allowed_devices.contains(&device_id))
                    .map(|member| member.user_id)
            });
            if let Some(user_id) = user {
                force_remove_member(&mut state, call_id, user_id, Some(device_id));
            }
        }
        Ok(())
    }

    /// End any group containing both sides of a contact/block relationship that
    /// has just been revoked. Until group rekey is integrated, ending the whole
    /// volatile session is safer than leaving a stale membership epoch alive.
    pub fn revoke_relationship(
        &self,
        first_user_id: Uuid,
        second_user_id: Uuid,
    ) -> Result<(), HubError> {
        if first_user_id.is_nil() || second_user_id.is_nil() || first_user_id == second_user_id {
            return Err(HubError::InvalidInput);
        }
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let calls = state
            .calls
            .values()
            .filter(|call| {
                call.members.contains_key(&first_user_id)
                    && call.members.contains_key(&second_user_id)
            })
            .map(|call| call.id)
            .collect::<Vec<_>>();
        for call_id in calls {
            force_end_call(&mut state, call_id, EventKind::Ended, Uuid::nil());
        }
        Ok(())
    }

    pub fn revoke_user(&self, user_id: Uuid) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let calls = state
            .calls
            .values()
            .filter(|call| call.members.contains_key(&user_id))
            .map(|call| call.id)
            .collect::<Vec<_>>();
        for call_id in calls {
            if state
                .calls
                .get(&call_id)
                .is_some_and(|call| call.caller_user_id == user_id)
            {
                force_end_call(&mut state, call_id, EventKind::Ended, Uuid::nil());
            } else {
                force_remove_member(&mut state, call_id, user_id, None);
            }
        }
        Ok(())
    }

    /// Snapshot only currently joined devices for transient media-track setup.
    /// Membership epoch and exact devices are rechecked again by relay_media_frame.
    pub fn active_media_call(&self, call_id: Uuid) -> Result<ActiveMediaCall, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let mut joined_members = call
            .members
            .values()
            .filter_map(|member| member.joined_device.map(|device| (member.user_id, device)))
            .collect::<Vec<_>>();
        joined_members.sort_unstable();
        if joined_members.len() < 2 {
            return Err(HubError::InvalidState);
        }
        // Staged candidate media must never be authorized under the active
        // epoch. Callers that need pre-commit work use room control routes.
        let room_tip = call
            .room_routes
            .as_ref()
            .filter(|routes| routes.epoch == call.epoch)
            .map(|routes| RoomEpochTip {
                epoch: routes.epoch,
                commitment: routes.commitment,
            });
        Ok(ActiveMediaCall {
            call_id,
            membership_epoch: call.epoch,
            media_mode: call.mode,
            joined_members,
            room_tip,
            room_required: call.room_required,
        })
    }

    /// Every member the call still depends on, paired with the joined member that
    /// invited them. The caller is included with itself as the anchor, while each
    /// late invitee is anchored to its actual inviter. The directory then checks
    /// each distinct accepted-contact pair, so a room is not falsely rejected when
    /// a non-caller invited one of its own contacts.
    pub fn authorization_roster(&self, call_id: Uuid) -> Result<(Uuid, Vec<Uuid>), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let mut recipients = call
            .members
            .keys()
            .copied()
            .filter(|user_id| *user_id != call.caller_user_id)
            .collect::<Vec<_>>();
        recipients.sort_unstable();
        Ok((call.caller_user_id, recipients))
    }

    /// Distinct authorized-contact pairs for the current volatile room. Each pair is
    /// `(inviter_user_id, member_user_id)` in stable order. A caller-only roster would
    /// break as soon as a non-caller invites a contact or the caller leaves.
    pub fn authorization_pairs(&self, call_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let mut pairs = HashSet::new();
        for (member_user_id, member) in &call.members {
            let inviter = member.invited_by.unwrap_or(call.caller_user_id);
            if inviter == *member_user_id {
                continue;
            }
            // A departed inviter no longer anchors a continuing room. The
            // remaining members were authorized when admitted and must not be
            // torn down if that departed contact pair is later removed.
            if !call.members.contains_key(&inviter) {
                continue;
            }
            pairs.insert((inviter, *member_user_id));
        }
        let mut pairs = pairs.into_iter().collect::<Vec<_>>();
        pairs.sort_unstable();
        Ok(pairs)
    }

    /// Last committed endpoint sender-key epoch tip for this volatile room.
    /// `None` while the call is still on the legacy 1:1 media epoch.
    pub fn room_tip(&self, call_id: Uuid) -> Result<Option<RoomEpochTip>, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        Ok(call.room_tip)
    }

    /// Snapshot joined (user, device) pairs for computing the bootstrap room
    /// commitment before the first candidate is staged.
    pub fn joined_devices(&self, call_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let mut devices: Vec<(Uuid, Uuid)> = call
            .members
            .values()
            .filter_map(|member| member.joined_device.map(|device| (member.user_id, device)))
            .collect();
        devices.sort_unstable();
        Ok(devices)
    }

    /// Resolve a room-epoch control route between a joined device and either
    /// another joined device or the one accepted-pending invitee device. Two
    /// accepted-pending devices never pair with each other. `envelope_epoch`
    /// is the active epoch, or the just-retired predecessor epoch for an
    /// idempotent commit retransmission.
    pub fn room_control_route(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        envelope_epoch: u64,
    ) -> Result<ControlRoute, HubError> {
        if sender_user_id == recipient_user_id || sender_device_id == recipient_device_id {
            return Err(HubError::InvalidInput);
        }
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, Instant::now());
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let current_epoch_allowed = envelope_epoch == call.epoch;
        // A retransmitted commit was signed at the candidate's verified predecessor
        // epoch, which is exactly one behind the newly committed epoch.
        let retired_commit_allowed = envelope_epoch
            .checked_add(1)
            .is_some_and(|next| next == call.epoch)
            && call.room_tip.is_some();
        if !current_epoch_allowed && !retired_commit_allowed {
            return Err(HubError::InvalidState);
        }
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        let active = |member: &Member, device: Uuid| {
            member.joined_device == Some(device)
                || (member.accepted_device == Some(device)
                    && member
                        .setup_expires
                        .is_some_and(|expiry| Instant::now() < expiry))
        };
        if !active(sender, sender_device_id) || !active(recipient, recipient_device_id) {
            return Err(HubError::WrongDevice);
        }
        if sender.joined_device.is_none() && recipient.joined_device.is_none() {
            return Err(HubError::InvalidState);
        }
        Ok(ControlRoute {
            membership_epoch: envelope_epoch,
            sender_device_id,
            recipient_device_id,
        })
    }

    /// Stage one candidate room epoch announced by a currently joined device.
    /// The hub verifies membership shape, predecessor ancestry and canonical
    /// commitment, records public metadata only, and never advances the active
    /// `call.epoch` or interrupts established media.
    ///
    /// Endpoints independently verify pinned device fingerprints and candidate
    /// authorization before installing anything from this candidate.
    pub fn stage_room_candidate(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        verified_predecessor: RoomEpochTip,
        announcement: &RoomCandidateAnnouncement,
    ) -> Result<RoomEpochTip, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let (predecessor, target_epoch, commitment, roster, routes) = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let sender = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            if sender.joined_device != Some(sender_device_id) {
                return Err(HubError::WrongDevice);
            }
            if announcement.roster.len() < 2
                || announcement.roster.len() > serein_core::call_room_keys::ROOM_MAX_DEVICES
                || announcement.target_epoch <= call.epoch
                || announcement.target_epoch > call.epoch.saturating_add(64)
                || announcement.predecessor.epoch != call.epoch
                || announcement.predecessor.commitment == [0; 32]
                || verified_predecessor != announcement.predecessor
            {
                return Err(HubError::InvalidInput);
            }
            if let Some(tip) = call.room_tip {
                if tip != announcement.predecessor {
                    return Err(HubError::InvalidState);
                }
            }
            let joined: HashSet<(Uuid, Uuid)> = call
                .members
                .values()
                .filter_map(|member| member.joined_device.map(|device| (member.user_id, device)))
                .collect();
            let accepted: HashSet<(Uuid, Uuid)> = call
                .members
                .values()
                .filter(|member| member.joined_device.is_none())
                .filter_map(|member| {
                    member
                        .setup_expires
                        .filter(|expiry| now < *expiry)
                        .and(member.accepted_device)
                        .map(|device| (member.user_id, device))
                })
                .collect();
            let roster_set: HashSet<(Uuid, Uuid)> = announcement
                .roster
                .iter()
                .map(|member| {
                    (
                        Uuid::from_bytes(member.account),
                        Uuid::from_bytes(member.device),
                    )
                })
                .collect();
            let allowed: HashSet<(Uuid, Uuid)> = joined.union(&accepted).copied().collect();
            // The initial group candidate upgrades an already-established pair;
            // a later candidate freezes exactly the joined devices plus any
            // accepted-and-connecting invitee devices. Pending invites are
            // excluded and never block the next commit.
            if roster_set.len() != announcement.roster.len()
                || !joined.is_subset(&roster_set)
                || !roster_set.is_subset(&allowed)
                || joined.len() < 2
            {
                return Err(HubError::InvalidInput);
            }
            let members = announcement.roster.clone();
            let routes = announcement.routes.clone();
            let commitment = room_candidate_commitment(
                *call_id.as_bytes(),
                announcement.predecessor,
                announcement.predecessor,
                announcement.target_epoch,
                &members,
                &routes,
            )
            .map_err(|_| HubError::InvalidInput)?;
            (
                announcement.predecessor,
                announcement.target_epoch,
                commitment,
                members,
                routes,
            )
        };
        let tip = RoomEpochTip {
            epoch: target_epoch,
            commitment,
        };
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        if let Some(existing) = &call.room_stage {
            if existing.predecessor == predecessor
                && existing.target_epoch == target_epoch
                && existing.commitment == commitment
                && existing.roster == roster
                && existing.routes == routes
            {
                return Ok(tip);
            }
            return Err(HubError::InvalidState);
        }
        call.setup_key_shares.clear();
        call.setup_transcript_signatures.clear();
        call.setup_key_confirmations.clear();
        call.room_stage = Some(RoomStage {
            predecessor,
            target_epoch,
            commitment,
            roster,
            routes,
            grants: HashSet::new(),
            ready: HashMap::new(),
            expires: now + ROOM_STAGE_TTL,
        });
        Ok(tip)
    }

    // Route identity and replay metadata are kept explicit at this authorization boundary.
    #[allow(clippy::too_many_arguments)]
    fn relay_room_control_locked(
        state: &mut State,
        now: Instant,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if decoded.is_empty()
            || decoded.len() > MAX_CALL_CONTROL_BYTES
            || URL_SAFE_NO_PAD.encode(&decoded) != payload_b64
            || nonce == [0; 32]
        {
            return Err(HubError::InvalidInput);
        }
        let payload_digest: [u8; 32] = Sha256::digest(&decoded).into();
        let replay_key = (sender_user_id, recipient_user_id, payload_digest);
        let nonce_key = (
            route.membership_epoch,
            route.sender_device_id,
            route.recipient_device_id,
            nonce,
        );
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let epoch_allowed = call.epoch == route.membership_epoch
            || (call.room_tip.is_some()
                && route.membership_epoch.checked_add(1) == Some(call.epoch));
        if !epoch_allowed {
            return Err(HubError::InvalidState);
        }
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        if route.sender_device_id != sender_device_id
            || route.recipient_device_id != recipient_device_id
        {
            return Err(HubError::InvalidInput);
        }
        let active = |member: &Member, device: Uuid| {
            member.joined_device == Some(device)
                || (member.accepted_device == Some(device)
                    && member.setup_expires.is_some_and(|expiry| now < expiry))
        };
        if !active(sender, sender_device_id) || !active(recipient, recipient_device_id) {
            return Err(HubError::WrongDevice);
        }
        if call.replayed_controls.contains(&replay_key) {
            return Ok(());
        }
        if call.accepted_control_nonces.contains(&nonce_key) {
            return Err(HubError::InvalidInput);
        }
        if call.replayed_controls.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || call.accepted_control_nonces.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || state.replayed_control_count >= MAX_TOTAL_REPLAYED_CONTROLS
        {
            return Err(HubError::Capacity);
        }
        let mut event = make_event(call, EventKind::Control);
        event.sender_user_id = Some(sender_user_id);
        event.sender_device_id = Some(sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(state, &[recipient_device_id])?;
        enqueue(state, recipient_device_id, event)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        if call.replayed_controls.insert(replay_key) {
            state.replayed_control_count += 1;
        }
        call.accepted_control_nonces.insert(nonce_key);
        Ok(())
    }

    /// Atomically stage a candidate room epoch and relay it to one recipient.
    /// If relay validation or queue capacity fails, no partial stage is left.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_and_relay_room_candidate(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        verified_predecessor: RoomEpochTip,
        announcement: &RoomCandidateAnnouncement,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<RoomEpochTip, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let (predecessor, target_epoch, commitment, roster, routes) = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let sender = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            if sender.joined_device != Some(sender_device_id) {
                return Err(HubError::WrongDevice);
            }
            if announcement.roster.len() < 2
                || announcement.roster.len() > serein_core::call_room_keys::ROOM_MAX_DEVICES
                || announcement.target_epoch <= call.epoch
                || announcement.target_epoch > call.epoch.saturating_add(64)
                || announcement.predecessor.epoch != call.epoch
                || announcement.predecessor.commitment == [0; 32]
                || verified_predecessor != announcement.predecessor
            {
                return Err(HubError::InvalidInput);
            }
            if let Some(tip) = call.room_tip {
                if tip != announcement.predecessor {
                    return Err(HubError::InvalidState);
                }
            }
            let joined: HashSet<(Uuid, Uuid)> = call
                .members
                .values()
                .filter_map(|member| member.joined_device.map(|device| (member.user_id, device)))
                .collect();
            let accepted: HashSet<(Uuid, Uuid)> = call
                .members
                .values()
                .filter(|member| member.joined_device.is_none())
                .filter_map(|member| {
                    member
                        .setup_expires
                        .filter(|expiry| now < *expiry)
                        .and(member.accepted_device)
                        .map(|device| (member.user_id, device))
                })
                .collect();
            let roster_set: HashSet<(Uuid, Uuid)> = announcement
                .roster
                .iter()
                .map(|member| {
                    (
                        Uuid::from_bytes(member.account),
                        Uuid::from_bytes(member.device),
                    )
                })
                .collect();
            let allowed: HashSet<(Uuid, Uuid)> = joined.union(&accepted).copied().collect();
            if roster_set.len() != announcement.roster.len()
                || !joined.is_subset(&roster_set)
                || !roster_set.is_subset(&allowed)
                || joined.len() < 2
            {
                return Err(HubError::InvalidInput);
            }
            let members = announcement.roster.clone();
            let routes = announcement.routes.clone();
            let commitment = room_candidate_commitment(
                *call_id.as_bytes(),
                announcement.predecessor,
                announcement.predecessor,
                announcement.target_epoch,
                &members,
                &routes,
            )
            .map_err(|_| HubError::InvalidInput)?;
            (
                announcement.predecessor,
                announcement.target_epoch,
                commitment,
                members,
                routes,
            )
        };
        let tip = RoomEpochTip {
            epoch: target_epoch,
            commitment,
        };
        let existing_matches = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            match &call.room_stage {
                Some(existing)
                    if existing.predecessor == predecessor
                        && existing.target_epoch == target_epoch
                        && existing.commitment == commitment
                        && existing.roster == roster
                        && existing.routes == routes =>
                {
                    true
                }
                Some(_) => return Err(HubError::InvalidState),
                None => false,
            }
        };
        Self::relay_room_control_locked(
            &mut state,
            now,
            call_id,
            sender_user_id,
            sender_device_id,
            recipient_user_id,
            recipient_device_id,
            route,
            nonce,
            payload_b64,
        )?;
        if !existing_matches {
            let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
            call.setup_key_shares.clear();
            call.setup_transcript_signatures.clear();
            call.setup_key_confirmations.clear();
            call.room_stage = Some(RoomStage {
                predecessor,
                target_epoch,
                commitment,
                roster,
                routes,
                grants: HashSet::new(),
                ready: HashMap::new(),
                expires: now + ROOM_STAGE_TTL,
            });
        }
        Ok(tip)
    }

    /// Atomically validate/record a key grant receipt and relay its envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_relay_room_key_grant(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        body: &RoomKeyEnvelopeBody,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let sender = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            let sender_active = sender.joined_device == Some(sender_device_id)
                || (sender.accepted_device == Some(sender_device_id)
                    && sender.setup_expires.is_some_and(|expiry| now < expiry));
            if !sender_active || sender_device_id == recipient_device_id {
                return Err(HubError::WrongDevice);
            }
            let stage = call.room_stage.as_ref().ok_or(HubError::InvalidState)?;
            if body.target_epoch != stage.target_epoch
                || body.commitment != stage.commitment
                || body.sender_device_id != *sender_device_id.as_bytes()
            {
                return Err(HubError::InvalidState);
            }
            let known = |device: Uuid| {
                stage
                    .roster
                    .iter()
                    .any(|member| member.device == *device.as_bytes())
            };
            if !known(sender_device_id) || !known(recipient_device_id) {
                return Err(HubError::WrongDevice);
            }
        }
        Self::relay_room_control_locked(
            &mut state,
            now,
            call_id,
            sender_user_id,
            sender_device_id,
            recipient_user_id,
            recipient_device_id,
            route,
            nonce,
            payload_b64,
        )?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let stage = call.room_stage.as_mut().ok_or(HubError::InvalidState)?;
        stage.grants.insert((sender_device_id, recipient_device_id));
        Ok(())
    }

    /// Atomically validate/record a readiness signature and relay it.
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_relay_room_ready(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        body: &RoomReadyBody,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let member = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            let active = member.joined_device == Some(sender_device_id)
                || (member.accepted_device == Some(sender_device_id)
                    && member.setup_expires.is_some_and(|expiry| now < expiry));
            if !active {
                return Err(HubError::WrongDevice);
            }
            let stage = call.room_stage.as_ref().ok_or(HubError::InvalidState)?;
            if body.target_epoch != stage.target_epoch || body.commitment != stage.commitment {
                return Err(HubError::InvalidState);
            }
            if !stage
                .roster
                .iter()
                .any(|member| member.device == *sender_device_id.as_bytes())
            {
                return Err(HubError::WrongDevice);
            }
            if let Some(existing) = stage.ready.get(&sender_device_id) {
                if existing != &body.signature {
                    return Err(HubError::InvalidInput);
                }
            }
        }
        Self::relay_room_control_locked(
            &mut state,
            now,
            call_id,
            sender_user_id,
            sender_device_id,
            recipient_user_id,
            recipient_device_id,
            route,
            nonce,
            payload_b64,
        )?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let stage = call.room_stage.as_mut().ok_or(HubError::InvalidState)?;
        stage
            .ready
            .entry(sender_device_id)
            .or_insert(body.signature);
        Ok(())
    }

    /// Relay one verified room-epoch control envelope to its exact recipient.
    /// Unlike the joined-only relay this also carries candidate preparation to
    /// an accepted-pending invitee, and an idempotent commit retransmission at
    /// the just-retired predecessor epoch. It records replay and nonce state.
    #[allow(clippy::too_many_arguments)]
    pub fn relay_verified_room_control(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_user_id: Uuid,
        recipient_device_id: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<(), HubError> {
        let max_encoded = MAX_CALL_CONTROL_BYTES.div_ceil(3) * 4;
        if payload_b64.is_empty() || payload_b64.len() > max_encoded || !payload_b64.is_ascii() {
            return Err(HubError::InvalidInput);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(&payload_b64)
            .map_err(|_| HubError::InvalidInput)?;
        if decoded.is_empty()
            || decoded.len() > MAX_CALL_CONTROL_BYTES
            || URL_SAFE_NO_PAD.encode(&decoded) != payload_b64
            || nonce == [0; 32]
        {
            return Err(HubError::InvalidInput);
        }
        let payload_digest: [u8; 32] = Sha256::digest(&decoded).into();
        let replay_key = (sender_user_id, recipient_user_id, payload_digest);
        let nonce_key = (
            route.membership_epoch,
            route.sender_device_id,
            route.recipient_device_id,
            nonce,
        );
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let epoch_allowed = call.epoch == route.membership_epoch
            || (call.room_tip.is_some()
                && route.membership_epoch.checked_add(1) == Some(call.epoch));
        if !epoch_allowed {
            return Err(HubError::InvalidState);
        }
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let recipient = call
            .members
            .get(&recipient_user_id)
            .ok_or(HubError::NotParticipant)?;
        if route.sender_device_id != sender_device_id
            || route.recipient_device_id != recipient_device_id
        {
            return Err(HubError::InvalidInput);
        }
        let active = |member: &Member, device: Uuid| {
            member.joined_device == Some(device)
                || (member.accepted_device == Some(device)
                    && member.setup_expires.is_some_and(|expiry| now < expiry))
        };
        if !active(sender, sender_device_id) || !active(recipient, recipient_device_id) {
            return Err(HubError::WrongDevice);
        }
        if call.replayed_controls.contains(&replay_key) {
            return Ok(());
        }
        if call.accepted_control_nonces.contains(&nonce_key) {
            return Err(HubError::InvalidInput);
        }
        if call.replayed_controls.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || call.accepted_control_nonces.len() >= MAX_REPLAYED_CONTROLS_PER_CALL
            || state.replayed_control_count >= MAX_TOTAL_REPLAYED_CONTROLS
        {
            return Err(HubError::Capacity);
        }
        let mut event = make_event(call, EventKind::Control);
        event.sender_user_id = Some(sender_user_id);
        event.sender_device_id = Some(sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(&state, &[recipient_device_id])?;
        enqueue(&mut state, recipient_device_id, event)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.replayed_controls.insert(replay_key);
        call.accepted_control_nonces.insert(nonce_key);
        state.replayed_control_count += 1;
        Ok(())
    }

    /// Record that a joined sender's sealed sender-key envelope reached one
    /// exact roster recipient for the staged candidate. The hub stores only the
    /// ordered pair receipt; it never sees raw sender secrets.
    pub fn record_room_key_grant(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        body: &RoomKeyEnvelopeBody,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let sender = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let sender_active = sender.joined_device == Some(sender_device_id)
            || (sender.accepted_device == Some(sender_device_id)
                && sender.setup_expires.is_some_and(|expiry| now < expiry));
        if !sender_active || sender_device_id == recipient_device_id {
            return Err(HubError::WrongDevice);
        }
        let stage = call.room_stage.as_ref().ok_or(HubError::InvalidState)?;
        if body.target_epoch != stage.target_epoch
            || body.commitment != stage.commitment
            || body.sender_device_id != *sender_device_id.as_bytes()
        {
            return Err(HubError::InvalidState);
        }
        let known = |device: Uuid| {
            stage
                .roster
                .iter()
                .any(|member| member.device == *device.as_bytes())
        };
        if !known(sender_device_id) || !known(recipient_device_id) {
            return Err(HubError::WrongDevice);
        }
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let stage = call.room_stage.as_mut().ok_or(HubError::InvalidState)?;
        stage.grants.insert((sender_device_id, recipient_device_id));
        Ok(())
    }

    /// Record one device's readiness signature for the staged candidate. The
    /// dispatcher verifies the P-256 signature against the pinned signing key
    /// before calling this; the hub stores one immutable signature per device.
    pub fn record_room_ready(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        device_id: Uuid,
        body: &RoomReadyBody,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let member = call
            .members
            .get(&sender_user_id)
            .ok_or(HubError::NotParticipant)?;
        let active = member.joined_device == Some(device_id)
            || (member.accepted_device == Some(device_id)
                && member.setup_expires.is_some_and(|expiry| now < expiry));
        if !active {
            return Err(HubError::WrongDevice);
        }
        let stage = call.room_stage.as_mut().ok_or(HubError::InvalidState)?;
        if body.target_epoch != stage.target_epoch || body.commitment != stage.commitment {
            return Err(HubError::InvalidState);
        }
        if !stage
            .roster
            .iter()
            .any(|member| member.device == *device_id.as_bytes())
        {
            return Err(HubError::WrongDevice);
        }
        if let Some(existing) = stage.ready.get(&device_id) {
            if existing != &body.signature {
                return Err(HubError::InvalidInput);
            }
            return Ok(());
        }
        stage.ready.insert(device_id, body.signature);
        Ok(())
    }

    /// Atomically commit the staged room epoch when every required proof and
    /// pairwise sender-key grant is present. Advances `call.epoch` once, clears
    /// old media replay/rate state, admits any accepted invitee in the roster,
    /// and delivers the signed commit control to every other roster device.
    pub fn commit_room_stage(
        &self,
        call_id: Uuid,
        sender_user_id: Uuid,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        commit: &RoomCommitBody,
        payload_b64: String,
    ) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        if recipient_device_id == sender_device_id || recipient_device_id.is_nil() {
            return Err(HubError::WrongDevice);
        }
        let existing = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let sender = call
                .members
                .get(&sender_user_id)
                .ok_or(HubError::NotParticipant)?;
            if sender.joined_device != Some(sender_device_id) {
                return Err(HubError::WrongDevice);
            }
            if call.room_stage.is_none() {
                // A retransmitted commit for the already committed tip is
                // idempotent: only that single signed envelope is delivered.
                if call.epoch == commit.target.epoch
                    && call.room_tip == Some(commit.target)
                    && call
                        .members
                        .values()
                        .any(|member| member.joined_device == Some(recipient_device_id))
                {
                    Some(commit.target)
                } else {
                    return Err(HubError::InvalidState);
                }
            } else {
                None
            }
        };
        if let Some(_target) = existing {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            ensure_event_capacity(&state, &[recipient_device_id])?;
            let mut event = make_event(call, EventKind::Control);
            // The retransmitted envelope was signed while `predecessor` was the
            // active epoch; its event must carry that same block so receivers can
            // match the signed envelope to the routed context.
            event.membership_epoch = commit.predecessor.epoch;
            event.sender_user_id = Some(sender_user_id);
            event.sender_device_id = Some(sender_device_id);
            event.control_payload_b64 = Some(payload_b64);
            enqueue(&mut state, recipient_device_id, event)?;
            return Ok(());
        }
        let (roster_devices, joined_before) = {
            let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
            let stage = call.room_stage.as_ref().ok_or(HubError::InvalidState)?;
            if commit.predecessor != stage.predecessor
                || commit.target.epoch != stage.target_epoch
                || commit.target.commitment != stage.commitment
                || commit.target.epoch <= call.epoch
                || call.room_tip.is_some_and(|tip| tip != stage.predecessor)
            {
                return Err(HubError::InvalidState);
            }
            let roster_contains = |device: Uuid| {
                stage
                    .roster
                    .iter()
                    .any(|member| member.device == *device.as_bytes())
            };
            if !roster_contains(recipient_device_id) {
                return Err(HubError::WrongDevice);
            }
            if !stage
                .roster
                .iter()
                .all(|member| stage.ready.contains_key(&Uuid::from_bytes(member.device)))
            {
                return Err(HubError::InvalidState);
            }
            for sender_member in &stage.roster {
                for recipient_member in &stage.roster {
                    if sender_member.device == recipient_member.device {
                        continue;
                    }
                    if !stage.grants.contains(&(
                        Uuid::from_bytes(sender_member.device),
                        Uuid::from_bytes(recipient_member.device),
                    )) {
                        return Err(HubError::InvalidState);
                    }
                }
            }
            (
                stage
                    .roster
                    .iter()
                    .map(|member| Uuid::from_bytes(member.device))
                    .collect::<Vec<_>>(),
                call.members
                    .values()
                    .filter_map(|member| member.joined_device)
                    .collect::<HashSet<_>>(),
            )
        };
        let mut event_devices = roster_devices;
        event_devices.extend(joined_before);
        ensure_event_capacity_multi(&state, &event_devices, 2)?;
        ensure_event_capacity(&state, &[recipient_device_id])?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        let roster_set: HashSet<[u8; 16]> = call
            .room_stage
            .as_ref()
            .ok_or(HubError::InvalidState)?
            .roster
            .iter()
            .map(|member| member.device)
            .collect();
        let mut newly_joined = Vec::new();
        for member in call.members.values_mut() {
            if member.joined_device.is_some() {
                continue;
            }
            if let (Some(accepted), Some(_)) = (member.accepted_device, member.setup_expires) {
                if roster_set.contains(accepted.as_bytes()) {
                    member.joined_device = Some(accepted);
                    member.setup_expires = None;
                    newly_joined.push((member.user_id, accepted));
                }
            }
        }
        newly_joined.sort_unstable();
        let committed_routes = call
            .room_stage
            .as_ref()
            .map(|stage| stage.routes.clone())
            .unwrap_or_default();
        call.epoch = commit.target.epoch;
        call.room_tip = Some(commit.target);
        call.room_required = true;
        call.room_routes = Some(RoomCommittedRoutes {
            epoch: commit.target.epoch,
            commitment: commit.target.commitment,
            routes: committed_routes,
        });
        call.room_stage = None;
        call.setup_key_shares.clear();
        call.setup_transcript_signatures.clear();
        call.setup_key_confirmations.clear();
        call.media_replay.clear();
        call.media_rates.clear();
        call.room_media_replay.clear();
        call.room_media_rates.clear();
        call.keyframe_rates.clear();
        let join_event = if newly_joined.is_empty() {
            None
        } else {
            Some(make_event(call, EventKind::ParticipantJoined))
        };
        let mut commit_event = make_event(call, EventKind::Control);
        // Delivered after `call.epoch` advanced, but the signed commit envelope
        // is bound to the predecessor epoch that authorized the candidate.
        commit_event.membership_epoch = commit.predecessor.epoch;
        commit_event.sender_user_id = Some(sender_user_id);
        commit_event.sender_device_id = Some(sender_device_id);
        commit_event.control_payload_b64 = Some(payload_b64);
        let unique_devices: HashSet<Uuid> = event_devices.iter().copied().collect();
        if let Some(event) = join_event {
            for device in &unique_devices {
                enqueue(&mut state, *device, event.clone())?;
            }
        }
        enqueue(&mut state, recipient_device_id, commit_event)?;
        Ok(())
    }

    /// Current joined-media epoch; pending invitation changes do not advance it.
    pub fn call_epoch(&self, call_id: Uuid) -> Result<u64, HubError> {
        let state = self.state.lock().map_err(|_| HubError::Capacity)?;
        state
            .calls
            .get(&call_id)
            .map(|call| call.epoch)
            .ok_or(HubError::NotFound)
    }

    pub fn active_calls(&self) -> Result<usize, HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        Ok(state.calls.len())
    }
}

pub fn parse_media_frame_header(header: &[u8]) -> Option<MediaFrameRoute> {
    if header.len() < CALL_MEDIA_HEADER_BYTES
        || &header[..4] != b"SCMF"
        || !matches!(header[4], 1 | 2)
        || !matches!(header[5], 1 | 2)
        || header[6] > 1
        || header[7..9] == [0, 0]
    {
        return None;
    }
    let media_mode = if header[5] == 1 {
        MediaMode::Audio
    } else {
        MediaMode::Video
    };
    let call_id = Uuid::from_bytes(header[9..25].try_into().ok()?);
    let sender_device_id = Uuid::from_bytes(header[25..41].try_into().ok()?);
    let recipient_device_id = Uuid::from_bytes(header[41..57].try_into().ok()?);
    let sequence = u64::from_be_bytes(header[57..65].try_into().ok()?);
    let plaintext_len = u32::from_be_bytes(header[65..69].try_into().ok()?) as usize;
    let frame_len = CALL_MEDIA_HEADER_BYTES
        .checked_add(plaintext_len)?
        .checked_add(CALL_MEDIA_LAYER_TAG_BYTES)?;
    if call_id.is_nil()
        || sender_device_id.is_nil()
        || recipient_device_id.is_nil()
        || sender_device_id == recipient_device_id
        || (media_mode == MediaMode::Audio && plaintext_len > MAX_CALL_AUDIO_PLAINTEXT_BYTES)
        || frame_len > MAX_CALL_MEDIA_FRAME_BYTES
    {
        return None;
    }
    Some(MediaFrameRoute {
        call_id,
        sender_device_id,
        recipient_device_id,
        media_mode,
        sequence,
    })
}

pub fn parse_media_frame_route(wire: &[u8]) -> Option<MediaFrameRoute> {
    let route = parse_media_frame_header(wire)?;
    let plaintext_len = u32::from_be_bytes(wire[65..69].try_into().ok()?) as usize;
    let expected_len = CALL_MEDIA_HEADER_BYTES
        .checked_add(plaintext_len)?
        .checked_add(CALL_MEDIA_LAYER_TAG_BYTES)?;
    (wire.len() == expected_len).then_some(route)
}

fn valid_media_wire_frame(
    wire: &[u8],
    call_id: Uuid,
    sender_device_id: Uuid,
    recipient_device_id: Uuid,
    media_mode: MediaMode,
    sequence: u64,
) -> bool {
    parse_media_frame_route(wire).is_some_and(|route| {
        route.call_id == call_id
            && route.sender_device_id == sender_device_id
            && route.recipient_device_id == recipient_device_id
            && route.media_mode == media_mode
            && route.sequence == sequence
    })
}

/// Withdraw every pending invitation `user_id` still holds in calls other than
/// `keep_call`, because that account has just taken a seat elsewhere.
///
/// Mirrors the decline path: only the pending invitation is removed. Notify the
/// remaining devices and the withdrawn account without changing the media epoch.
fn withdraw_pending_invitations(
    state: &mut State,
    user_id: Uuid,
    keep_call: Uuid,
) -> Result<(), HubError> {
    let pending = state
        .calls
        .values()
        .filter(|call| call.id != keep_call)
        .filter(|call| {
            call.members
                .get(&user_id)
                .is_some_and(|member| member.invited && member.joined_device.is_none())
        })
        .map(|call| call.id)
        .collect::<Vec<_>>();
    for call_id in pending {
        let Some(call) = state.calls.get(&call_id) else {
            continue;
        };
        let mut devices = call
            .members
            .values()
            .flat_map(|member| member.allowed_devices.iter().copied())
            .collect::<HashSet<_>>();
        let (event, should_end) = {
            let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
            call.members.remove(&user_id);
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            (make_event(call, EventKind::InviteWithdrawn), should_end)
        };
        if should_end {
            remove_call(state, call_id);
        }
        for device in devices.drain() {
            // Best effort: a full queue must not keep a stale invitation alive.
            let _ = enqueue(state, device, event.clone());
        }
    }
    Ok(())
}

fn make_event(call: &Call, kind: EventKind) -> CallEvent {
    let mut participants = call
        .members
        .values()
        .map(|member| ParticipantView {
            user_id: member.user_id,
            device_id: member.joined_device.or(member.accepted_device),
            joined: member.joined_device.is_some(),
        })
        .collect::<Vec<_>>();
    participants.sort_by_key(|participant| participant.user_id);
    CallEvent {
        kind,
        call_id: call.id,
        caller_user_id: call.caller_user_id,
        caller_device_id: call.caller_device_id,
        media_mode: call.mode,
        membership_epoch: call.epoch,
        relay_nonce_b64: URL_SAFE_NO_PAD.encode(call.relay_nonce),
        participants,
        sender_user_id: None,
        sender_device_id: None,
        control_payload_b64: None,
    }
}
fn enqueue(state: &mut State, device: Uuid, event: CallEvent) -> Result<(), HubError> {
    let charge_bytes = MAX_EVENT_BASE_BYTES
        .saturating_add(event.control_payload_b64.as_ref().map_or(0, String::len));
    if state.queued_bytes.saturating_add(charge_bytes) > MAX_QUEUED_EVENT_BYTES
        || state.queued_events >= MAX_TOTAL_QUEUED_EVENTS
        || !state.events.contains_key(&device) && state.events.len() >= MAX_EVENT_QUEUE_DEVICES
        || state
            .events
            .get(&device)
            .is_some_and(|queue| queue.len() >= MAX_EVENTS_PER_DEVICE)
    {
        return Err(HubError::Capacity);
    }
    state
        .events
        .entry(device)
        .or_default()
        .push_back(QueuedEvent {
            event,
            queued_at: Instant::now(),
            charge_bytes,
        });
    state.queued_events += 1;
    state.queued_bytes += charge_bytes;
    Ok(())
}

fn ensure_event_capacity(state: &State, devices: &[Uuid]) -> Result<(), HubError> {
    ensure_event_capacity_multi(state, devices, 1)
}

fn ensure_event_capacity_multi(
    state: &State,
    devices: &[Uuid],
    events_per_device: usize,
) -> Result<(), HubError> {
    let unique = devices.iter().copied().collect::<HashSet<_>>();
    if events_per_device == 0 {
        return Err(HubError::InvalidInput);
    }
    if state
        .queued_events
        .saturating_add(unique.len().saturating_mul(events_per_device))
        > MAX_TOTAL_QUEUED_EVENTS
        || state.queued_bytes.saturating_add(
            unique
                .len()
                .saturating_mul(events_per_device)
                .saturating_mul(MAX_EVENT_BASE_BYTES),
        ) > MAX_QUEUED_EVENT_BYTES
        || state.events.len()
            + unique
                .iter()
                .filter(|device| !state.events.contains_key(device))
                .count()
            > MAX_EVENT_QUEUE_DEVICES
        || unique.iter().any(|device| {
            state.events.get(device).is_some_and(|queue| {
                queue.len().saturating_add(events_per_device) > MAX_EVENTS_PER_DEVICE
            })
        })
    {
        return Err(HubError::Capacity);
    }
    Ok(())
}
fn remove_call(state: &mut State, call_id: Uuid) -> Option<Call> {
    let call = state.calls.remove(&call_id)?;

    state.replayed_control_count = state
        .replayed_control_count
        .saturating_sub(call.replayed_controls.len());
    for queue in state.media_queues.values_mut() {
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            if item.frame.call_id == call_id {
                state.queued_media_frames = state.queued_media_frames.saturating_sub(1);
                state.queued_media_bytes = state
                    .queued_media_bytes
                    .saturating_sub(item.frame.ciphertext.len());
            } else {
                kept.push_back(item);
            }
        }
        *queue = kept;
    }
    state.media_queues.retain(|_, queue| !queue.is_empty());
    for queue in state.room_media_queues.values_mut() {
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            if item.frame.call_id == call_id {
                state.queued_room_media_frames = state.queued_room_media_frames.saturating_sub(1);
                state.queued_room_media_bytes = state
                    .queued_room_media_bytes
                    .saturating_sub(item.frame.ciphertext.len());
            } else {
                kept.push_back(item);
            }
        }
        *queue = kept;
    }
    state.room_media_queues.retain(|_, queue| !queue.is_empty());
    Some(call)
}

fn end_call(state: &mut State, call_id: Uuid, kind: EventKind) -> Result<(), HubError> {
    let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
    let devices = call
        .members
        .values()
        .flat_map(|member| member.allowed_devices.iter().copied())
        .collect::<HashSet<_>>();
    let devices = devices.into_iter().collect::<Vec<_>>();
    ensure_event_capacity(state, &devices)?;
    let call = remove_call(state, call_id).ok_or(HubError::NotFound)?;
    let event = make_event(&call, kind);
    for device in devices {
        enqueue(state, device, event.clone())?;
    }
    Ok(())
}
fn force_end_call(state: &mut State, call_id: Uuid, kind: EventKind, skip_device: Uuid) {
    let Some(call) = remove_call(state, call_id) else {
        return;
    };
    let event = make_event(&call, kind);
    let devices = call
        .members
        .values()
        .flat_map(|member| member.allowed_devices.iter().copied())
        .collect::<HashSet<_>>();
    for device in devices.into_iter().filter(|device| *device != skip_device) {
        let _ = enqueue(state, device, event.clone());
    }
}

fn force_remove_member(state: &mut State, call_id: Uuid, user_id: Uuid, skip_device: Option<Uuid>) {
    let Some(call) = state.calls.get_mut(&call_id) else {
        return;
    };
    let event_devices = call
        .members
        .values()
        .flat_map(|member| member.allowed_devices.iter().copied())
        .collect::<HashSet<_>>();
    call.members.remove(&user_id);
    call.room_stage = None;
    call.room_routes = None;
    call.room_tip = None;
    if let Some(epoch) = call.epoch.checked_add(1) {
        call.epoch = epoch;
        call.media_replay.clear();
        call.media_rates.clear();
        call.room_media_replay.clear();
        call.room_media_rates.clear();
        call.keyframe_rates.clear();
    }
    let should_end = !call.members.values().any(|member| member.invited)
        && call
            .members
            .values()
            .filter(|member| member.joined_device.is_some())
            .count()
            <= 1;
    let event = make_event(
        call,
        if should_end {
            EventKind::Ended
        } else {
            EventKind::ParticipantLeft
        },
    );
    if should_end {
        remove_call(state, call_id);
    }
    for device in event_devices
        .into_iter()
        .filter(|device| Some(*device) != skip_device)
    {
        let _ = enqueue(state, device, event.clone());
    }
}

fn expire(state: &mut State, now: Instant) {
    let mut removed_events = 0usize;
    let mut removed_bytes = 0usize;
    for queue in state.events.values_mut() {
        while queue
            .front()
            .is_some_and(|event| now.saturating_duration_since(event.queued_at) >= EVENT_TTL)
        {
            if let Some(event) = queue.pop_front() {
                removed_events += 1;
                removed_bytes = removed_bytes.saturating_add(event.charge_bytes);
            }
        }
    }
    // Push endpoints and ring windows are volatile credentials and counters: an
    // endpoint that stopped being refreshed is no longer trusted, and a window that
    // aged out no longer limits anything.
    state.push_endpoints.retain(|_, endpoint| {
        now.saturating_duration_since(endpoint.registered) < PUSH_ENDPOINT_TTL
    });
    state.ring_windows.retain(|_, window| {
        now.saturating_duration_since(window.started)
            < Duration::from_millis(serein_core::push_ringing::RING_PUSH_WINDOW_MS)
    });
    state.queued_events = state.queued_events.saturating_sub(removed_events);
    state.queued_bytes = state.queued_bytes.saturating_sub(removed_bytes);
    state.events.retain(|_, queue| !queue.is_empty());
    // A staged room epoch that never gathered every key grant and readiness
    // proof inside its bounded window is discarded without changing call.epoch.
    for call in state.calls.values_mut() {
        if call
            .room_stage
            .as_ref()
            .is_some_and(|stage| now >= stage.expires)
        {
            call.room_stage = None;
        }
        if call
            .room_routes
            .as_ref()
            .is_some_and(|routes| routes.epoch != call.epoch)
        {
            call.room_routes = None;
        }
    }
    let hard_expired = state
        .calls
        .values()
        .filter(|call| now.saturating_duration_since(call.created) >= CALL_TTL)
        .map(|call| call.id)
        .collect::<Vec<_>>();
    for id in hard_expired {
        // Expiry is a state-retention boundary, not a best-effort queue write.
        // Remove the call even when recipients' bounded notification queues are full.
        force_end_call(state, id, EventKind::Expired, Uuid::nil());
    }
    // Single-seat hand-off. An answerer that claimed the seat but never finished
    // authenticated setup gives it back to the account's *other* devices — once, and
    // only while the original invitation window is still open. Without this a device
    // that dies between "answer" and "setup complete" strands the seat: the account's
    // other devices keep ringing a call that can no longer be answered and the caller
    // sits in setup until the whole invitation times out.
    let handoff_ids = state.calls.keys().copied().collect::<Vec<_>>();
    for call_id in handoff_ids {
        let candidates = state
            .calls
            .get(&call_id)
            .map(|call| {
                call.members
                    .values()
                    .filter(|member| {
                        !member.invited
                            && member.joined_device.is_none()
                            && !member.seat_reoffer_used
                            && member.allowed_devices.len() > 1
                            && member.setup_expires.is_some_and(|expiry| now >= expiry)
                            && member.invite_expires.is_some_and(|expiry| now < expiry)
                    })
                    .map(|member| member.user_id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for user_id in candidates {
            let Some(call) = state.calls.get_mut(&call_id) else {
                break;
            };
            let devices = {
                let Some(member) = call.members.get_mut(&user_id) else {
                    continue;
                };
                member.invited = true;
                member.accepted_device = None;
                member.setup_expires = None;
                member.seat_reoffer_used = true;
                member.allowed_devices.clone()
            };
            let event = make_event(call, EventKind::Invite);
            for device in devices.into_iter().collect::<HashSet<_>>() {
                // Best-effort like the expiry reaper: a full queue must not keep a
                // stuck seat from being re-offered.
                let _ = enqueue(state, device, event.clone());
            }
        }
    }
    let call_ids = state.calls.keys().copied().collect::<Vec<_>>();
    for call_id in call_ids {
        let expired_users = state
            .calls
            .get(&call_id)
            .map(|call| {
                call.members
                    .values()
                    .filter(|member| {
                        (member.invited
                            && member.invite_expires.is_some_and(|expiry| now >= expiry))
                            || (!member.invited
                                && member.joined_device.is_none()
                                && member.setup_expires.is_some_and(|expiry| now >= expiry))
                    })
                    .map(|member| member.user_id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for user_id in expired_users {
            let Some(call) = state.calls.get_mut(&call_id) else {
                break;
            };
            let Some(member) = call.members.remove(&user_id) else {
                continue;
            };
            // An expired candidate member invalidates any uncommitted room stage.
            call.room_stage = None;
            // Expiring an invitation or an unjoined setup does not rekey media.
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            let mut event = make_event(call, EventKind::Expired);
            event.sender_user_id = Some(user_id);
            let mut devices = member.allowed_devices.into_iter().collect::<HashSet<_>>();
            if let Some(call) = state.calls.get(&call_id) {
                // Every remaining invitee/answering device must learn that an
                // expiry ended the call, not just already joined media members.
                devices.extend(
                    call.members
                        .values()
                        .flat_map(|member| member.allowed_devices.iter().copied()),
                );
            }
            if should_end {
                remove_call(state, call_id);
            }
            for device in devices {
                // Expiry must release state even if a destination's bounded queue
                // is full; this best-effort notification never blocks the reaper.
                let _ = enqueue(state, device, event.clone());
            }
            if should_end {
                break;
            }
        }
    }
    // Reconnect grace: a joined device that never came back is removed from the
    // room officially. That advances the epoch (so its stale traffic is dead) and
    // tells everyone still inside; the others keep talking.
    let call_ids = state.calls.keys().copied().collect::<Vec<_>>();
    for call_id in call_ids {
        let stale = state
            .calls
            .get(&call_id)
            .map(|call| {
                call.members
                    .values()
                    .filter(|member| {
                        member.joined_device.is_some()
                            && member.rejoin_expires.is_some_and(|expiry| now >= expiry)
                    })
                    .map(|member| member.user_id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for user_id in stale {
            let Some(call) = state.calls.get_mut(&call_id) else {
                break;
            };
            let Some(member) = call.members.remove(&user_id) else {
                continue;
            };
            call.room_stage = None;
            call.room_routes = None;
            call.room_tip = None;
            if let Some(epoch) = call.epoch.checked_add(1) {
                call.epoch = epoch;
                call.media_replay.clear();
                call.media_rates.clear();
                call.room_media_replay.clear();
                call.room_media_rates.clear();
            }
            let joined_left = call
                .members
                .values()
                .filter(|member| member.joined_device.is_some())
                .count();
            // As with explicit departure, keep a viable room regardless of who left.
            let should_end = joined_left == 0
                || (joined_left == 1 && !call.members.values().any(|member| member.invited));
            let mut devices = member
                .allowed_devices
                .iter()
                .copied()
                .collect::<HashSet<_>>();
            devices.extend(
                call.members
                    .values()
                    .flat_map(|member| member.allowed_devices.iter().copied()),
            );
            let event = make_event(
                call,
                if should_end {
                    EventKind::Ended
                } else {
                    EventKind::ParticipantLeft
                },
            );
            if should_end {
                remove_call(state, call_id);
            }
            for device in devices {
                let _ = enqueue(state, device, event.clone());
            }
            if should_end {
                break;
            }
        }
    }
    reap_media(state, now);
}

fn reap_media(state: &mut State, now: Instant) {
    let mut valid_routes = HashSet::new();
    for call in state.calls.values() {
        let joined = call
            .members
            .values()
            .filter_map(|member| member.joined_device)
            .collect::<Vec<_>>();
        for sender in &joined {
            for recipient in &joined {
                if sender != recipient {
                    valid_routes.insert((call.id, call.epoch, *sender, *recipient));
                }
            }
        }
    }
    let mut removed_frames = 0usize;
    let mut removed_bytes = 0usize;
    for queue in state.media_queues.values_mut() {
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            let valid = now.saturating_duration_since(item.queued_at) < MEDIA_FRAME_TTL
                && valid_routes.contains(&(
                    item.frame.call_id,
                    item.frame.membership_epoch,
                    item.frame.sender_device_id,
                    item.frame.recipient_device_id,
                ));
            if valid {
                kept.push_back(item);
            } else {
                removed_frames += 1;
                removed_bytes = removed_bytes.saturating_add(item.frame.ciphertext.len());
            }
        }
        *queue = kept;
    }
    state.media_queues.retain(|_, queue| !queue.is_empty());
    state.queued_media_frames = state.queued_media_frames.saturating_sub(removed_frames);
    state.queued_media_bytes = state.queued_media_bytes.saturating_sub(removed_bytes);
    let mut removed_room_frames = 0usize;
    let mut removed_room_bytes = 0usize;
    for queue in state.room_media_queues.values_mut() {
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            let valid = now.saturating_duration_since(item.queued_at) < MEDIA_FRAME_TTL
                && state.calls.get(&item.frame.call_id).is_some_and(|call| {
                    call.epoch == item.frame.membership_epoch
                        && call
                            .room_routes
                            .as_ref()
                            .is_some_and(|routes| routes.epoch == item.frame.membership_epoch)
                });
            if valid {
                kept.push_back(item);
            } else {
                removed_room_frames += 1;
                removed_room_bytes = removed_room_bytes.saturating_add(item.frame.ciphertext.len());
            }
        }
        *queue = kept;
    }
    state.room_media_queues.retain(|_, queue| !queue.is_empty());
    state.queued_room_media_frames = state
        .queued_room_media_frames
        .saturating_sub(removed_room_frames);
    state.queued_room_media_bytes = state
        .queued_room_media_bytes
        .saturating_sub(removed_room_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serein_core::call_control::SignedCallControl;
    use serein_core::call_media::{CallMediaContext, CallMediaSession, MediaKind};
    fn id(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }
    /// Build a genuinely signed kind-12 envelope for the hub tests.
    ///
    /// The event relay decodes the envelope (it must be able to tell this control apart
    /// from any other), so a raw body is not enough here — unlike the older relay tests,
    /// which pass bare setup bodies because that path never looks inside its payload.
    fn signed_keyframe_demand(
        key: &p256::ecdsa::SigningKey,
        call: Uuid,
        route: ControlRoute,
        nonce: [u8; 32],
        profile: u8,
        reason: u8,
    ) -> String {
        let body =
            encode_call_setup_body(&CallSetupBody::KeyframeRequest { profile, reason }).unwrap();
        let signing = SignedCallControl::signing_bytes(
            CallControlKind::KeyframeRequest,
            *call.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            *route.recipient_device_id.as_bytes(),
            nonce,
            &body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(key, &signing);
        URL_SAFE_NO_PAD.encode(
            SignedCallControl::from_signed_parts(
                CallControlKind::KeyframeRequest,
                *call.as_bytes(),
                route.membership_epoch,
                *route.sender_device_id.as_bytes(),
                *route.recipient_device_id.as_bytes(),
                nonce,
                body,
                signature.to_der().as_bytes().to_vec(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
    }

    fn accept_and_setup(hub: &CallHub, call: Uuid, user: Uuid, device: Uuid) {
        hub.accept(call, user, device).unwrap();
        // A member pairs with every device that is already inside the room, not
        // just with the caller: that is what makes the mesh work in a group.
        {
            let mut state = hub.state.lock().unwrap();
            let current = state.calls.get_mut(&call).unwrap();
            let mut peers = current
                .members
                .values()
                .filter(|member| member.user_id != user)
                .filter_map(|member| member.joined_device)
                .collect::<Vec<_>>();
            peers.sort();
            for peer in peers {
                for direction in [(peer, device), (device, peer)] {
                    current.setup_key_shares.insert(direction);
                    current
                        .setup_transcript_signatures
                        .insert(direction, [1; 32]);
                    current.setup_key_confirmations.insert(direction);
                }
            }
        }
        hub.complete_authenticated_setup(call, user, device)
            .unwrap();
    }
    fn test_media_frames(
        call: Uuid,
        sender: Uuid,
        recipient: Uuid,
        media: MediaMode,
        direction: u8,
        count: usize,
    ) -> Vec<Vec<u8>> {
        let context = CallMediaContext {
            call_id: *call.as_bytes(),
            sender_device_id: *sender.as_bytes(),
            recipient_device_id: *recipient.as_bytes(),
            direction,
            media_kind: if media == MediaMode::Audio {
                MediaKind::Audio
            } else {
                MediaKind::Video
            },
            codec_profile: 1,
        };
        let mut encryptor = CallMediaSession::new(&[1; 32], &[2; 32], context).unwrap();
        (0..count)
            .map(|_| {
                encryptor
                    .encrypt(b"already encoded and encrypted media")
                    .unwrap()
            })
            .collect()
    }
    fn test_media_frame(
        call: Uuid,
        sender: Uuid,
        recipient: Uuid,
        media: MediaMode,
        direction: u8,
    ) -> Vec<u8> {
        test_media_frames(call, sender, recipient, media, direction, 1)
            .pop()
            .unwrap()
    }

    #[test]
    fn active_media_context_and_scmf_route_parser_are_exact_and_bounded() {
        let hub = CallHub::default();
        let caller = id(901);
        let caller_device = id(911);
        let peer = id(902);
        let peer_device = id(912);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let context = hub.active_media_call(call).unwrap();
        assert_eq!(context.call_id, call);
        assert_eq!(context.media_mode, MediaMode::Audio);
        assert_eq!(
            context.joined_members,
            vec![(caller, caller_device), (peer, peer_device)]
        );

        let frame = test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0);
        assert_eq!(
            parse_media_frame_route(&frame),
            Some(MediaFrameRoute {
                call_id: call,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
            })
        );
        let mut malformed = frame;
        malformed[4] = 0xff;
        assert_eq!(parse_media_frame_route(&malformed), None);
        assert_eq!(parse_media_frame_route(&[0; CALL_MEDIA_HEADER_BYTES]), None);

        // Suite 2 (SCMF v2: AES-256-GCM + ChaCha20-Poly1305) frames must parse and route cleanly,
        // while unknown SCMF versions (e.g. 3) are rejected.
        let v2_ctx = CallMediaContext {
            call_id: *call.as_bytes(),
            sender_device_id: *caller_device.as_bytes(),
            recipient_device_id: *peer_device.as_bytes(),
            direction: 0,
            media_kind: MediaKind::Audio,
            codec_profile: 1,
        };
        let mut v2_sender = CallMediaSession::new_for_suite(
            serein_core::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            &[1; 32],
            &[2; 32],
            v2_ctx,
        )
        .unwrap();
        let v2_frame = v2_sender.encrypt(b"suite2 encrypted audio frame").unwrap();
        assert_eq!(v2_frame[4], 2);
        assert_eq!(
            parse_media_frame_route(&v2_frame),
            Some(MediaFrameRoute {
                call_id: call,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
            })
        );
        assert!(hub
            .relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
                ciphertext: v2_frame,
            })
            .unwrap());
        let mut v3_frame = test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0);
        v3_frame[4] = 3;
        assert_eq!(parse_media_frame_route(&v3_frame), None);
    }

    #[test]
    fn media_relay_is_exact_member_bound_replay_safe_and_volatile() {
        let hub = CallHub::default();
        let caller = id(101);
        let caller_device = id(111);
        let peer = id(102);
        let peer_device = id(112);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let frame = test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0);
        assert!(hub
            .relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
                ciphertext: frame.clone(),
            })
            .unwrap());
        assert!(!hub
            .relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
                ciphertext: frame.clone(),
            })
            .unwrap());
        let routed = hub.poll_media_frames(peer_device, 8).unwrap();
        assert_eq!(routed.len(), 1);
        assert_eq!(routed[0].ciphertext, frame);
        assert_eq!(routed[0].sender_device_id, caller_device);
        assert_eq!(routed[0].membership_epoch, 2);
        assert_eq!(hub.poll_media_frames(peer_device, 8).unwrap().len(), 0);

        let changed_header =
            test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0);
        let mut invalid = changed_header;
        invalid[9] ^= 1;
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 1,
                ciphertext: invalid,
            }),
            Err(HubError::InvalidInput)
        );
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 1,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
                ciphertext: test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0),
            }),
            Err(HubError::InvalidState)
        );
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Video,
                sequence: 0,
                ciphertext: test_media_frame(call, caller_device, peer_device, MediaMode::Video, 0),
            }),
            Err(HubError::InvalidState)
        );
    }

    #[test]
    fn media_relay_enforces_sender_rate_and_a_sliding_replay_window() {
        let hub = CallHub::default();
        let caller = id(401);
        let caller_device = id(411);
        let peer = id(402);
        let peer_device = id(412);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let frames = test_media_frames(
            call,
            caller_device,
            peer_device,
            MediaMode::Audio,
            0,
            MAX_MEDIA_FRAMES_PER_SENDER_SECOND + 1,
        );
        for (sequence, frame) in frames
            .iter()
            .take(MAX_MEDIA_FRAMES_PER_SENDER_SECOND)
            .enumerate()
        {
            assert_eq!(
                hub.relay_media_frame(RoutedMediaFrame {
                    call_id: call,
                    membership_epoch: 2,
                    sender_device_id: caller_device,
                    recipient_device_id: peer_device,
                    media_mode: MediaMode::Audio,
                    sequence: sequence as u64,
                    ciphertext: frame.clone(),
                }),
                Ok(true)
            );
            assert_eq!(hub.poll_media_frames(peer_device, 1).unwrap().len(), 1);
        }
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: MAX_MEDIA_FRAMES_PER_SENDER_SECOND as u64,
                ciphertext: frames[MAX_MEDIA_FRAMES_PER_SENDER_SECOND].clone(),
            }),
            Err(HubError::Capacity)
        );
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: (MAX_MEDIA_FRAMES_PER_SENDER_SECOND - 1) as u64,
                ciphertext: frames[MAX_MEDIA_FRAMES_PER_SENDER_SECOND - 1].clone(),
            }),
            Ok(false)
        );
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Audio,
                sequence: 0,
                ciphertext: frames[0].clone(),
            }),
            Err(HubError::InvalidInput)
        );
    }

    #[test]
    fn media_queue_discards_old_epoch_frames_and_clears_when_call_ends() {
        let hub = CallHub::default();
        let caller = id(201);
        let caller_device = id(211);
        let first = id(202);
        let first_device = id(212);
        let second = id(203);
        let second_device = id(213);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(first, vec![first_device]), (second, vec![second_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, first, first_device);
        let old_epoch_frame =
            test_media_frame(call, caller_device, first_device, MediaMode::Video, 1);
        assert!(hub
            .relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: first_device,
                media_mode: MediaMode::Video,
                sequence: 0,
                ciphertext: old_epoch_frame,
            })
            .unwrap());
        accept_and_setup(&hub, call, second, second_device);
        assert!(hub.poll_media_frames(first_device, 8).unwrap().is_empty());
        let current = test_media_frame(call, caller_device, first_device, MediaMode::Video, 1);
        assert!(hub
            .relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 3,
                sender_device_id: caller_device,
                recipient_device_id: first_device,
                media_mode: MediaMode::Video,
                sequence: 0,
                ciphertext: current,
            })
            .unwrap());
        hub.end(call, caller, caller_device).unwrap();
        assert!(hub.poll_media_frames(first_device, 8).unwrap().is_empty());
        let state = hub.state.lock().unwrap();
        assert_eq!(state.queued_media_frames, 0);
        assert_eq!(state.queued_media_bytes, 0);
    }

    #[test]
    fn media_relay_rejects_forged_routing_headers_and_bounds_queues() {
        let hub = CallHub::default();
        let caller = id(301);
        let caller_device = id(311);
        let peer = id(302);
        let peer_device = id(312);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let wrong_peer = id(399);
        let forged = test_media_frame(call, caller_device, wrong_peer, MediaMode::Video, 0);
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Video,
                sequence: 0,
                ciphertext: forged,
            }),
            Err(HubError::InvalidInput)
        );
        let wrong_recipient = id(398);
        let misrouted = test_media_frame(call, caller_device, wrong_recipient, MediaMode::Video, 0);
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Video,
                sequence: 0,
                ciphertext: misrouted,
            }),
            Err(HubError::InvalidInput)
        );

        let frames = test_media_frames(
            call,
            caller_device,
            peer_device,
            MediaMode::Video,
            0,
            MAX_MEDIA_FRAMES_PER_DEVICE + 1,
        );
        for (sequence, frame) in frames.iter().enumerate() {
            let result = hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Video,
                sequence: sequence as u64,
                ciphertext: frame.clone(),
            });
            if sequence < MAX_MEDIA_FRAMES_PER_DEVICE {
                assert_eq!(result, Ok(true));
            } else {
                assert_eq!(result, Ok(false));
            }
        }
        // Queue pressure drops without committing replay/rate state: after one
        // slot opens, the same fresh frame can be forwarded rather than lost to
        // a stale-frame retry mechanism.
        assert_eq!(hub.poll_media_frames(peer_device, 1).unwrap().len(), 1);
        assert_eq!(
            hub.relay_media_frame(RoutedMediaFrame {
                call_id: call,
                membership_epoch: 2,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
                media_mode: MediaMode::Video,
                sequence: MAX_MEDIA_FRAMES_PER_DEVICE as u64,
                ciphertext: frames[MAX_MEDIA_FRAMES_PER_DEVICE].clone(),
            }),
            Ok(true)
        );
        {
            let mut state = hub.state.lock().unwrap();
            for frame in state.media_queues.get_mut(&peer_device).unwrap() {
                frame.queued_at = Instant::now() - MEDIA_FRAME_TTL - Duration::from_millis(1);
            }
        }
        hub.reap_expired().unwrap();
        assert!(hub.poll_media_frames(peer_device, 8).unwrap().is_empty());
        let state = hub.state.lock().unwrap();
        assert_eq!(state.queued_media_frames, 0);
        assert_eq!(state.queued_media_bytes, 0);
    }

    #[test]
    fn invitation_is_volatile_targeted_and_two_layer_mode_is_explicit() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let peer = id(2);
        let peer_dev = id(22);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(peer, vec![peer_dev])],
                MediaMode::Video,
            )
            .unwrap();
        let events = hub.poll(peer_dev).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Invite);
        assert_eq!(events[0].media_mode, MediaMode::Video);
        let relay_nonce = URL_SAFE_NO_PAD.decode(&events[0].relay_nonce_b64).unwrap();
        assert_eq!(relay_nonce.len(), 32);
        assert!(relay_nonce.iter().any(|byte| *byte != 0));
        assert_eq!(hub.active_calls().unwrap(), 1);
        accept_and_setup(&hub, call, peer, peer_dev);
        let joined = hub.poll(caller_dev).unwrap();
        let connecting = joined
            .iter()
            .find(|event| event.kind == EventKind::ParticipantConnecting)
            .unwrap();
        assert_eq!(connecting.relay_nonce_b64, events[0].relay_nonce_b64);
        assert_eq!(joined.last().unwrap().kind, EventKind::ParticipantJoined);
        assert_eq!(joined.last().unwrap().membership_epoch, 2);
        hub.end(call, caller, caller_dev).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert_eq!(
            hub.poll(peer_dev).unwrap().last().unwrap().kind,
            EventKind::Ended
        );
    }
    #[test]
    fn a_video_call_answered_audio_only_becomes_an_audio_call_before_any_event() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let callee_dev = id(22);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![callee_dev])],
                MediaMode::Video,
            )
            .unwrap();
        let invite = hub.poll(callee_dev).unwrap();
        assert_eq!(invite[0].media_mode, MediaMode::Video);
        assert_eq!(hub.call_media_mode(call).unwrap(), MediaMode::Video);

        hub.accept_with_intent(call, callee, callee_dev, true)
            .unwrap();
        // The call itself is audio now: every later event and every media route is
        // audio, so no endpoint can believe a video stream exists.
        assert_eq!(hub.call_media_mode(call).unwrap(), MediaMode::Audio);
        let connecting = hub.poll(caller_dev).unwrap();
        let event = connecting
            .iter()
            .find(|event| event.kind == EventKind::ParticipantConnecting)
            .unwrap();
        assert_eq!(event.media_mode, MediaMode::Audio);
        // No device has joined yet, so there is no active media call to inspect; the
        // stored mode above is what every later route and event will use.
        assert!(hub.active_media_call(call).is_err());
    }

    #[test]
    fn accepting_a_video_call_as_requested_keeps_video() {
        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Video)
            .unwrap();
        hub.accept_with_intent(call, id(2), id(22), false).unwrap();
        assert_eq!(hub.call_media_mode(call).unwrap(), MediaMode::Video);
    }

    #[test]
    fn audio_calls_cannot_be_accepted_as_audio_only() {
        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        assert_eq!(
            hub.accept_with_intent(call, id(2), id(22), true),
            Err(HubError::InvalidInput)
        );
        // The refusal left the invitation exactly as it was, so the call is still
        // answerable normally.
        assert_eq!(hub.call_media_mode(call).unwrap(), MediaMode::Audio);
        hub.accept(call, id(2), id(22)).unwrap();
    }

    #[test]
    fn one_active_call_per_account_covers_every_device_the_account_owns() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_phone = id(11);
        let alice_tablet = id(12);
        let bob = id(2);
        let bob_phone = id(21);
        let first = hub
            .create(
                alice,
                alice_phone,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        // Alice is inside call `first`, so no device of hers may open a second call.
        let second = id(900);
        assert_eq!(
            hub.create_with_id(
                second,
                alice,
                alice_tablet,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio
            ),
            Err(HubError::AccountBusy)
        );
        assert_eq!(
            hub.create(
                alice,
                alice_phone,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio
            ),
            Err(HubError::AccountBusy)
        );
        // ...and the refusal reached her own device instead of leaving it waiting.
        let notices = hub.poll(alice_tablet).unwrap();
        let refused = notices
            .iter()
            .find(|event| event.kind == EventKind::CallRefused)
            .expect("the refused caller is told why");
        assert_eq!(refused.call_id, second);
        assert_eq!(refused.sender_user_id, Some(alice));
        assert_eq!(refused.participants.len(), 1);
        assert_eq!(hub.active_calls().unwrap(), 1);
        let _ = first;
        let _ = alice_phone;
    }

    #[test]
    fn an_account_inside_a_call_cannot_be_invited_into_another() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_dev = id(11);
        let bob = id(2);
        let bob_phone = id(21);
        let carol = id(3);
        let carol_dev = id(31);
        let first = hub
            .create(
                alice,
                alice_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(first, bob, bob_phone).unwrap();
        // Bob is completing setup, which already occupies his account.
        let refused = id(901);
        assert_eq!(
            hub.create_with_id(
                refused,
                carol,
                carol_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio
            ),
            Err(HubError::AccountBusy)
        );
        let notices = hub.poll(carol_dev).unwrap();
        let event = notices
            .iter()
            .find(|event| event.kind == EventKind::CallRefused)
            .expect("caller learns the account is busy");
        assert_eq!(event.sender_user_id, Some(bob));
        let _ = (alice, first);
    }

    #[test]
    fn ringing_is_not_occupancy_and_answering_one_call_withdraws_the_other() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_dev = id(11);
        let bob = id(2);
        let bob_phone = id(21);
        let bob_tablet = id(22);
        let carol = id(3);
        let carol_dev = id(31);
        // Two callers may ring the same account: ringing is not yet a call.
        let from_alice = hub
            .create(
                alice,
                alice_dev,
                vec![(bob, vec![bob_phone, bob_tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let from_carol = hub
            .create(
                carol,
                carol_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(bob_phone).unwrap();
        let _ = hub.poll(bob_tablet).unwrap();
        let _ = hub.poll(carol_dev).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 2);

        // Answering Alice makes Bob's account busy, so Carol's invitation is withdrawn.
        hub.accept(from_alice, bob, bob_phone).unwrap();
        let bob_tablet_notices = hub.poll(bob_tablet).unwrap();
        assert!(bob_tablet_notices
            .iter()
            .any(|event| event.kind == EventKind::SeatTaken));
        // The device that *was* ringing Carol's call is the one that learns the
        // invitation is withdrawn; the tablet is simply told the seat is taken.
        let bob_phone_notices = hub.poll(bob_phone).unwrap();
        assert!(bob_phone_notices
            .iter()
            .any(|event| event.kind == EventKind::InviteWithdrawn && event.call_id == from_carol));
        let carol_notices = hub.poll(carol_dev).unwrap();
        assert!(carol_notices
            .iter()
            .any(|event| event.kind == EventKind::InviteWithdrawn && event.call_id == from_carol));
        // Carol's call was only a ringing invite, so withdrawing it ends it cleanly.
        assert_eq!(hub.active_calls().unwrap(), 1);
        assert_eq!(hub.poll(carol_dev).unwrap().len(), 0);
        let _ = (from_alice, from_carol);
    }

    #[test]
    fn dropping_out_frees_the_account_for_every_device_again() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_dev = id(11);
        let bob = id(2);
        let bob_phone = id(21);
        let carol = id(3);
        let carol_dev = id(31);
        let call = hub
            .create(
                alice,
                alice_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(call, bob, bob_phone).unwrap();
        // Bob leaves before setup completes, which releases his account.
        hub.cancel_setup(call, bob, bob_phone).unwrap();
        let second = hub
            .create(
                carol,
                carol_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(second, bob, bob_phone).unwrap();
        // Bob's account is free again: he can answer a new call from a new caller.
        assert_eq!(hub.active_calls().unwrap(), 1);
        let state = hub.state.lock().unwrap();
        assert_eq!(
            state
                .calls
                .get(&second)
                .unwrap()
                .members
                .get(&bob)
                .unwrap()
                .accepted_device,
            Some(bob_phone)
        );
    }

    #[test]
    fn the_reconnect_grace_keeps_the_account_occupied_until_it_expires() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_dev = id(11);
        let bob = id(2);
        let bob_phone = id(21);
        let carol = id(3);
        let carol_dev = id(31);
        let call = hub
            .create(
                alice,
                alice_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(call, bob, bob_phone).unwrap();
        {
            // Finish setup without needing a full handshake transcript.
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&bob)
                .unwrap();
            member.joined_device = Some(bob_phone);
            member.setup_expires = None;
            member.rejoin_expires = Some(Instant::now() + Duration::from_secs(5));
        }
        // Inside the grace window the account is still in the call.
        assert_eq!(
            hub.create(
                carol,
                carol_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio
            ),
            Err(HubError::AccountBusy)
        );
        // Once the grace expires the member is gone and the account is free.
        {
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&bob)
                .unwrap();
            member.rejoin_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        let _ = hub.poll(alice_dev).unwrap();
        let second = hub
            .create(
                carol,
                carol_dev,
                vec![(bob, vec![bob_phone])],
                MediaMode::Audio,
            )
            .unwrap();
        assert!(second != call);
    }

    #[test]
    fn one_account_holds_exactly_one_seat_and_retries_are_idempotent() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        // The same account is signed in on a phone and a tablet; both are invited.
        let phone = id(22);
        let tablet = id(23);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        assert_eq!(hub.poll(phone).unwrap()[0].kind, EventKind::Invite);
        assert_eq!(hub.poll(tablet).unwrap()[0].kind, EventKind::Invite);

        hub.accept(call, callee, phone).unwrap();
        // A re-sent answer from the winning device is not a second claim.
        hub.accept(call, callee, phone).unwrap();
        // The other device of the same account cannot open a second seat.
        assert_eq!(
            hub.accept(call, callee, tablet),
            Err(HubError::InvalidState)
        );
        // The winning device is unchanged: the rival answer changed nothing.
        let state = hub.state.lock().unwrap();
        let member = state
            .calls
            .get(&call)
            .unwrap()
            .members
            .get(&callee)
            .unwrap();
        assert_eq!(member.accepted_device, Some(phone));
        assert!(member.joined_device.is_none());
    }

    #[test]
    fn the_accounts_other_devices_are_told_the_seat_is_taken_and_not_told_to_connect() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let tablet = id(23);
        let stranger = id(3);
        let stranger_dev = id(31);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![
                    (callee, vec![phone, tablet]),
                    (stranger, vec![stranger_dev]),
                ],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        let _ = hub.poll(stranger_dev).unwrap();

        hub.accept(call, callee, phone).unwrap();
        let tablet_events = hub.poll(tablet).unwrap();
        assert_eq!(tablet_events.len(), 1);
        assert_eq!(tablet_events[0].kind, EventKind::SeatTaken);
        assert_eq!(tablet_events[0].sender_device_id, Some(phone));
        assert_eq!(tablet_events[0].sender_user_id, Some(callee));
        // A losing device is never told that "a peer is connecting": that event would
        // let it believe its own setup was progressing.
        assert!(!tablet_events
            .iter()
            .any(|event| event.kind == EventKind::ParticipantConnecting));

        // The winner's own device and unrelated accounts get the normal event.
        let phone_events = hub.poll(phone).unwrap();
        assert!(phone_events
            .iter()
            .any(|event| event.kind == EventKind::ParticipantConnecting));
        let stranger_events = hub.poll(stranger_dev).unwrap();
        assert!(stranger_events
            .iter()
            .any(|event| event.kind == EventKind::ParticipantConnecting));
        // Seat hand-off is account-private: no other account learns about it.
        assert!(!stranger_events
            .iter()
            .any(|event| event.kind == EventKind::SeatTaken));
    }

    /// The user-facing race: one device answers while another declines.
    ///
    /// Devices of one account are independent clients on independent transports, so both
    /// actions can be in flight at once and neither client knows about the other. The server
    /// resolves it by *arrival*, and the answer wins whenever it arrived first — because by
    /// then the seat is taken and a decline from a losing device is no longer an invitation
    /// it holds. What must never happen: a late decline tearing down a call that is already
    /// going, or a late answer resurrecting a call that was already declined.
    #[test]
    fn the_first_action_from_any_device_of_the_account_decides_the_call() {
        // Case 1 — phone answers, tablet's decline arrives second. The call survives.
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let tablet = id(23);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        hub.accept(call, callee, phone).unwrap();
        // The loser's decline is refused, not applied: the account no longer holds an
        // un-answered invitation for this call.
        assert_eq!(
            hub.decline(call, callee, tablet),
            Err(HubError::InvalidState)
        );
        // …and the call is still alive for the winner.
        assert_eq!(hub.call_epoch(call).unwrap(), 1);
        assert!(hub
            .poll(phone)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::ParticipantConnecting));

        // Case 2 — phone declines, tablet's answer arrives second. Nobody connects.
        let hub = CallHub::default();
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        hub.decline(call, callee, phone).unwrap();
        // A late answer from the other device must not revive a declined call.
        assert!(hub.accept(call, callee, tablet).is_err());
        assert_eq!(hub.active_calls().unwrap(), 0);
        // Every device of both accounts learned the call is over.
        for device in [caller_dev, phone, tablet] {
            assert!(hub.poll(device).unwrap().iter().any(|event| matches!(
                event.kind,
                EventKind::Ended | EventKind::Declined | EventKind::InviteWithdrawn
            )));
        }
    }

    /// Answering twice from two devices of the same account keeps exactly one seat.
    #[test]
    fn two_devices_answering_together_leave_one_winner_and_no_second_room() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let tablet = id(23);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        hub.accept(call, callee, phone).unwrap();
        // The second answer is refused: the seat is not re-issued to a sibling.
        assert!(hub.accept(call, callee, tablet).is_err());
        assert_eq!(hub.active_calls().unwrap(), 1);
        // The loser is told which device holds the seat, so its UI can say so.
        let tablet_events = hub.poll(tablet).unwrap();
        let seat = tablet_events
            .iter()
            .find(|event| event.kind == EventKind::SeatTaken)
            .expect("the losing device is told the seat is taken");
        assert_eq!(seat.sender_device_id, Some(phone));
        // Ownership stays with the winner: one joined device, not two.
        let active = hub.active_media_call(call);
        assert!(active.is_err(), "one seat cannot carry media on its own");
    }

    #[test]
    fn a_stuck_answerer_hands_the_seat_back_exactly_once_inside_the_invitation_window() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let tablet = id(23);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        hub.accept(call, callee, phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        let _ = hub.poll(phone).unwrap();

        // The winner dies before authenticated setup completes.
        {
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&callee)
                .unwrap();
            member.setup_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        // Reading any queue runs the reaper; the seat goes back to the whole account.
        let tablet_events = hub.poll(tablet).unwrap();
        assert_eq!(tablet_events.last().unwrap().kind, EventKind::Invite);
        // ...and the seat is genuinely free again.
        hub.accept(call, callee, tablet).unwrap();
        let state = hub.state.lock().unwrap();
        let member = state
            .calls
            .get(&call)
            .unwrap()
            .members
            .get(&callee)
            .unwrap();
        assert_eq!(member.accepted_device, Some(tablet));
        assert!(member.seat_reoffer_used);
    }

    #[test]
    fn the_hand_off_never_fires_twice_nor_after_the_invitation_window() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let tablet = id(23);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone, tablet])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        hub.accept(call, callee, phone).unwrap();
        let _ = hub.poll(tablet).unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&callee)
                .unwrap();
            member.setup_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        let _ = hub.poll(tablet).unwrap();
        // The tablet takes the handed-back seat, then stalls as well.
        hub.accept(call, callee, tablet).unwrap();
        let _ = hub.poll(phone).unwrap();
        let _ = hub.poll(tablet).unwrap();

        // The account has already had its one hand-off, so this seat is given up
        // rather than handed back forever.
        {
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&callee)
                .unwrap();
            member.setup_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        let tablet_events = hub.poll(tablet).unwrap();
        assert!(
            !tablet_events
                .iter()
                .any(|event| event.kind == EventKind::Invite),
            "the seat must not be re-offered a second time"
        );
        assert!(tablet_events
            .iter()
            .any(|event| event.kind == EventKind::Expired));
        // Only the caller was ever joined, so losing this seat ends the room.
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert_eq!(hub.accept(call, callee, tablet), Err(HubError::NotFound));
    }

    #[test]
    fn single_device_accounts_are_never_re_offered_and_expire_normally() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_dev = id(11);
        let callee = id(2);
        let phone = id(22);
        let call = hub
            .create(
                caller,
                caller_dev,
                vec![(callee, vec![phone])],
                MediaMode::Audio,
            )
            .unwrap();
        let _ = hub.poll(phone).unwrap();
        hub.accept(call, callee, phone).unwrap();
        let _ = hub.poll(phone).unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            let member = state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&callee)
                .unwrap();
            member.setup_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        let events = hub.poll(phone).unwrap();
        assert!(events.iter().any(|event| event.kind == EventKind::Expired));
        assert!(!events.iter().any(|event| event.kind == EventKind::Invite));
    }

    #[test]
    fn media_readiness_control_relays_only_between_joined_devices() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let payload = URL_SAFE_NO_PAD.encode(
            encode_call_setup_body(&CallSetupBody::MediaReadinessDeclare {
                profile: 1,
                sample_rate: 48_000,
                frame_bytes: 960,
                nonce: [9; 32],
            })
            .unwrap(),
        );

        // Readiness is joined-only: before the peer joins there is no route, so it
        // can never be used as a setup-stage message.
        assert_eq!(
            hub.control_route(call, caller, caller_device, peer),
            Err(HubError::InvalidState)
        );

        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        assert_eq!(route.membership_epoch, 2);

        hub.relay_verified_control(call, caller, peer, route, [7; 32], payload.clone())
            .unwrap();
        let events = hub.poll(peer_device).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            1,
            "the readiness declaration reaches the joined peer exactly once"
        );
        assert!(events.iter().any(|event| event.kind == EventKind::Control
            && event.control_payload_b64.as_deref() == Some(payload.as_str())));
        // Replaying the same signed payload is an idempotent no-op, even under a new
        // envelope nonce: the hub deduplicates by signed content, so a duplicate
        // readiness message can never inflate the peer's queue.
        hub.relay_verified_control(call, caller, peer, route, [7; 32], payload.clone())
            .unwrap();
        hub.relay_verified_control(call, caller, peer, route, [8; 32], payload.clone())
            .unwrap();
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            0,
            "a duplicated readiness relay produces no further control event"
        );
        // A genuinely different body is a different message and is relayed.
        let proof = URL_SAFE_NO_PAD.encode(
            encode_call_setup_body(&CallSetupBody::MediaReadinessProof {
                profile: 1,
                decoded_frames: 12,
                peer_nonce: [9; 32],
                nonce: [10; 32],
            })
            .unwrap(),
        );
        hub.relay_verified_control(call, caller, peer, route, [11; 32], proof)
            .unwrap();
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            1
        );
    }

    #[test]
    fn video_keyframe_requests_relay_only_between_joined_devices_of_a_video_call() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);

        // Before the peer joins there is no joined route: a keyframe demand can never be
        // used as a setup-stage message or to probe whether a call exists.
        assert_eq!(
            hub.control_route(call, caller, caller_device, peer),
            Err(HubError::InvalidState)
        );

        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let request = signed_keyframe_demand(
            &key,
            call,
            ControlRoute {
                membership_epoch: route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [21; 32],
            1,
            KEYFRAME_REASON_AFTER_FAILURE,
        );

        hub.relay_verified_keyframe_request(call, caller, peer, route, [21; 32], request.clone())
            .unwrap();
        let events = hub.poll(peer_device).unwrap();
        let controls: Vec<_> = events
            .iter()
            .filter(|event| event.kind == EventKind::Control)
            .collect();
        assert_eq!(
            controls.len(),
            1,
            "the keyframe demand reaches the joined peer exactly once"
        );
        assert_eq!(
            controls[0].control_payload_b64.as_deref(),
            Some(request.as_str())
        );
    }

    #[test]
    fn a_repeated_keyframe_demand_is_relayed_again_instead_of_being_deduplicated() {
        // This is the whole reason kind 12 has its own relay path. A receiver that loses its
        // reference frames twice sends the identical two-byte body twice; the generic joined
        // relay deduplicates by signed content and would swallow the second demand, leaving
        // the stream permanently unsynchronised after one recovery.
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);

        for nonce in 1..=3_u8 {
            let request = signed_keyframe_demand(
                &key,
                call,
                ControlRoute {
                    membership_epoch: route.membership_epoch,
                    sender_device_id: caller_device,
                    recipient_device_id: peer_device,
                },
                [nonce; 32],
                1,
                KEYFRAME_REASON_AFTER_FAILURE,
            );
            hub.relay_verified_keyframe_request(call, caller, peer, route, [nonce; 32], request)
                .unwrap();
        }
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            3,
            "each identical demand is a new event"
        );

        // The same *signed envelope* is still single-use: replaying one nonce is refused.
        let replay = signed_keyframe_demand(
            &key,
            call,
            ControlRoute {
                membership_epoch: route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [3; 32],
            1,
            KEYFRAME_REASON_AFTER_FAILURE,
        );
        assert_eq!(
            hub.relay_verified_keyframe_request(call, caller, peer, route, [3; 32], replay),
            Err(HubError::InvalidInput)
        );
        // And a different reason is a different event, not a duplicate.
        let refresh = signed_keyframe_demand(
            &key,
            call,
            ControlRoute {
                membership_epoch: route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [9; 32],
            1,
            KEYFRAME_REASON_PERIODIC_REFRESH,
        );
        hub.relay_verified_keyframe_request(call, caller, peer, route, [9; 32], refresh)
            .unwrap();
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            1
        );
    }

    #[test]
    fn keyframe_demands_are_rate_bounded_per_sender_device() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        for nonce in 1..=MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND as u8 {
            let request = signed_keyframe_demand(
                &key,
                call,
                ControlRoute {
                    membership_epoch: route.membership_epoch,
                    sender_device_id: caller_device,
                    recipient_device_id: peer_device,
                },
                [nonce; 32],
                1,
                KEYFRAME_REASON_FIRST_FRAME,
            );
            hub.relay_verified_keyframe_request(call, caller, peer, route, [nonce; 32], request)
                .unwrap();
        }
        let over = signed_keyframe_demand(
            &key,
            call,
            ControlRoute {
                membership_epoch: route.membership_epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [99; 32],
            1,
            KEYFRAME_REASON_FIRST_FRAME,
        );
        assert_eq!(
            hub.relay_verified_keyframe_request(call, caller, peer, route, [99; 32], over),
            Err(HubError::Capacity),
            "one demand per frame would turn the control channel into a reflector"
        );
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            MAX_KEYFRAME_REQUESTS_PER_SENDER_SECOND as usize
        );
    }

    #[test]
    fn a_keyframe_demand_with_a_non_canonical_body_is_refused_by_the_event_relay() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);

        // Unknown profile, unknown reason, wrong phase, trailing byte: the hub refuses each
        // one itself, without depending on the dispatcher having checked it first.
        for (index, (profile, reason, phase)) in [(9_u8, 2_u8, 1_u8), (1, 9, 1), (1, 2, 2)]
            .into_iter()
            .enumerate()
        {
            let mut body = vec![CALL_SETUP_BODY_VERSION, phase, profile, reason];
            if index == 2 {
                body.push(0);
            }
            let signing = SignedCallControl::signing_bytes(
                CallControlKind::KeyframeRequest,
                *call.as_bytes(),
                route.membership_epoch,
                *caller_device.as_bytes(),
                *peer_device.as_bytes(),
                [41; 32],
                &body,
            )
            .unwrap();
            let signature: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(&key, &signing);
            let wire = SignedCallControl::from_signed_parts(
                CallControlKind::KeyframeRequest,
                *call.as_bytes(),
                route.membership_epoch,
                *caller_device.as_bytes(),
                *peer_device.as_bytes(),
                [41; 32],
                body.clone(),
                signature.to_der().as_bytes().to_vec(),
            )
            .unwrap()
            .encode()
            .unwrap();
            assert_eq!(
                hub.relay_verified_keyframe_request(
                    call,
                    caller,
                    peer,
                    route,
                    [41; 32],
                    URL_SAFE_NO_PAD.encode(&wire),
                ),
                Err(HubError::InvalidInput),
                "body {body:?} must not relay"
            );
        }
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            0,
            "nothing reached the peer"
        );
    }

    #[test]
    fn a_keyframe_request_never_becomes_setup_material_in_a_prejoin_relay() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        // A keyframe demand is not setup material, so the pre-join relay must refuse it
        // even while the peer is still connecting: video can never shortcut the
        // two-layer handshake.
        let route = ControlRoute {
            membership_epoch: 1,
            sender_device_id: caller_device,
            recipient_device_id: peer_device,
        };
        let payload = URL_SAFE_NO_PAD.encode(
            encode_call_setup_body(&CallSetupBody::KeyframeRequest {
                profile: 1,
                reason: 1,
            })
            .unwrap(),
        );
        assert_eq!(
            hub.relay_verified_prejoin_control(
                call,
                caller,
                peer,
                route,
                CallControlKind::KeyframeRequest,
                ControlPayload {
                    nonce: [41; 32],
                    payload_b64: payload
                },
            ),
            Err(HubError::InvalidInput)
        );
    }

    /// Sign a rejoin proof exactly as a client would: canonical signing bytes for
    /// kind 9 over the shared `[ver, phase, 0x52, nonce, tag]` body.
    fn signed_rejoin_proof(
        key: &p256::ecdsa::SigningKey,
        call: Uuid,
        route: ControlRoute,
        envelope_nonce: [u8; 32],
        proof_nonce: [u8; 32],
        tag: [u8; 32],
    ) -> String {
        use p256::ecdsa::signature::Signer;
        let body = encode_call_setup_body(&CallSetupBody::RejoinProof {
            nonce: proof_nonce,
            tag,
        })
        .unwrap();
        let signing_bytes = SignedCallControl::signing_bytes(
            CallControlKind::RejoinProof,
            *call.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            *route.recipient_device_id.as_bytes(),
            envelope_nonce,
            &body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signing_bytes);
        let envelope = SignedCallControl::from_signed_parts(
            CallControlKind::RejoinProof,
            *call.as_bytes(),
            route.membership_epoch,
            *route.sender_device_id.as_bytes(),
            *route.recipient_device_id.as_bytes(),
            envelope_nonce,
            body,
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap();
        URL_SAFE_NO_PAD.encode(envelope.encode().unwrap())
    }

    #[test]
    fn rejoin_proof_relays_only_between_joined_devices_and_rejects_replays() {
        use p256::ecdsa::SigningKey;
        use rand_core::OsRng;

        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        let key = SigningKey::random(&mut OsRng);
        let route = |epoch: u64| ControlRoute {
            membership_epoch: epoch,
            sender_device_id: caller_device,
            recipient_device_id: peer_device,
        };

        // Before the peer has joined there is no joined-call route at all, so a
        // reconnect proof cannot be used as a setup-stage message.
        assert_eq!(
            hub.control_route(call, caller, caller_device, peer),
            Err(HubError::InvalidState)
        );
        let payload = signed_rejoin_proof(
            &key,
            call,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [1; 32],
            [2; 32],
            [3; 32],
        );
        assert_eq!(
            hub.relay_verified_rejoin_proof(call, caller, peer, route(1), [1; 32], payload.clone()),
            Err(HubError::InvalidState)
        );

        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let epoch = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap()
            .membership_epoch;
        assert_eq!(epoch, 2);

        let payload = signed_rejoin_proof(
            &key,
            call,
            ControlRoute {
                membership_epoch: epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [4; 32],
            [5; 32],
            [6; 32],
        );
        let joined_route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        assert_eq!(
            hub.relay_verified_rejoin_proof(
                call,
                caller,
                peer,
                joined_route,
                [4; 32],
                payload.clone()
            ),
            Ok(())
        );
        let events = hub.poll(peer_device).unwrap();
        let control = events
            .iter()
            .find(|event| event.kind == EventKind::Control)
            .expect("relayed reconnect proof");
        assert_eq!(
            control.control_payload_b64.as_deref(),
            Some(payload.as_str())
        );
        assert_eq!(control.sender_device_id, Some(caller_device));

        // The identical envelope is idempotent, a changed payload under the same
        // envelope nonce is rejected, and the stale epoch is rejected.
        assert_eq!(
            hub.relay_verified_rejoin_proof(
                call,
                caller,
                peer,
                joined_route,
                [4; 32],
                payload.clone()
            ),
            Ok(())
        );
        let changed = signed_rejoin_proof(
            &key,
            call,
            ControlRoute {
                membership_epoch: epoch,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [4; 32],
            [7; 32],
            [8; 32],
        );
        assert_eq!(
            hub.relay_verified_rejoin_proof(call, caller, peer, joined_route, [4; 32], changed),
            Err(HubError::InvalidInput)
        );
        let stale = signed_rejoin_proof(
            &key,
            call,
            ControlRoute {
                membership_epoch: 1,
                sender_device_id: caller_device,
                recipient_device_id: peer_device,
            },
            [9; 32],
            [10; 32],
            [11; 32],
        );
        // A proof signed for the previous epoch is refused by the hub itself, not
        // only by the API-layer envelope validator.
        assert_eq!(
            hub.relay_verified_rejoin_proof(call, caller, peer, joined_route, [9; 32], stale),
            Err(HubError::InvalidInput)
        );
    }

    #[test]
    fn rejoin_relay_rejects_wrong_kind_and_malformed_proof_bodies() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        use rand_core::OsRng;

        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let _ = hub.poll(caller_device).unwrap();
        let _ = hub.poll(peer_device).unwrap();
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let key = SigningKey::random(&mut OsRng);

        // A KeyShare envelope (correctly signed) is not a reconnect proof.
        let share_body = encode_call_setup_body(&CallSetupBody::PublicShares {
            layer1: [1; 32],
            layer2: [2; 32],
        })
        .unwrap();
        let signing_bytes = SignedCallControl::signing_bytes(
            CallControlKind::KeyShare,
            *call.as_bytes(),
            route.membership_epoch,
            *caller_device.as_bytes(),
            *peer_device.as_bytes(),
            [12; 32],
            &share_body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signing_bytes);
        let share_envelope = SignedCallControl::from_signed_parts(
            CallControlKind::KeyShare,
            *call.as_bytes(),
            route.membership_epoch,
            *caller_device.as_bytes(),
            *peer_device.as_bytes(),
            [12; 32],
            share_body,
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap();
        assert_eq!(
            hub.relay_verified_rejoin_proof(
                call,
                caller,
                peer,
                route,
                [12; 32],
                URL_SAFE_NO_PAD.encode(share_envelope.encode().unwrap())
            ),
            Err(HubError::InvalidInput)
        );

        // A body with a zeroed proof nonce fails closed even with a valid signature.
        let mut zero_nonce_body = vec![1u8, 1u8, 0x52];
        zero_nonce_body.extend_from_slice(&[0u8; 32]);
        zero_nonce_body.extend_from_slice(&[3u8; 32]);
        let signing_bytes = SignedCallControl::signing_bytes(
            CallControlKind::RejoinProof,
            *call.as_bytes(),
            route.membership_epoch,
            *caller_device.as_bytes(),
            *peer_device.as_bytes(),
            [13; 32],
            &zero_nonce_body,
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&signing_bytes);
        let zero_envelope = SignedCallControl::from_signed_parts(
            CallControlKind::RejoinProof,
            *call.as_bytes(),
            route.membership_epoch,
            *caller_device.as_bytes(),
            *peer_device.as_bytes(),
            [13; 32],
            zero_nonce_body,
            signature.to_der().as_bytes().to_vec(),
        )
        .unwrap();
        assert_eq!(
            hub.relay_verified_rejoin_proof(
                call,
                caller,
                peer,
                route,
                [13; 32],
                URL_SAFE_NO_PAD.encode(zero_envelope.encode().unwrap())
            ),
            Err(HubError::InvalidInput)
        );
        // Nothing was relayed for either rejected attempt.
        assert!(hub
            .poll(peer_device)
            .unwrap()
            .iter()
            .all(|event| event.kind != EventKind::Control));
    }

    #[test]
    fn verified_relay_binds_epoch_and_rejects_nonce_reuse_with_changed_payload() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        use rand_core::OsRng;

        fn signed_payload(
            key: &SigningKey,
            call: Uuid,
            epoch: u64,
            sender: Uuid,
            recipient: Uuid,
            nonce: [u8; 32],
            body: &[u8],
        ) -> String {
            let signing_bytes = SignedCallControl::signing_bytes(
                serein_core::call_control::CallControlKind::KeyShare,
                *call.as_bytes(),
                epoch,
                *sender.as_bytes(),
                *recipient.as_bytes(),
                nonce,
                body,
            )
            .unwrap();
            let signature: p256::ecdsa::Signature = key.sign(&signing_bytes);
            let envelope = SignedCallControl::from_signed_parts(
                serein_core::call_control::CallControlKind::KeyShare,
                *call.as_bytes(),
                epoch,
                *sender.as_bytes(),
                *recipient.as_bytes(),
                nonce,
                body.to_vec(),
                signature.to_der().as_bytes().to_vec(),
            )
            .unwrap();
            URL_SAFE_NO_PAD.encode(envelope.encode().unwrap())
        }

        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let signing_key = SigningKey::random(&mut OsRng);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        let nonce = [7; 32];
        let payload = signed_payload(
            &signing_key,
            call,
            route.membership_epoch,
            caller_device,
            peer_device,
            nonce,
            b"share",
        );
        hub.relay_verified_control(call, caller, peer, route, nonce, payload.clone())
            .unwrap();
        hub.relay_verified_control(call, caller, peer, route, nonce, payload)
            .unwrap();
        let changed = signed_payload(
            &signing_key,
            call,
            route.membership_epoch,
            caller_device,
            peer_device,
            nonce,
            b"changed",
        );
        assert_eq!(
            hub.relay_verified_control(call, caller, peer, route, nonce, changed),
            Err(HubError::InvalidInput)
        );
        assert_eq!(
            hub.poll(peer_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            1
        );
    }

    #[test]
    fn verified_relay_drops_context_snapshot_after_membership_changes() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let other = id(3);
        let other_device = id(33);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device]), (other, vec![other_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        let stale_route = hub
            .control_route(call, caller, caller_device, peer)
            .unwrap();
        accept_and_setup(&hub, call, other, other_device);
        assert_eq!(
            hub.relay_verified_control(
                call,
                caller,
                peer,
                stale_route,
                [8; 32],
                URL_SAFE_NO_PAD.encode(b"signed")
            ),
            Err(HubError::InvalidState)
        );
    }

    #[test]
    fn routes_opaque_signed_key_material_only_to_the_named_active_member() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let target = id(2);
        let target_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(target, vec![target_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, target, target_device);
        hub.poll(target_device).unwrap();
        let signed_control = "c2lnbmVkLXB1YmxpYy1zaGFyZQ".to_string();
        hub.relay_control(call, caller, caller_device, target, signed_control.clone())
            .unwrap();
        hub.relay_control(call, caller, caller_device, target, signed_control)
            .unwrap();
        let routed = hub.poll(target_device).unwrap();
        assert_eq!(
            routed
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            1
        );
        let event = routed
            .into_iter()
            .find(|event| event.kind == EventKind::Control)
            .unwrap();
        assert_eq!(event.kind, EventKind::Control);
        assert_eq!(event.sender_user_id, Some(caller));
        assert_eq!(event.sender_device_id, Some(caller_device));
        assert_eq!(
            event.control_payload_b64.as_deref(),
            Some("c2lnbmVkLXB1YmxpYy1zaGFyZQ")
        );
        assert_eq!(
            hub.poll(caller_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            0
        );
        assert_eq!(
            hub.relay_control(call, target, id(99), caller, "eA".into()),
            Err(HubError::WrongDevice)
        );
        hub.end(call, caller, caller_device).unwrap();
        assert_eq!(hub.state.lock().unwrap().replayed_control_count, 0);
    }

    #[test]
    fn relay_rejects_noncanonical_or_oversized_control_envelopes() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let target = id(2);
        let target_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(target, vec![target_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, target, target_device);
        hub.poll(target_device).unwrap();
        assert_eq!(
            hub.relay_control(call, caller, caller_device, target, "not base64!".into()),
            Err(HubError::InvalidInput)
        );
        let oversized = URL_SAFE_NO_PAD.encode(vec![7_u8; MAX_CALL_CONTROL_BYTES + 1]);
        assert_eq!(
            hub.relay_control(call, caller, caller_device, target, oversized),
            Err(HubError::InvalidInput)
        );
        assert_eq!(hub.poll(target_device).unwrap().len(), 0);
    }

    #[test]
    fn two_party_prejoin_controls_gate_setup_on_both_directional_shares_and_confirmations() {
        let hub = CallHub::new(8);
        let call = id(801);
        let caller = id(1);
        let caller_device = id(11);
        let callee = id(2);
        let callee_device = id(22);
        hub.create_with_id(
            call,
            caller,
            caller_device,
            vec![(callee, vec![callee_device])],
            MediaMode::Audio,
        )
        .unwrap();
        hub.accept(call, callee, callee_device).unwrap();

        let (callee_user, caller_to_callee) = hub
            .prejoin_control_route(call, caller, caller_device, callee_device)
            .unwrap();
        let (caller_user, callee_to_caller) = hub
            .prejoin_control_route(call, callee, callee_device, caller_device)
            .unwrap();
        assert_eq!(callee_user, callee);
        assert_eq!(caller_user, caller);
        assert_eq!(
            hub.prejoin_control_route(call, caller, id(99), callee_device),
            Err(HubError::WrongDevice),
        );
        use p256::ecdsa::{signature::Signer, SigningKey};
        use rand_core::OsRng;
        let control_signing_key = SigningKey::random(&mut OsRng);
        let transcript_key = SigningKey::random(&mut OsRng);
        let transcript_signature: p256::ecdsa::Signature = transcript_key.sign(b"test transcript");
        let transcript_der = transcript_signature.to_der().as_bytes().to_vec();
        let payload = |route: ControlRoute, nonce: [u8; 32], setup_body: CallSetupBody| {
            let (kind, phase, raw) = setup_body.encode().unwrap();
            let mut body = vec![serein_core::call_control::CALL_SETUP_BODY_VERSION, phase];
            body.extend_from_slice(&raw);
            let signing_bytes = SignedCallControl::signing_bytes(
                kind,
                *call.as_bytes(),
                route.membership_epoch,
                *route.sender_device_id.as_bytes(),
                *route.recipient_device_id.as_bytes(),
                nonce,
                &body,
            )
            .unwrap();
            let signature: p256::ecdsa::Signature = control_signing_key.sign(&signing_bytes);
            let envelope = SignedCallControl::from_signed_parts(
                kind,
                *call.as_bytes(),
                route.membership_epoch,
                *route.sender_device_id.as_bytes(),
                *route.recipient_device_id.as_bytes(),
                nonce,
                body,
                signature.to_der().as_bytes().to_vec(),
            )
            .unwrap();
            URL_SAFE_NO_PAD.encode(envelope.encode().unwrap())
        };
        let public_share = |seed: u8| CallSetupBody::PublicShares {
            layer1: [seed; 32],
            layer2: [seed.wrapping_add(1); 32],
        };
        let transcript_signature = |hash: u8| CallSetupBody::TranscriptSignature {
            transcript_hash: [hash; 32],
            signature_der: transcript_der.clone(),
        };
        let confirmation = |seed: u8| {
            let mut tags = [0u8; 64];
            tags[..32].fill(seed);
            tags[32..].fill(seed.wrapping_add(1));
            CallSetupBody::KeyConfirmation(tags)
        };
        assert_eq!(
            hub.relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyConfirmation,
                ControlPayload {
                    nonce: [1; 32],
                    payload_b64: payload(caller_to_callee, [1; 32], confirmation(1)),
                },
            ),
            Err(HubError::InvalidState),
            "confirmation cannot precede both directional transcript signatures",
        );
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [2; 32],
                    payload_b64: payload(caller_to_callee, [2; 32], public_share(2)),
                },
            )
            .unwrap());
        assert!(
            !hub.relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [2; 32],
                    payload_b64: payload(caller_to_callee, [2; 32], public_share(2)),
                },
            )
            .unwrap(),
            "an exact signed retry is idempotent"
        );
        assert_eq!(
            hub.relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [2; 32],
                    payload_b64: payload(caller_to_callee, [2; 32], public_share(99)),
                },
            ),
            Err(HubError::InvalidInput),
            "a reused nonce cannot carry a changed payload",
        );
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [3; 32],
                    payload_b64: payload(callee_to_caller, [3; 32], public_share(3)),
                },
            )
            .unwrap());
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [4; 32],
                    payload_b64: payload(caller_to_callee, [4; 32], transcript_signature(42)),
                },
            )
            .unwrap());
        assert_eq!(
            hub.relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [5; 32],
                    payload_b64: payload(callee_to_caller, [5; 32], transcript_signature(43)),
                },
            ),
            Err(HubError::InvalidState),
            "both endpoints must sign the same canonical transcript hash",
        );
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyShare,
                ControlPayload {
                    nonce: [6; 32],
                    payload_b64: payload(callee_to_caller, [6; 32], transcript_signature(42)),
                },
            )
            .unwrap());
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyConfirmation,
                ControlPayload {
                    nonce: [7; 32],
                    payload_b64: payload(caller_to_callee, [7; 32], confirmation(7)),
                },
            )
            .unwrap());
        assert!(hub
            .relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyConfirmation,
                ControlPayload {
                    nonce: [8; 32],
                    payload_b64: payload(callee_to_caller, [8; 32], confirmation(8)),
                },
            )
            .unwrap());
        hub.complete_authenticated_setup(call, callee, callee_device)
            .unwrap();
        assert_eq!(
            hub.poll(callee_device)
                .unwrap()
                .iter()
                .filter(|event| event.kind == EventKind::Control)
                .count(),
            3
        );
        // Once both devices are joined there is no setup pair left to open.
        assert_eq!(
            hub.prejoin_control_route(call, caller, caller_device, callee_device),
            Err(HubError::WrongDevice)
        );
    }

    #[test]
    fn setup_completion_rejects_a_answer_claim_without_verified_relayed_confirmations() {
        let hub = CallHub::new(8);
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        hub.accept(call, id(2), id(22)).unwrap();
        assert_eq!(
            hub.complete_authenticated_setup(call, id(2), id(22)),
            Err(HubError::InvalidState)
        );
    }

    #[test]
    fn group_setup_pairs_a_pending_member_with_any_joined_device() {
        let hub = CallHub::new(8);
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22)]), (id(3), vec![id(33)])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(call, id(2), id(22)).unwrap();
        // The caller can open the setup pair with the pending member...
        assert!(hub
            .prejoin_control_route(call, id(1), id(11), id(22))
            .is_ok());
        // ...and so can the pending member, from its own side.
        assert!(hub
            .prejoin_control_route(call, id(2), id(22), id(11))
            .is_ok());
        // Two pending members may never pair with each other: only a joined
        // device can anchor a setup exchange.
        assert_eq!(
            hub.prejoin_control_route(call, id(2), id(22), id(33)),
            Err(HubError::WrongDevice)
        );
    }

    #[test]
    fn a_late_joiner_joins_only_after_setup_with_every_joined_peer() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, id(2), bob_device);
        hub.invite_to_active_call(call, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        hub.accept(call, id(3), kub_device).unwrap();
        let epoch_before = hub.call_epoch(call).unwrap();

        // Only the caller pair is done: the member must stay out of the room.
        {
            let mut state = hub.state.lock().unwrap();
            let current = state.calls.get_mut(&call).unwrap();
            for direction in [(alice_device, kub_device), (kub_device, alice_device)] {
                current.setup_key_shares.insert(direction);
                current
                    .setup_transcript_signatures
                    .insert(direction, [7; 32]);
                current.setup_key_confirmations.insert(direction);
            }
        }
        assert_eq!(
            hub.try_complete_authenticated_setup(call, id(3), kub_device),
            Ok(false)
        );
        assert_eq!(hub.call_epoch(call).unwrap(), epoch_before);
        assert!(!hub.poll(bob_device).unwrap().iter().any(|event| event.kind
            == EventKind::ParticipantJoined
            && event
                .participants
                .iter()
                .any(|participant| participant.user_id == id(3) && participant.joined)));

        // The second pair — with the peer already in the room — completes it.
        {
            let mut state = hub.state.lock().unwrap();
            let current = state.calls.get_mut(&call).unwrap();
            for direction in [(bob_device, kub_device), (kub_device, bob_device)] {
                current.setup_key_shares.insert(direction);
                current
                    .setup_transcript_signatures
                    .insert(direction, [8; 32]);
                current.setup_key_confirmations.insert(direction);
            }
        }
        assert_eq!(
            hub.try_complete_authenticated_setup(call, id(3), kub_device),
            Ok(true)
        );
        assert!(hub.call_epoch(call).unwrap() > epoch_before);
        assert!(hub
            .poll(alice_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::ParticipantJoined
                && event
                    .participants
                    .iter()
                    .any(|participant| participant.user_id == id(3)
                        && participant.device_id == Some(kub_device)
                        && participant.joined)));
        // Repeating the transition is a no-op, never a second epoch bump.
        let settled = hub.call_epoch(call).unwrap();
        assert_eq!(
            hub.try_complete_authenticated_setup(call, id(3), kub_device),
            Ok(false)
        );
        assert_eq!(hub.call_epoch(call).unwrap(), settled);
    }

    #[test]
    fn answer_claim_stays_connecting_until_authenticated_setup_completes() {
        assert_eq!(SETUP_TTL, Duration::from_secs(60));
        let hub = CallHub::default();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22), id(23)])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.accept(call, id(2), id(22)).unwrap();
        let connecting = hub.poll(id(11)).unwrap();
        assert_eq!(
            connecting.last().unwrap().kind,
            EventKind::ParticipantConnecting
        );
        assert!(!connecting
            .last()
            .unwrap()
            .participants
            .iter()
            .any(|p| p.user_id == id(2) && p.joined));
        assert_eq!(
            hub.complete_authenticated_setup(call, id(2), id(23)),
            Err(HubError::WrongDevice)
        );
        {
            let mut state = hub.state.lock().unwrap();
            let current = state.calls.get_mut(&call).unwrap();
            for direction in [
                (current.caller_device_id, id(22)),
                (id(22), current.caller_device_id),
            ] {
                current.setup_key_shares.insert(direction);
                current
                    .setup_transcript_signatures
                    .insert(direction, [1; 32]);
                current.setup_key_confirmations.insert(direction);
            }
        }
        assert_eq!(
            hub.complete_authenticated_setup(call, id(2), id(22)),
            Ok(())
        );
        let joined = hub.poll(id(11)).unwrap();
        assert_eq!(joined.last().unwrap().kind, EventKind::ParticipantJoined);
        assert!(joined
            .last()
            .unwrap()
            .participants
            .iter()
            .any(|p| p.user_id == id(2) && p.device_id == Some(id(22)) && p.joined));
        assert_eq!(joined.last().unwrap().membership_epoch, 2);
        assert_eq!(
            hub.complete_authenticated_setup(call, id(2), id(22)),
            Err(HubError::InvalidState)
        );
    }

    #[test]
    fn cancelling_one_answering_member_does_not_end_an_active_group_call() {
        let hub = CallHub::default();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22)]), (id(3), vec![id(33)])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, id(2), id(22));
        hub.accept(call, id(3), id(33)).unwrap();
        assert_eq!(
            hub.cancel_setup(call, id(3), id(34)),
            Err(HubError::WrongDevice)
        );
        hub.accept(call, id(3), id(33)).unwrap();
        hub.cancel_setup(call, id(3), id(33)).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        let events = hub.poll(id(22)).unwrap();
        let failed = events.last().unwrap();
        assert_eq!(failed.kind, EventKind::SetupFailed);
        assert_eq!(
            failed.membership_epoch, 2,
            "an unjoined device does not change the active epoch"
        );
        assert!(!failed.participants.iter().any(|p| p.user_id == id(3)));
        assert!(failed
            .participants
            .iter()
            .any(|p| p.user_id == id(2) && p.joined));
    }

    #[test]
    fn setup_deadline_removes_only_the_timed_out_invitee_from_an_active_group() {
        let hub = CallHub::default();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22)]), (id(3), vec![id(33)])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, id(2), id(22));
        hub.accept(call, id(3), id(33)).unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&id(3))
                .unwrap()
                .setup_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        hub.reap_expired().unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        assert_eq!(hub.call_epoch(call).unwrap(), 2);
        let events = hub.poll(id(22)).unwrap();
        assert!(events.iter().any(|event| event.kind == EventKind::Expired));
        assert!(!events
            .last()
            .unwrap()
            .participants
            .iter()
            .any(|p| p.user_id == id(3)));
        assert!(events
            .last()
            .unwrap()
            .participants
            .iter()
            .any(|p| p.user_id == id(2) && p.joined));
    }

    #[test]
    fn invitations_expire_after_the_product_two_minute_ring_window() {
        assert_eq!(INVITATION_TTL, Duration::from_secs(120));
        let hub = CallHub::default();
        let call_id = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let state = hub.state.lock().unwrap();
        let call = state.calls.get(&call_id).unwrap();
        assert_eq!(
            call.members.get(&id(2)).unwrap().invite_expires,
            Some(call.created + Duration::from_secs(120))
        );
    }

    #[test]
    fn concurrent_device_answers_have_exactly_one_winner() {
        let hub = std::sync::Arc::new(CallHub::default());
        let call_id = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22), id(23)])],
                MediaMode::Video,
            )
            .unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let workers = [id(22), id(23)].map(|device_id| {
            let hub = hub.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                hub.accept(call_id, id(2), device_id)
            })
        });
        barrier.wait();
        let results = workers.map(|worker| worker.join().unwrap());
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(HubError::InvalidState))
                .count(),
            1
        );
        let state = hub.state.lock().unwrap();
        let call = state.calls.get(&call_id).unwrap();
        assert_eq!(call.epoch, 1);
        assert!(matches!(
            call.members.get(&id(2)).unwrap().accepted_device,
            Some(device_id) if device_id == id(22) || device_id == id(23)
        ));
    }

    #[test]
    fn an_active_call_can_invite_a_new_contact_without_touching_the_epoch() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        let epoch_before = hub.call_epoch(call_id).unwrap();

        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();

        // Inviting is not joining: the epoch must not move yet.
        assert_eq!(hub.call_epoch(call_id).unwrap(), epoch_before);
        let invitee = hub.poll(kub_device).unwrap();
        assert!(invitee.iter().any(|event| event.kind == EventKind::Invite));
        let room = hub.poll(bob_device).unwrap();
        let announced = room
            .iter()
            .find(|event| event.kind == EventKind::ParticipantInvited)
            .expect("the room hears about the new invite");
        assert_eq!(announced.sender_user_id, Some(id(1)));
        assert!(announced
            .participants
            .iter()
            .any(|participant| participant.user_id == id(3) && !participant.joined));

        // Kub answers, completes authenticated setup, and the epoch advances.
        accept_and_setup(&hub, call_id, id(3), kub_device);
        assert!(hub.call_epoch(call_id).unwrap() > epoch_before);
        let joined = hub.poll(alice_device).unwrap();
        assert!(joined
            .iter()
            .any(|event| event.kind == EventKind::ParticipantJoined
                && event.participants.iter().any(|participant| {
                    participant.user_id == id(3)
                        && participant.device_id == Some(kub_device)
                        && participant.joined
                })));
        assert_eq!(hub.active_calls().unwrap(), 1);
    }

    #[test]
    fn an_active_call_cannot_be_grown_by_a_non_member_or_with_duplicates() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);

        // A stranger holding a live session cannot add anyone to this room.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(9), id(99), id(3), vec![kub_device]),
            Err(HubError::NotParticipant)
        );
        // An invited-but-not-joined device cannot grow the room either.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), bob_device, id(3), vec![kub_device]),
            Err(HubError::WrongDevice)
        );
        // The caller is already inside.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), alice_device, id(1), vec![kub_device]),
            Err(HubError::InvalidInput)
        );
        // Bob is already inside.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), alice_device, id(2), vec![kub_device]),
            Err(HubError::InvalidInput)
        );
        // A device that already holds a seat cannot take a second one.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![bob_device]),
            Err(HubError::InvalidInput)
        );
        // Malformed targets fail closed.
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), alice_device, id(3), Vec::new()),
            Err(HubError::InvalidInput)
        );
        assert_eq!(
            hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![Uuid::nil()]),
            Err(HubError::InvalidInput)
        );
        // Nothing above created a seat.
        assert!(hub.poll(kub_device).unwrap().is_empty());
    }

    #[test]
    fn the_original_caller_leaving_removes_only_that_member() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        accept_and_setup(&hub, call_id, id(3), kub_device);
        let epoch_with_three = hub.call_epoch(call_id).unwrap();

        hub.leave(call_id, id(1), alice_device).unwrap();
        assert_eq!(
            hub.active_calls().unwrap(),
            1,
            "the other two keep talking after the original caller leaves"
        );
        assert!(hub.call_epoch(call_id).unwrap() > epoch_with_three);
        let remaining = hub.poll(bob_device).unwrap();
        assert!(remaining
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));
        assert!(!remaining
            .iter()
            .any(|event| event.kind == EventKind::Ended || event.kind == EventKind::Expired));
        let kub = hub.poll(kub_device).unwrap();
        assert!(kub
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));
    }

    #[test]
    fn a_late_joiner_leaving_removes_only_that_member() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        accept_and_setup(&hub, call_id, id(3), kub_device);
        let epoch_with_three = hub.call_epoch(call_id).unwrap();

        hub.leave(call_id, id(3), kub_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1, "the pair keeps talking");
        assert!(hub.call_epoch(call_id).unwrap() > epoch_with_three);
        let pair = hub.poll(bob_device).unwrap();
        assert!(pair
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));
        assert!(!pair
            .iter()
            .any(|event| event.kind == EventKind::Ended || event.kind == EventKind::Expired));
    }

    #[test]
    fn reconnect_grace_announces_and_then_removes_only_the_offline_member() {
        let hub = CallHub::with_rejoin_grace(8, Duration::from_millis(40));
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        accept_and_setup(&hub, call_id, id(3), kub_device);
        let epoch_before = hub.call_epoch(call_id).unwrap();

        // Kub's transport drops: the room is told to show the reconnecting state
        // and nothing else changes yet.
        hub.note_device_disconnected(call_id, id(3), kub_device)
            .unwrap();
        assert_eq!(hub.call_epoch(call_id).unwrap(), epoch_before);
        let seen = hub.poll(bob_device).unwrap();
        let reconnecting = seen
            .iter()
            .find(|event| event.kind == EventKind::ParticipantReconnecting)
            .expect("peers learn the member is offline and waiting");
        assert_eq!(reconnecting.sender_user_id, Some(id(3)));

        // Kub comes back inside grace: the seat is kept and the epoch is stable.
        hub.note_device_reconnected(call_id, id(3), kub_device)
            .unwrap();
        assert_eq!(hub.call_epoch(call_id).unwrap(), epoch_before);
        assert!(hub
            .poll(bob_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::ParticipantReconnected));

        // Clear the invitee's earlier queue so the assertions below are exact.
        let before_drop = hub.poll(kub_device).unwrap();
        assert!(!before_drop
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));

        // Now Kub drops for good and never returns.
        hub.note_device_disconnected(call_id, id(3), kub_device)
            .unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(hub.active_calls().unwrap(), 1);
        let after = hub.poll(bob_device).unwrap();
        assert!(after
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));
        assert!(hub.call_epoch(call_id).unwrap() > epoch_before);
        let removed = hub.poll(kub_device).unwrap();
        assert_eq!(
            removed.len(),
            1,
            "the removed device is told it is out, and gets nothing else"
        );
        assert_eq!(removed[0].kind, EventKind::ParticipantLeft);
    }

    #[test]
    fn losing_the_caller_to_the_reconnect_grace_keeps_a_group_room_alive() {
        let hub = CallHub::with_rejoin_grace(8, Duration::from_millis(20));
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        accept_and_setup(&hub, call_id, id(3), kub_device);
        hub.note_device_disconnected(call_id, id(1), alice_device)
            .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            hub.active_calls().unwrap(),
            1,
            "a group continues without the original caller"
        );
        let remaining = hub.poll(bob_device).unwrap();
        assert!(remaining
            .iter()
            .any(|event| event.kind == EventKind::ParticipantLeft));
        assert!(!remaining.iter().any(|event| event.kind == EventKind::Ended));
    }

    #[test]
    fn losing_the_caller_to_the_reconnect_grace_ends_a_two_person_room() {
        let hub = CallHub::with_rejoin_grace(8, Duration::from_millis(20));
        let alice_device = id(11);
        let bob_device = id(22);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.note_device_disconnected(call_id, id(1), alice_device)
            .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(bob_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::Ended));
    }

    #[test]
    fn a_transport_drop_and_return_are_found_without_knowing_the_call() {
        // The QUIC dispatcher only knows the device, never which room it was in,
        // so both hooks scan the live rooms and report what reacted.
        let hub = CallHub::with_rejoin_grace(8, Duration::from_secs(5));
        let alice_device = id(11);
        let bob_device = id(22);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);

        // A device outside any room is a harmless no-op.
        assert_eq!(hub.note_device_disconnected_everywhere(id(9), id(99)), 0);

        assert_eq!(
            hub.note_device_disconnected_everywhere(id(2), bob_device),
            1
        );
        assert!(hub
            .poll(alice_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::ParticipantReconnecting
                && event.sender_user_id == Some(id(2))));
        // The room survives: the caller keeps the call open while grace runs.
        assert_eq!(hub.active_calls().unwrap(), 1);

        assert_eq!(hub.note_device_reconnected_everywhere(id(2), bob_device), 1);
        assert!(hub
            .poll(alice_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::ParticipantReconnected
                && event.sender_user_id == Some(id(2))));
        assert_eq!(hub.active_calls().unwrap(), 1);
        assert_eq!(
            hub.note_device_reconnected_everywhere(id(2), bob_device),
            0,
            "a device that is not offline has nothing to clear"
        );
    }

    #[test]
    fn a_security_violation_tears_down_the_whole_room_and_lists_every_device() {
        let hub = CallHub::default();
        let alice_device = id(11);
        let bob_device = id(22);
        let kub_device = id(33);
        let call_id = hub
            .create(
                id(1),
                alice_device,
                vec![(id(2), vec![bob_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), bob_device);
        hub.invite_to_active_call(call_id, id(1), alice_device, id(3), vec![kub_device])
            .unwrap();
        accept_and_setup(&hub, call_id, id(3), kub_device);

        let mut devices = hub.end_for_security_violation(call_id).unwrap();
        devices.sort();
        let mut expected = vec![alice_device, bob_device, kub_device];
        expected.sort();
        assert_eq!(devices, expected);
        assert_eq!(hub.active_calls().unwrap(), 0);
        for device in expected {
            assert!(hub
                .poll(device)
                .unwrap()
                .iter()
                .any(|event| event.kind == EventKind::SecurityEnded));
        }
        assert_eq!(
            hub.end_for_security_violation(call_id),
            Err(HubError::NotFound),
            "an already removed room cannot be torn down twice"
        );
    }

    #[test]
    fn declining_one_group_invite_does_not_end_the_established_call() {
        let hub = CallHub::default();
        let caller_device = id(11);
        let accepted_device = id(22);
        let pending_device = id(33);
        let call_id = hub
            .create(
                id(1),
                caller_device,
                vec![
                    (id(2), vec![accepted_device]),
                    (id(3), vec![pending_device]),
                ],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call_id, id(2), accepted_device);
        hub.decline(call_id, id(3), pending_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        let events = hub.poll(accepted_device).unwrap();
        let declined = events
            .iter()
            .rev()
            .find(|event| event.kind == EventKind::Declined)
            .unwrap();
        assert!(declined.participants.iter().any(|participant| {
            participant.user_id == id(2)
                && participant.device_id == Some(accepted_device)
                && participant.joined
        }));
        assert!(!declined
            .participants
            .iter()
            .any(|participant| participant.user_id == id(3)));
    }

    #[test]
    fn expired_invites_are_reaped_without_ending_an_accepted_group_member() {
        let hub = CallHub::default();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22)]), (id(3), vec![id(33)])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, id(2), id(22));
        {
            let mut state = hub.state.lock().unwrap();
            state
                .calls
                .get_mut(&call)
                .unwrap()
                .members
                .get_mut(&id(3))
                .unwrap()
                .invite_expires = Some(Instant::now() - Duration::from_secs(1));
        }
        hub.reap_expired().unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        let events = hub.poll(id(22)).unwrap();
        assert!(events.iter().any(|event| event.kind == EventKind::Expired));
    }

    #[test]
    fn hard_expiry_removes_call_even_when_notification_queues_are_full() {
        let hub = CallHub::default();
        let caller_device = id(11);
        let peer_device = id(22);
        let call_id = hub
            .create(
                id(1),
                caller_device,
                vec![(id(2), vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            let call = state.calls.get_mut(&call_id).unwrap();
            call.created = Instant::now() - CALL_TTL - Duration::from_secs(1);
            let expired = make_event(call, EventKind::Expired);
            for device in [caller_device, peer_device] {
                let added = {
                    let queue = state.events.entry(device).or_default();
                    let added = MAX_EVENTS_PER_DEVICE.saturating_sub(queue.len());
                    for _ in 0..added {
                        queue.push_back(QueuedEvent {
                            event: expired.clone(),
                            queued_at: Instant::now(),
                            charge_bytes: MAX_EVENT_BASE_BYTES,
                        });
                    }
                    added
                };
                state.queued_events += added;
                state.queued_bytes += added * MAX_EVENT_BASE_BYTES;
            }
        }

        hub.reap_expired().unwrap();

        assert_eq!(hub.active_calls().unwrap(), 0);
        let state = hub.state.lock().unwrap();
        assert!(!state.calls.contains_key(&call_id));
        assert_eq!(state.events[&caller_device].len(), MAX_EVENTS_PER_DEVICE);
        assert_eq!(state.events[&peer_device].len(), MAX_EVENTS_PER_DEVICE);
    }

    #[test]
    fn stale_queued_events_are_reaped_and_release_global_byte_budget() {
        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        assert_eq!(hub.poll(id(11)).unwrap()[0].kind, EventKind::Calling);
        {
            let mut state = hub.state.lock().unwrap();
            let queue = state.events.get_mut(&id(22)).unwrap();
            queue.front_mut().unwrap().queued_at =
                Instant::now() - EVENT_TTL - Duration::from_secs(1);
        }
        hub.reap_expired().unwrap();
        assert!(hub
            .poll(id(22))
            .unwrap()
            .iter()
            .all(|event| event.call_id != call));
        let state = hub.state.lock().unwrap();
        assert_eq!(state.queued_events, 0);
        assert_eq!(state.queued_bytes, 0);
    }

    #[test]
    fn revoking_a_joined_device_updates_epoch_or_ends_when_host_is_revoked() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let peer_device = id(22);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Video,
            )
            .unwrap();
        accept_and_setup(&hub, call, peer, peer_device);
        hub.poll(caller_device).unwrap();
        hub.revoke_device(peer_device).unwrap();
        let left = hub.poll(caller_device).unwrap().pop().unwrap();
        assert_eq!(left.kind, EventKind::Ended);
        assert_eq!(left.membership_epoch, 3);
        assert_eq!(hub.active_calls().unwrap(), 0);

        let second = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![peer_device])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.revoke_device(caller_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(peer_device)
            .unwrap()
            .iter()
            .any(|event| event.call_id == second && event.kind == EventKind::Ended));
    }

    #[test]
    fn authorization_roster_excludes_caller_and_is_stably_sorted() {
        let hub = CallHub::default();
        let call = hub
            .create(
                id(9),
                id(19),
                vec![(id(8), vec![id(18)]), (id(2), vec![id(12)])],
                MediaMode::Video,
            )
            .unwrap();
        assert_eq!(
            hub.authorization_roster(call).unwrap(),
            (id(9), vec![id(2), id(8)])
        );
    }

    #[test]
    fn revoked_relationship_ends_the_group_and_notifies_every_member() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let first = id(2);
        let first_device = id(22);
        let second = id(3);
        let second_device = id(33);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(first, vec![first_device]), (second, vec![second_device])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, first, first_device);
        accept_and_setup(&hub, call, second, second_device);
        for device in [caller_device, first_device, second_device] {
            hub.poll(device).unwrap();
        }
        hub.revoke_relationship(first, second).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        for device in [caller_device, first_device, second_device] {
            assert!(hub
                .poll(device)
                .unwrap()
                .iter()
                .any(|event| event.call_id == call && event.kind == EventKind::Ended));
        }
    }

    #[test]
    fn revoking_one_member_device_notifies_its_other_active_devices() {
        let hub = CallHub::default();
        let caller = id(1);
        let caller_device = id(11);
        let peer = id(2);
        let revoked_device = id(22);
        let remaining_device = id(23);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(peer, vec![revoked_device, remaining_device])],
                MediaMode::Video,
            )
            .unwrap();
        hub.revoke_device(revoked_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(remaining_device)
            .unwrap()
            .iter()
            .any(|event| event.call_id == call && event.kind == EventKind::Ended));
        assert!(hub
            .poll(caller_device)
            .unwrap()
            .iter()
            .any(|event| event.call_id == call && event.kind == EventKind::Ended));
    }

    #[test]
    fn rejects_wrong_device_duplicate_member_and_membership_spoofing() {
        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        assert_eq!(hub.accept(call, id(2), id(99)), Err(HubError::WrongDevice));
        assert_eq!(
            hub.accept(call, id(3), id(33)),
            Err(HubError::NotParticipant)
        );
        assert_eq!(
            hub.create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22)]), (id(2), vec![id(23)])],
                MediaMode::Audio
            ),
            Err(HubError::InvalidInput)
        );
    }
    #[test]
    fn caller_receives_authorized_calling_ack_and_can_end_before_answer() {
        let hub = CallHub::default();
        let caller = id(801);
        let caller_device = id(811);
        let invitee = id(802);
        let invitee_device = id(812);
        let call = hub
            .create(
                caller,
                caller_device,
                vec![(invitee, vec![invitee_device])],
                MediaMode::Audio,
            )
            .unwrap();

        let caller_events = hub.poll(caller_device).unwrap();
        assert_eq!(caller_events.len(), 1);
        assert_eq!(caller_events[0].kind, EventKind::Calling);
        let invitee_events = hub.poll(invitee_device).unwrap();
        assert_eq!(invitee_events.len(), 1);
        assert_eq!(invitee_events[0].kind, EventKind::Invite);

        let route = hub
            .caller_end_route(call, caller, caller_device, invitee, invitee_device)
            .unwrap();
        assert_eq!(route.membership_epoch, 1);
        assert_eq!(route.sender_device_id, caller_device);
        assert_eq!(route.recipient_device_id, invitee_device);
        assert_eq!(
            hub.caller_end_route(call, invitee, invitee_device, caller, caller_device),
            Err(HubError::WrongDevice)
        );
        hub.end(call, caller, caller_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
        assert!(hub
            .poll(invitee_device)
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::Ended));

        let answered = hub
            .create(
                caller,
                caller_device,
                vec![(invitee, vec![invitee_device])],
                MediaMode::Audio,
            )
            .unwrap();
        hub.poll(caller_device).unwrap();
        hub.poll(invitee_device).unwrap();
        hub.accept(answered, invitee, invitee_device).unwrap();
        let route = hub
            .caller_end_route(answered, caller, caller_device, invitee, invitee_device)
            .unwrap();
        assert_eq!(route.recipient_device_id, invitee_device);
        hub.end(answered, caller, caller_device).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 0);
    }

    #[test]
    fn group_epoch_changes_for_join_and_leave_but_not_decline() {
        let hub = CallHub::default();
        let caller = id(1);
        let d1 = id(11);
        let a = id(2);
        let da = id(22);
        let b = id(3);
        let db = id(33);
        let call = hub
            .create(
                caller,
                d1,
                vec![(a, vec![da]), (b, vec![db])],
                MediaMode::Audio,
            )
            .unwrap();
        accept_and_setup(&hub, call, a, da);
        let e = hub
            .poll(d1)
            .unwrap()
            .into_iter()
            .find(|e| e.kind == EventKind::ParticipantJoined)
            .unwrap();
        assert_eq!(e.membership_epoch, 2);
        hub.decline(call, b, db).unwrap();
        let e = hub
            .poll(d1)
            .unwrap()
            .into_iter()
            .find(|e| e.kind == EventKind::Declined)
            .unwrap();
        assert_eq!(e.membership_epoch, 2);
        hub.leave(call, a, da).unwrap();
        let ended = hub
            .poll(d1)
            .unwrap()
            .into_iter()
            .find(|e| e.kind == EventKind::Ended)
            .unwrap();
        assert_eq!(ended.membership_epoch, 3);
        assert_eq!(hub.active_calls().unwrap(), 0);
    }
    #[test]
    fn enforces_participant_and_call_limits() {
        assert_eq!(
            CallHub::new(0).create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio),
            Err(HubError::Capacity)
        );
        let hub = CallHub::default();
        let targets = (2..=MAX_CALL_PARTICIPANTS as u128 + 1)
            .map(|n| (id(n), vec![id(100 + n)]))
            .collect();
        assert_eq!(
            hub.create(id(1), id(11), targets, MediaMode::Audio),
            Err(HubError::InvalidInput)
        );
    }

    // ------------------------------------------------------------ push ringing tests

    #[test]
    fn an_unregistered_device_is_never_woken() {
        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        // Only the invited account's device is a candidate; the caller is already in.
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].device_id, id(22));
        assert!(!plan[0].is_push());
        assert_eq!(plan[0].suppression(), Some(RingSuppression::NoPushEndpoint));
        assert_eq!(plan[0].nonce_b64, None);
    }

    #[test]
    fn a_registered_phone_is_woken_with_an_opaque_nonce() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].platform, Some(PushPlatform::Android));
        assert!(plan[0].is_push());
        assert_eq!(plan[0].suppression(), None);
        let nonce = plan[0].nonce_b64.clone().unwrap();
        // The payload names no account and no call: it is version, kind and a nonce.
        let raw = URL_SAFE_NO_PAD.decode(nonce.as_bytes()).unwrap();
        assert_eq!(raw.len(), 16);
        let mut nonce_bytes = [0_u8; 16];
        nonce_bytes.copy_from_slice(&raw);
        assert_eq!(hub.claim_ring(id(22), &nonce_bytes), Ok(call));
        // The same nonce is stable for the invitation, so a retry does not mint a new one.
        let again = hub.begin_ringing(call).unwrap();
        assert_eq!(again[0].nonce_b64, plan[0].nonce_b64);
    }

    #[test]
    fn a_push_nonce_does_not_work_for_another_device_or_call() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Ios)
            .unwrap();
        hub.register_push_endpoint(id(33), PushPlatform::Ios)
            .unwrap();
        let first = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let second = hub
            .create(id(3), id(31), vec![(id(2), vec![id(33)])], MediaMode::Audio)
            .unwrap();
        let nonce_of = |call: Uuid| {
            let plan = hub.begin_ringing(call).unwrap();
            let raw = URL_SAFE_NO_PAD
                .decode(plan[0].nonce_b64.clone().unwrap().as_bytes())
                .unwrap();
            let mut bytes = [0_u8; 16];
            bytes.copy_from_slice(&raw);
            bytes
        };
        let first_nonce = nonce_of(first);
        let second_nonce = nonce_of(second);
        assert_ne!(first_nonce, second_nonce);
        assert_eq!(hub.claim_ring(id(22), &first_nonce), Ok(first));
        // The wrong device cannot use a nonce it did not receive.
        assert_eq!(
            hub.claim_ring(id(33), &first_nonce),
            Err(HubError::NotFound)
        );
        // A zero nonce is never a capability.
        assert_eq!(
            hub.claim_ring(id(22), &[0_u8; 16]),
            Err(HubError::InvalidInput)
        );
        // A nonce for a call this device was not invited to resolves to nothing.
        assert_eq!(
            hub.claim_ring(id(22), &second_nonce),
            Err(HubError::NotFound)
        );
    }

    #[test]
    fn a_nonce_stops_working_once_the_invitation_is_decided() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let raw = URL_SAFE_NO_PAD
            .decode(
                hub.begin_ringing(call).unwrap()[0]
                    .nonce_b64
                    .clone()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        let mut nonce = [0_u8; 16];
        nonce.copy_from_slice(&raw);
        assert_eq!(hub.claim_ring(id(22), &nonce), Ok(call));
        hub.decline(call, id(2), id(22)).unwrap();
        assert_eq!(hub.claim_ring(id(22), &nonce), Err(HubError::NotFound));
    }

    #[test]
    fn an_account_inside_another_call_is_not_rung_for_a_second_one() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let first = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let second = hub
            .create(id(3), id(31), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        // Both invitations may ring while both are only pending: neither has been
        // answered, so the account is not busy yet.
        assert!(hub.begin_ringing(first).unwrap()[0].is_push());
        assert!(hub.begin_ringing(second).unwrap()[0].is_push());
        // Answering one withdraws the other, so the second call is gone entirely and
        // there is nothing left to ring. The account-level rules in the shared core are
        // the second line of defence for a race the withdrawal has not caught yet.
        accept_and_setup(&hub, first, id(2), id(22));
        assert_eq!(hub.begin_ringing(second), Err(HubError::NotFound));
        // And the call that was answered has no ringing candidate left at all.
        assert_eq!(hub.begin_ringing(first).unwrap(), Vec::new());
    }

    #[test]
    fn the_device_that_answered_is_removed_from_the_ringing_set() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        hub.register_push_endpoint(id(23), PushPlatform::Ios)
            .unwrap();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22), id(23)])],
                MediaMode::Audio,
            )
            .unwrap();
        assert_eq!(hub.begin_ringing(call).unwrap().len(), 2);
        // Answering claims the seat, so this account must not be woken again for the
        // same call — including its *other* device, which gets SeatTaken instead.
        hub.accept(call, id(2), id(22)).unwrap();
        assert_eq!(hub.begin_ringing(call).unwrap(), Vec::new());
    }

    #[test]
    fn platforms_that_cannot_be_woken_are_suppressed_not_guessed() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Browser)
            .unwrap();
        hub.register_push_endpoint(id(23), PushPlatform::DesktopCompanion)
            .unwrap();
        let call = hub
            .create(
                id(1),
                id(11),
                vec![(id(2), vec![id(22), id(23)])],
                MediaMode::Audio,
            )
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        assert_eq!(plan.len(), 2);
        for entry in &plan {
            if entry.platform == Some(PushPlatform::Browser) {
                // A live tab's worker can be woken, so a browser is pushed now; only a tab
                // that never registered an endpoint is suppressed.
                assert!(entry.is_push(), "{entry:?} must be pushed");
                continue;
            }
            assert!(!entry.is_push(), "{entry:?} must not be pushed");
            // The companion learns about an invite from its own session, so a push is noise.
            // That is a different reason from "no path at all", and the log has to say which.
            assert_eq!(entry.suppression(), Some(RingSuppression::WakeNeedsLiveApp));
        }
    }

    #[test]
    fn a_browser_with_a_subscription_is_rung_because_web_push_made_it_reachable() {
        // Before Web Push existed this platform was refused at the door. It is now reachable
        // *while its worker is alive*, so the hub must plan a push for it — and the delivery
        // path must accept a browser device instead of rejecting the platform outright.
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Browser)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].is_push(), "{:?}", plan[0]);
        assert_eq!(plan[0].platform, Some(PushPlatform::Browser));
    }

    #[test]
    fn a_woken_device_redeems_its_nonce_and_receives_the_invitation_it_was_never_sent() {
        // The whole point of a wake-up. The callee's device was asleep, so it has no hub
        // connection and `poll` has nothing for it: the invite event was burned on a queue
        // nobody is reading. A claim must therefore return the call *and* the invitation, or
        // the phone rings with nothing to show and the user cannot answer.
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Video)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        assert!(plan[0].is_push(), "{:?}", plan[0]);
        let nonce_b64 = plan[0]
            .nonce_b64
            .clone()
            .expect("a pushed device is given a nonce");
        let nonce: [u8; 16] = URL_SAFE_NO_PAD
            .decode(&nonce_b64)
            .unwrap()
            .try_into()
            .expect("the nonce is 16 bytes");

        // The sleeping device claims over its own session and learns the call.
        assert_eq!(hub.claim_ring(id(22), &nonce), Ok(call));
        let invitation = hub
            .claimable_invitation(id(22), call)
            .expect("a woken device is entitled to the invitation it was woken for");
        // The same shape a connected device would have received.
        assert_eq!(invitation.kind, EventKind::Invite);
        assert_eq!(invitation.call_id, call);
        assert_eq!(invitation.caller_user_id, id(1));
        assert_eq!(invitation.media_mode, MediaMode::Video);
        assert!(
            invitation.relay_nonce_b64.len() >= 16,
            "the call's relay nonce travels with it"
        );
        // Who is calling comes from `caller_user_id`; `participants` lists the invitees. The
        // woken account must be in it, or an app cannot tell this invitation is its own.
        assert_eq!(invitation.caller_device_id, id(11));
        assert!(
            invitation.participants.iter().any(|p| p.user_id == id(2)),
            "the invited account must be named in the invitation"
        );

        // A different device of the same account cannot use that nonce, and the invitation is
        // not visible to it either: the record is bound to the device that was rung.
        assert_eq!(hub.claim_ring(id(23), &nonce), Err(HubError::NotFound));
        assert!(hub.claimable_invitation(id(23), call).is_none());

        // Retry-safety, on purpose. The delivered record is dropped once it has been used, but
        // the device's live invitation still carries the same nonce, so a client that lost the
        // response to its first claim can ask again and get the same call instead of a 404 that
        // would leave it showing nothing. The single-use promise is about the *stored* payload
        // (a captured push cannot be replayed by another device, which the check above proves);
        // it is not worth losing a real ring to make a retry fail.
        assert!(hub.forget_delivered_ring(id(22), call));
        assert_eq!(hub.claim_ring(id(22), &nonce), Ok(call));
        assert!(
            !hub.forget_delivered_ring(id(22), call),
            "a second redemption finds nothing"
        );
    }

    #[test]
    fn a_delivered_ring_dies_with_its_invitation() {
        // A stored nonce must not outlive the call it names. Otherwise a push captured days
        // ago would still resolve, and a phone could be made to ring for a call that ended.
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        let nonce: [u8; 16] = URL_SAFE_NO_PAD
            .decode(plan[0].nonce_b64.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(hub.claim_ring(id(22), &nonce), Ok(call));
        // The caller hangs up before the callee answers.
        hub.end(call, id(1), id(11)).unwrap();
        assert_eq!(hub.claim_ring(id(22), &nonce), Err(HubError::NotFound));
        assert!(hub.claimable_invitation(id(22), call).is_none());
    }

    #[test]
    fn a_platform_with_no_wake_path_at_all_is_still_cannot_wake() {
        // An unknown platform never registers an endpoint, so the hub sees no endpoint at all
        // and suppresses with `no_push_endpoint` — the fail-closed case. `cannot_wake` remains
        // for a registered platform whose wake support is `None`, which is now only reachable
        // through a direct fact; prove the decision table still says so.
        use serein_core::push_ringing::{ring_decision, RingDecision, RingFacts, WakeSupport};
        let facts = RingFacts {
            invite_pending: true,
            device_holds_seat: false,
            account_busy_elsewhere: false,
            device_in_other_call: false,
            push_endpoint_registered: true,
            wake_support: WakeSupport::None,
            pushes_in_window: 0,
        };
        assert_eq!(
            ring_decision(&facts),
            RingDecision::Suppress(RingSuppression::CannotWake)
        );
    }

    #[test]
    fn ringing_one_device_repeatedly_is_rate_limited() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        for attempt in 0..3 {
            let plan = hub.begin_ringing(call).unwrap();
            assert!(plan[0].is_push(), "attempt {attempt} must push");
        }
        let plan = hub.begin_ringing(call).unwrap();
        assert!(!plan[0].is_push());
        assert_eq!(plan[0].suppression(), Some(RingSuppression::RateLimited));
    }

    #[test]
    fn a_revoked_device_loses_its_wake_credential() {
        let hub = CallHub::default();
        hub.register_push_endpoint(id(22), PushPlatform::Android)
            .unwrap();
        assert_eq!(
            hub.push_endpoint_platform(id(22)),
            Some(PushPlatform::Android)
        );
        hub.revoke_device(id(22)).unwrap();
        assert_eq!(hub.push_endpoint_platform(id(22)), None);
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        let plan = hub.begin_ringing(call).unwrap();
        assert_eq!(plan[0].suppression(), Some(RingSuppression::NoPushEndpoint));
    }

    #[test]
    fn ringing_a_call_that_does_not_exist_is_refused() {
        let hub = CallHub::default();
        assert_eq!(hub.begin_ringing(id(9)), Err(HubError::NotFound));
        assert_eq!(
            hub.register_push_endpoint(Uuid::nil(), PushPlatform::Android),
            Err(HubError::InvalidInput)
        );
    }

    #[test]
    fn staged_room_epoch_commits_only_with_every_grant_and_readiness_proof() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        use rand_core::OsRng;
        use serein_core::call_room_candidate::{
            room_bootstrap_commitment, RoomMember, RoomTrackRoute,
        };
        use serein_core::call_room_control::{
            RoomCandidateAnnouncement, RoomCommitBody, RoomKeyEnvelopeBody, RoomReadyBody,
        };
        use serein_core::call_room_keys::ROOM_SEALED_KEYS_BYTES;

        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        accept_and_setup(&hub, call, id(2), id(22));
        let epoch_before = hub.call_epoch(call).unwrap();

        let alice_key = SigningKey::random(&mut OsRng);
        let bob_key = SigningKey::random(&mut OsRng);
        let public = |key: &SigningKey| -> [u8; 65] {
            key.verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap()
        };
        let alice_pub = public(&alice_key);
        let bob_pub = public(&bob_key);
        let alice_member = RoomMember {
            account: *id(1).as_bytes(),
            device: *id(11).as_bytes(),
            signing_fingerprint: Sha256::digest(alice_pub).into(),
        };
        let bob_member = RoomMember {
            account: *id(2).as_bytes(),
            device: *id(22).as_bytes(),
            signing_fingerprint: Sha256::digest(bob_pub).into(),
        };
        let roster = vec![alice_member, bob_member];
        let predecessor_commitment =
            room_bootstrap_commitment(*call.as_bytes(), epoch_before, &roster).unwrap();
        let predecessor = RoomEpochTip {
            epoch: epoch_before,
            commitment: predecessor_commitment,
        };
        let target_epoch = epoch_before + 1;
        let routes = vec![
            RoomTrackRoute {
                sender: *id(11).as_bytes(),
                kind: 1,
                profile: 1,
                recipients: vec![*id(22).as_bytes()],
            },
            RoomTrackRoute {
                sender: *id(22).as_bytes(),
                kind: 1,
                profile: 1,
                recipients: vec![*id(11).as_bytes()],
            },
        ];
        let announcement = RoomCandidateAnnouncement {
            predecessor,
            target_epoch,
            roster: roster.clone(),
            routes,
        };
        let tip = hub
            .stage_room_candidate(call, id(1), id(11), predecessor, &announcement)
            .unwrap();
        // Staging must never advance the active media epoch.
        assert_eq!(hub.call_epoch(call).unwrap(), epoch_before);
        assert_eq!(hub.room_tip(call).unwrap(), None);

        // A competing candidate from the same predecessor is refused while one is staged.
        let mut fork = announcement.clone();
        fork.target_epoch = target_epoch + 1;
        assert_eq!(
            hub.stage_room_candidate(call, id(1), id(11), predecessor, &fork),
            Err(HubError::InvalidState)
        );

        let commit = RoomCommitBody {
            predecessor,
            target: tip,
        };
        assert_eq!(
            hub.commit_room_stage(call, id(1), id(11), id(22), &commit, "YQ".to_owned()),
            Err(HubError::InvalidState),
            "commit is refused before every device proves readiness and every grant is recorded"
        );

        let grant =
            |sender: Uuid, recipient_key: &SigningKey, target_epoch: u64, commitment: [u8; 32]| {
                // The hub records only the pair receipt and checks the sealed envelope's
                // public header (version, epoch, sender, roster digest) for consistency.
                let mut sealed = vec![0u8; ROOM_SEALED_KEYS_BYTES];
                sealed[0] = serein_core::call_room_keys::ROOM_KEY_VERSION;
                sealed[1..9].copy_from_slice(&target_epoch.to_be_bytes());
                sealed[9..25].copy_from_slice(sender.as_bytes());
                sealed[25..57].copy_from_slice(&commitment);
                let _ = recipient_key;
                RoomKeyEnvelopeBody {
                    target_epoch,
                    commitment,
                    sender_device_id: *sender.as_bytes(),
                    envelope: sealed,
                }
            };
        let alice_to_bob = grant(id(11), &bob_key, target_epoch, tip.commitment);
        let bob_to_alice = grant(id(22), &alice_key, target_epoch, tip.commitment);
        hub.record_room_key_grant(call, id(1), id(11), id(22), &alice_to_bob)
            .unwrap();
        hub.record_room_key_grant(call, id(2), id(22), id(11), &bob_to_alice)
            .unwrap();
        let ready_body = |key: &SigningKey, device: Uuid| {
            let signature: p256::ecdsa::Signature =
                key.sign(&serein_core::call_room_candidate::room_ready_signing_bytes(
                    &tip.commitment,
                    device.as_bytes(),
                ));
            RoomReadyBody {
                target_epoch,
                commitment: tip.commitment,
                signature: signature.to_bytes().into(),
            }
        };
        let alice_ready = ready_body(&alice_key, id(11));
        let bob_ready = ready_body(&bob_key, id(22));
        hub.record_room_ready(call, id(1), id(11), &alice_ready)
            .unwrap();
        // One device's proof is not enough; the commit must still fail closed.
        assert_eq!(
            hub.commit_room_stage(call, id(1), id(11), id(22), &commit, "YQ".to_owned()),
            Err(HubError::InvalidState)
        );
        hub.record_room_ready(call, id(2), id(22), &bob_ready)
            .unwrap();
        hub.commit_room_stage(call, id(1), id(11), id(22), &commit, "YQ".to_owned())
            .unwrap();
        assert_eq!(hub.call_epoch(call).unwrap(), target_epoch);
        assert_eq!(hub.room_tip(call).unwrap(), Some(tip));
        // A retransmission of the same signed commit to another roster device
        // is idempotent and does not advance the epoch again.
        hub.commit_room_stage(call, id(1), id(11), id(22), &commit, "YQ".to_owned())
            .unwrap();
        assert_eq!(hub.call_epoch(call).unwrap(), target_epoch);
        assert_eq!(hub.room_tip(call).unwrap(), Some(tip));
        // A commit must never be accepted with the sender as recipient.
        assert_eq!(
            hub.commit_room_stage(call, id(1), id(11), id(11), &commit, "YQ".to_owned()),
            Err(HubError::WrongDevice)
        );
        assert!(hub
            .poll(id(22))
            .unwrap()
            .iter()
            .any(|event| event.kind == EventKind::Control));

        // Sender-key room media fan-out: one signed recipient-free frame from
        // device 11 is queued for the committed route's recipient (22), and a
        // frame claiming a different sender is refused.
        let mut frame = Vec::new();
        frame.push(serein_core::call_room_keys::ROOM_FRAME_VERSION);
        frame.push(8);
        frame.extend_from_slice(&[0x30; 8]); // placeholder signature shape
        let mut header = [0u8; serein_core::call_room_media::ROOM_FRAME_HEADER_BYTES];
        header[0] = serein_core::call_room_media::ROOM_FRAME_HEADER_VERSION;
        header[1] = 1;
        header[2..4].copy_from_slice(&1u16.to_be_bytes());
        header[4..20].copy_from_slice(call.as_bytes());
        header[20..28].copy_from_slice(&target_epoch.to_be_bytes());
        header[28..60].copy_from_slice(&tip.commitment);
        header[60..76].copy_from_slice(id(11).as_bytes());
        header[76..84].copy_from_slice(&0u64.to_be_bytes());
        header[84..88].copy_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&header);
        frame
            .extend_from_slice(&[0x55; 1 + 2 * serein_core::call_room_media::ROOM_FRAME_TAG_BYTES]);
        let routed = hub
            .relay_room_media_frame(RoomRoutedFrame {
                call_id: call,
                membership_epoch: target_epoch,
                sender_device_id: id(11),
                sender_user_id: id(1),
                media_kind: 1,
                codec_profile: 1,
                sequence: 0,
                ciphertext: frame.clone(),
            })
            .unwrap();
        assert!(routed);
        let delivered = hub.poll_room_media_frames(id(22), 1).unwrap();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].ciphertext, frame);
        // Replaying the identical sequence is dropped idempotently.
        assert!(!hub
            .relay_room_media_frame(RoomRoutedFrame {
                call_id: call,
                membership_epoch: target_epoch,
                sender_device_id: id(11),
                sender_user_id: id(1),
                media_kind: 1,
                codec_profile: 1,
                sequence: 0,
                ciphertext: frame,
            })
            .unwrap());

        // A pending third invitee's cancel_setup must preserve committed room_routes
        // and leave the established call intact.
        assert!(hub
            .invite_to_active_call_from_device(call, id(1), id(11), id(3), vec![id(33)], id(33))
            .is_ok());
        assert_eq!(
            hub.invite_to_active_call_from_device(
                call,
                id(1),
                id(11),
                id(4),
                vec![id(44), id(44)],
                id(44),
            ),
            Err(HubError::InvalidInput),
            "duplicate target devices must be refused"
        );
        hub.accept(call, id(3), id(33)).unwrap();
        hub.cancel_setup(call, id(3), id(33)).unwrap();
        assert_eq!(hub.room_tip(call).unwrap(), Some(tip));
        {
            let state = hub.state.lock().unwrap();
            let active = state
                .calls
                .get(&call)
                .expect("established call remains active");
            assert!(active.room_routes.is_some());
        }
        // Removing the call must release replayed_control_count completely.
        {
            let mut state = hub.state.lock().unwrap();
            remove_call(&mut state, call);
            assert_eq!(state.replayed_control_count, 0);
        }
    }

    #[test]
    fn stage_and_relay_room_candidate_rejects_bad_predecessor_without_mutating_state() {
        use p256::ecdsa::SigningKey;
        use rand_core::OsRng;
        use serein_core::call_room_candidate::{RoomMember, RoomTrackRoute};
        use serein_core::call_room_control::RoomCandidateAnnouncement;

        let hub = CallHub::default();
        let call = hub
            .create(id(1), id(11), vec![(id(2), vec![id(22)])], MediaMode::Audio)
            .unwrap();
        accept_and_setup(&hub, call, id(2), id(22));
        let epoch_before = hub.call_epoch(call).unwrap();
        let alice_key = SigningKey::random(&mut OsRng);
        let bob_key = SigningKey::random(&mut OsRng);
        let roster = vec![
            RoomMember {
                account: *id(1).as_bytes(),
                device: *id(11).as_bytes(),
                signing_fingerprint: Sha256::digest(
                    alice_key.verifying_key().to_encoded_point(false).as_bytes(),
                )
                .into(),
            },
            RoomMember {
                account: *id(2).as_bytes(),
                device: *id(22).as_bytes(),
                signing_fingerprint: Sha256::digest(
                    bob_key.verifying_key().to_encoded_point(false).as_bytes(),
                )
                .into(),
            },
        ];
        let verified_pred = RoomEpochTip {
            epoch: epoch_before,
            commitment: serein_core::call_room_candidate::room_bootstrap_commitment(
                *call.as_bytes(),
                epoch_before,
                &roster,
            )
            .unwrap(),
        };
        // Setup emitted events before this attempt; observe only new effects below.
        hub.poll(id(22)).unwrap();
        let bad_pred = RoomEpochTip {
            epoch: epoch_before,
            commitment: [0x99; 32],
        };
        assert_ne!(verified_pred, bad_pred);
        let announcement = RoomCandidateAnnouncement {
            predecessor: bad_pred,
            target_epoch: epoch_before + 1,
            roster,
            routes: vec![RoomTrackRoute {
                sender: *id(11).as_bytes(),
                kind: 1,
                profile: 1,
                recipients: vec![*id(22).as_bytes()],
            }],
        };
        let route = ControlRoute {
            membership_epoch: epoch_before,
            sender_device_id: id(11),
            recipient_device_id: id(22),
        };
        assert!(hub
            .stage_and_relay_room_candidate(
                call,
                id(1),
                id(11),
                id(2),
                id(22),
                verified_pred,
                &announcement,
                route,
                [0x44; 32],
                "YQ".to_owned(),
            )
            .is_err());
        assert_eq!(hub.call_epoch(call).unwrap(), epoch_before);
        assert!(hub.poll(id(22)).unwrap().is_empty());
        let state = hub.state.lock().unwrap();
        assert_eq!(state.replayed_control_count, 0);
        assert!(state.calls.get(&call).unwrap().room_stage.is_none());
    }

    #[test]
    fn active_call_member_helpers_and_security_teardown_are_scoped() {
        let hub = CallHub::default();
        let alice = id(1);
        let alice_dev = id(11);
        let bob = id(2);
        let bob_dev = id(22);
        let outsider = id(9);
        let outsider_dev = id(99);
        let call = hub
            .create(alice, alice_dev, vec![(bob, vec![bob_dev])], MediaMode::Audio)
            .unwrap();
        assert_eq!(hub.active_call_ids(), vec![call]);
        assert!(hub.is_active_call_device(call, alice, alice_dev));
        assert!(hub.is_active_call_device(call, bob, bob_dev));
        assert!(!hub.is_active_call_device(call, outsider, outsider_dev));
        assert_eq!(hub.call_member_allowed_devices(call, bob), Some(vec![bob_dev]));
        assert_eq!(hub.call_member_allowed_devices(call, outsider), None);

        let closed = hub.end_for_security_violation(call).unwrap();
        assert!(closed.contains(&alice_dev));
        assert!(closed.contains(&bob_dev));
        assert!(hub.active_call_ids().is_empty());
        assert!(!hub.is_active_call_device(call, alice, alice_dev));
        assert_eq!(hub.call_member_allowed_devices(call, bob), None);
    }
}
