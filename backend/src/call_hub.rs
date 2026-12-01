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
pub const MEDIA_FRAME_TTL: Duration = Duration::from_secs(2);
/// The product's two-minute ringing deadline for each pending invite.
pub const INVITATION_TTL: Duration = Duration::from_secs(120);
/// Maximum time from a winning answer to authenticated endpoint setup.
pub const SETUP_TTL: Duration = Duration::from_secs(60);
pub const CALL_TTL: Duration = Duration::from_secs(4 * 60 * 60);
pub const EVENT_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaMode {
    Audio,
    Video,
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
}
struct Call {
    id: Uuid,
    caller_user_id: Uuid,
    caller_device_id: Uuid,
    mode: MediaMode,
    epoch: u64,
    relay_nonce: [u8; 32],
    members: HashMap<Uuid, Member>,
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
    created: Instant,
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
}

/// A process-local hub. The mutex is never held across I/O and every retained
/// queue/session has a strict limit. Restarting the backend loses all call state.
pub struct CallHub {
    state: Mutex<State>,
    max_calls: usize,
}

impl Default for CallHub {
    fn default() -> Self {
        Self::new(512)
    }
}
impl CallHub {
    pub fn new(max_calls: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_calls,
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
        let mut members = HashMap::new();
        members.insert(
            caller_user_id,
            Member {
                user_id: caller_user_id,
                allowed_devices: vec![caller_device_id],
                accepted_device: Some(caller_device_id),
                joined_device: Some(caller_device_id),
                invited: false,
                invite_expires: None,
                setup_expires: None,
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
                    invite_expires: Some(now + INVITATION_TTL),
                    setup_expires: None,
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
            replayed_controls: HashSet::new(),
            accepted_control_nonces: HashSet::new(),
            setup_key_shares: HashSet::new(),
            setup_transcript_signatures: HashMap::new(),
            setup_key_confirmations: HashSet::new(),
            media_replay: HashMap::new(),
            media_rates: HashMap::new(),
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

    pub fn accept(&self, call_id: Uuid, user_id: Uuid, device_id: Uuid) -> Result<(), HubError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let eligible = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let invitee = eligible
            .members
            .get(&user_id)
            .ok_or(HubError::NotParticipant)?;
        if !invitee.invited {
            return Err(HubError::InvalidState);
        }
        if !invitee.allowed_devices.contains(&device_id) {
            return Err(HubError::WrongDevice);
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
        if !member.invited {
            return Err(HubError::InvalidState);
        }
        if !member.allowed_devices.contains(&device_id) {
            return Err(HubError::WrongDevice);
        }
        member.invited = false;
        member.invite_expires = None;
        member.accepted_device = Some(device_id);
        member.setup_expires = Some(now + SETUP_TTL);
        // Claiming the invite is not authenticated setup and does not make this
        // device an active media member. The epoch advances only on setup completion.
        let event = make_event(call, EventKind::ParticipantConnecting);
        for device in event_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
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
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| HubError::Capacity)?;
        expire(&mut state, now);
        let eligible = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        let member = eligible
            .members
            .get(&user_id)
            .ok_or(HubError::NotParticipant)?;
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
        if !eligible
            .setup_key_shares
            .contains(&(eligible.caller_device_id, accepted_device))
            || !eligible
                .setup_key_shares
                .contains(&(accepted_device, eligible.caller_device_id))
            || !eligible
                .setup_transcript_signatures
                .contains_key(&(eligible.caller_device_id, accepted_device))
            || !eligible
                .setup_transcript_signatures
                .contains_key(&(accepted_device, eligible.caller_device_id))
            || eligible
                .setup_transcript_signatures
                .get(&(eligible.caller_device_id, accepted_device))
                != eligible
                    .setup_transcript_signatures
                    .get(&(accepted_device, eligible.caller_device_id))
            || !eligible
                .setup_key_confirmations
                .contains(&(eligible.caller_device_id, accepted_device))
            || !eligible
                .setup_key_confirmations
                .contains(&(accepted_device, eligible.caller_device_id))
        {
            return Err(HubError::InvalidState);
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
        call.media_replay.clear();
        call.media_rates.clear();
        let event = make_event(call, EventKind::ParticipantJoined);
        for device in event_devices.into_iter().collect::<HashSet<_>>() {
            enqueue(&mut state, device, event.clone())?;
        }
        Ok(())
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
            call.members.remove(&user_id);
            call.epoch = call.epoch.checked_add(1).ok_or(HubError::Capacity)?;
            call.media_replay.clear();
            call.media_rates.clear();
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            (make_event(call, EventKind::SetupFailed), should_end)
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
            call.members.remove(&user_id);
            call.epoch = call.epoch.checked_add(1).ok_or(HubError::Capacity)?;
            call.media_replay.clear();
            call.media_rates.clear();
            let event = make_event(call, EventKind::Declined);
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
            call.epoch = call.epoch.checked_add(1).ok_or(HubError::Capacity)?;
            call.media_replay.clear();
            call.media_rates.clear();
            let should_end = user_id == call.caller_user_id
                || (!call.members.values().any(|member| member.invited)
                    && call
                        .members
                        .values()
                        .filter(|member| member.joined_device.is_some())
                        .count()
                        <= 1);
            (
                make_event(
                    call,
                    if should_end {
                        EventKind::Ended
                    } else {
                        EventKind::ParticipantLeft
                    },
                ),
                should_end,
            )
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
        Ok(ControlRoute {
            membership_epoch: call.epoch,
            sender_device_id: device_id,
            recipient_device_id: call.caller_device_id,
        })
    }

    /// Resolve the two-party, pre-join route for the exact device that won an
    /// invite. Group setup intentionally fails closed until a group handshake
    /// and epoch-rekey protocol is implemented.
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
        if call.members.len() != 2 {
            return Err(HubError::InvalidState);
        }
        let caller = call
            .members
            .get(&call.caller_user_id)
            .ok_or(HubError::NotParticipant)?;
        let invitee = call
            .members
            .values()
            .find(|member| member.user_id != call.caller_user_id)
            .ok_or(HubError::NotParticipant)?;
        let accepted = invitee.accepted_device.ok_or(HubError::InvalidState)?;
        if invitee.joined_device.is_some()
            || invitee.setup_expires.is_none_or(|deadline| now >= deadline)
            || caller.joined_device != Some(call.caller_device_id)
        {
            return Err(HubError::InvalidState);
        }
        let (recipient_user_id, expected_sender, expected_recipient) =
            if sender_user_id == call.caller_user_id {
                (invitee.user_id, call.caller_device_id, accepted)
            } else if sender_user_id == invitee.user_id {
                (call.caller_user_id, accepted, call.caller_device_id)
            } else {
                return Err(HubError::NotParticipant);
            };
        if sender_device_id != expected_sender || recipient_device_id != expected_recipient {
            return Err(HubError::WrongDevice);
        }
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
        nonce: [u8; 32],
        payload_b64: String,
    ) -> Result<bool, HubError> {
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
        if call.epoch != route.membership_epoch || call.members.len() != 2 {
            return Err(HubError::InvalidState);
        }
        let caller = call
            .members
            .get(&call.caller_user_id)
            .ok_or(HubError::NotParticipant)?;
        let invitee = call
            .members
            .values()
            .find(|member| member.user_id != call.caller_user_id)
            .ok_or(HubError::NotParticipant)?;
        let accepted = invitee.accepted_device.ok_or(HubError::InvalidState)?;
        let exact_pair = invitee.setup_expires.is_some_and(|deadline| now < deadline)
            && invitee.joined_device.is_none()
            && caller.joined_device == Some(call.caller_device_id)
            && ((sender_user_id == call.caller_user_id
                && recipient_user_id == invitee.user_id
                && route.sender_device_id == call.caller_device_id
                && route.recipient_device_id == accepted)
                || (sender_user_id == invitee.user_id
                    && recipient_user_id == call.caller_user_id
                    && route.sender_device_id == accepted
                    && route.recipient_device_id == call.caller_device_id));
        if !exact_pair {
            return Err(HubError::WrongDevice);
        }
        if call.replayed_controls.contains(&replay_key) {
            return Ok(call
                .setup_key_confirmations
                .contains(&(call.caller_device_id, accepted))
                && call
                    .setup_key_confirmations
                    .contains(&(accepted, call.caller_device_id)));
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
            CallSetupBody::PublicShares { .. } => {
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
                    || !call
                        .setup_key_shares
                        .contains(&(call.caller_device_id, accepted))
                    || !call
                        .setup_key_shares
                        .contains(&(accepted, call.caller_device_id))
                    || call.setup_transcript_signatures.contains_key(&direction)
                {
                    return Err(HubError::InvalidState);
                }
            }
            CallSetupBody::KeyConfirmation(_) => {
                if !call
                    .setup_transcript_signatures
                    .contains_key(&(call.caller_device_id, accepted))
                    || !call
                        .setup_transcript_signatures
                        .contains_key(&(accepted, call.caller_device_id))
                    || call
                        .setup_transcript_signatures
                        .get(&(call.caller_device_id, accepted))
                        != call
                            .setup_transcript_signatures
                            .get(&(accepted, call.caller_device_id))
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
            CallSetupBody::PublicShares { .. } => {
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
        }
        state.replayed_control_count += 1;
        let call = state.calls.get(&call_id).ok_or(HubError::NotFound)?;
        Ok(call
            .setup_key_confirmations
            .contains(&(call.caller_device_id, accepted))
            && call
                .setup_key_confirmations
                .contains(&(accepted, call.caller_device_id)))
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
        event.sender_device_id = Some(route.sender_device_id);
        event.control_payload_b64 = Some(payload_b64);
        ensure_event_capacity(&state, &[route.recipient_device_id])?;
        enqueue(&mut state, route.recipient_device_id, event)?;
        let call = state.calls.get_mut(&call_id).ok_or(HubError::NotFound)?;
        call.replayed_controls.insert(replay_key);
        call.accepted_control_nonces.insert(nonce_key);
        state.replayed_control_count += 1;
        Ok(())
    }

    /// Enqueue one canonical SCMF frame for an exact active participant device.
    /// The frame is already encrypted in both endpoint-only application layers;
    /// the hub verifies only its public routing header and never opens ciphertext.
    /// Duplicate retries are idempotently dropped. Return `true` only when queued.
    pub fn relay_media_frame(
        &self,
        call_id: Uuid,
        membership_epoch: u64,
        sender_device_id: Uuid,
        recipient_device_id: Uuid,
        media_mode: MediaMode,
        sequence: u64,
        ciphertext: Vec<u8>,
    ) -> Result<bool, HubError> {
        if call_id.is_nil()
            || sender_device_id.is_nil()
            || recipient_device_id.is_nil()
            || sender_device_id == recipient_device_id
            || !valid_media_wire_frame(
                &ciphertext,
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
                frame: RoutedMediaFrame {
                    call_id,
                    membership_epoch,
                    sender_device_id,
                    recipient_device_id,
                    media_mode,
                    sequence,
                    ciphertext,
                },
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
        Ok(ActiveMediaCall {
            call_id,
            membership_epoch: call.epoch,
            media_mode: call.mode,
            joined_members,
        })
    }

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

    #[cfg(test)]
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
        || header[4] != 1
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
        || state.events.get(&device).is_none() && state.events.len() >= MAX_EVENT_QUEUE_DEVICES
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
    let unique = devices.iter().copied().collect::<HashSet<_>>();
    if state.queued_events.saturating_add(unique.len()) > MAX_TOTAL_QUEUED_EVENTS
        || state
            .queued_bytes
            .saturating_add(unique.len().saturating_mul(MAX_EVENT_BASE_BYTES))
            > MAX_QUEUED_EVENT_BYTES
        || state.events.len()
            + unique
                .iter()
                .filter(|device| !state.events.contains_key(device))
                .count()
            > MAX_EVENT_QUEUE_DEVICES
        || unique.iter().any(|device| {
            state
                .events
                .get(device)
                .is_some_and(|queue| queue.len() >= MAX_EVENTS_PER_DEVICE)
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
    if let Some(epoch) = call.epoch.checked_add(1) {
        call.epoch = epoch;
        call.media_replay.clear();
        call.media_rates.clear();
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
    state.queued_events = state.queued_events.saturating_sub(removed_events);
    state.queued_bytes = state.queued_bytes.saturating_sub(removed_bytes);
    state.events.retain(|_, queue| !queue.is_empty());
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
            if let Some(epoch) = call.epoch.checked_add(1) {
                call.epoch = epoch;
                call.media_replay.clear();
                call.media_rates.clear();
            }
            let should_end = !call.members.values().any(|member| member.invited)
                && call
                    .members
                    .values()
                    .filter(|member| member.joined_device.is_some())
                    .count()
                    <= 1;
            let event = make_event(call, EventKind::Expired);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use serein_core::call_control::SignedCallControl;
    use serein_core::call_media::{CallMediaContext, CallMediaSession, MediaKind};
    fn id(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }
    fn accept_and_setup(hub: &CallHub, call: Uuid, user: Uuid, device: Uuid) {
        hub.accept(call, user, device).unwrap();
        {
            let mut state = hub.state.lock().unwrap();
            let current = state.calls.get_mut(&call).unwrap();
            for direction in [
                (current.caller_device_id, device),
                (device, current.caller_device_id),
            ] {
                current.setup_key_shares.insert(direction);
                current
                    .setup_transcript_signatures
                    .insert(direction, [1; 32]);
                current.setup_key_confirmations.insert(direction);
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
            .relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                0,
                frame.clone()
            )
            .unwrap());
        assert!(!hub
            .relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                0,
                frame.clone()
            )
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
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                1,
                invalid
            ),
            Err(HubError::InvalidInput)
        );
        assert_eq!(
            hub.relay_media_frame(
                call,
                1,
                caller_device,
                peer_device,
                MediaMode::Audio,
                0,
                test_media_frame(call, caller_device, peer_device, MediaMode::Audio, 0)
            ),
            Err(HubError::InvalidState)
        );
        assert_eq!(
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Video,
                0,
                test_media_frame(call, caller_device, peer_device, MediaMode::Video, 0)
            ),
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
                hub.relay_media_frame(
                    call,
                    2,
                    caller_device,
                    peer_device,
                    MediaMode::Audio,
                    sequence as u64,
                    frame.clone()
                ),
                Ok(true)
            );
            assert_eq!(hub.poll_media_frames(peer_device, 1).unwrap().len(), 1);
        }
        assert_eq!(
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                MAX_MEDIA_FRAMES_PER_SENDER_SECOND as u64,
                frames[MAX_MEDIA_FRAMES_PER_SENDER_SECOND].clone()
            ),
            Err(HubError::Capacity)
        );
        assert_eq!(
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                (MAX_MEDIA_FRAMES_PER_SENDER_SECOND - 1) as u64,
                frames[MAX_MEDIA_FRAMES_PER_SENDER_SECOND - 1].clone()
            ),
            Ok(false)
        );
        assert_eq!(
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Audio,
                0,
                frames[0].clone()
            ),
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
            .relay_media_frame(
                call,
                2,
                caller_device,
                first_device,
                MediaMode::Video,
                0,
                old_epoch_frame
            )
            .unwrap());
        accept_and_setup(&hub, call, second, second_device);
        assert!(hub.poll_media_frames(first_device, 8).unwrap().is_empty());
        let current = test_media_frame(call, caller_device, first_device, MediaMode::Video, 1);
        assert!(hub
            .relay_media_frame(
                call,
                3,
                caller_device,
                first_device,
                MediaMode::Video,
                0,
                current
            )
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
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Video,
                0,
                forged
            ),
            Err(HubError::InvalidInput)
        );
        let wrong_recipient = id(398);
        let misrouted = test_media_frame(call, caller_device, wrong_recipient, MediaMode::Video, 0);
        assert_eq!(
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Video,
                0,
                misrouted
            ),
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
            let result = hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Video,
                sequence as u64,
                frame.clone(),
            );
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
            hub.relay_media_frame(
                call,
                2,
                caller_device,
                peer_device,
                MediaMode::Video,
                MAX_MEDIA_FRAMES_PER_DEVICE as u64,
                frames[MAX_MEDIA_FRAMES_PER_DEVICE].clone(),
            ),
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
                [1; 32],
                payload(caller_to_callee, [1; 32], confirmation(1)),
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
                [2; 32],
                payload(caller_to_callee, [2; 32], public_share(2)),
            )
            .unwrap());
        assert!(
            !hub.relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                [2; 32],
                payload(caller_to_callee, [2; 32], public_share(2)),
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
                [2; 32],
                payload(caller_to_callee, [2; 32], public_share(99)),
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
                [3; 32],
                payload(callee_to_caller, [3; 32], public_share(3)),
            )
            .unwrap());
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyShare,
                [4; 32],
                payload(caller_to_callee, [4; 32], transcript_signature(42)),
            )
            .unwrap());
        assert_eq!(
            hub.relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyShare,
                [5; 32],
                payload(callee_to_caller, [5; 32], transcript_signature(43)),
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
                [6; 32],
                payload(callee_to_caller, [6; 32], transcript_signature(42)),
            )
            .unwrap());
        assert!(!hub
            .relay_verified_prejoin_control(
                call,
                caller,
                callee,
                caller_to_callee,
                CallControlKind::KeyConfirmation,
                [7; 32],
                payload(caller_to_callee, [7; 32], confirmation(7)),
            )
            .unwrap());
        assert!(hub
            .relay_verified_prejoin_control(
                call,
                callee,
                caller,
                callee_to_caller,
                CallControlKind::KeyConfirmation,
                [8; 32],
                payload(callee_to_caller, [8; 32], confirmation(8)),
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
        assert_eq!(
            hub.prejoin_control_route(call, caller, caller_device, callee_device),
            Err(HubError::InvalidState)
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
    fn group_answer_cannot_use_the_two_party_prejoin_setup_gate() {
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
        assert_eq!(
            hub.prejoin_control_route(call, id(1), id(11), id(22)),
            Err(HubError::InvalidState)
        );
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
        hub.cancel_setup(call, id(3), id(33)).unwrap();
        assert_eq!(hub.active_calls().unwrap(), 1);
        let events = hub.poll(id(22)).unwrap();
        let failed = events.last().unwrap();
        assert_eq!(failed.kind, EventKind::SetupFailed);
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
    fn group_epoch_changes_for_join_leave_and_declines() {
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
        assert_eq!(e.membership_epoch, 3);
        hub.leave(call, a, da).unwrap();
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
}
