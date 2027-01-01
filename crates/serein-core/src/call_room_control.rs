//! Signed wire bodies for staged room membership transitions.
//!
//! These bodies ride inside an existing `SignedCallControl` envelope (kind
//! `RekeyShare`) between already joined devices. The envelope binds call ID,
//! sender/recipient device, epoch and a one-time nonce; the body carries the
//! candidate/target context. The hub authenticates the enclosing envelope and
//! checks membership, but it never holds room sender keys. Endpoints
//! independently verify the candidate roster, locally pinned signing
//! fingerprints and readiness proofs before installing new keys or cutting over
//! media.
//!
//! `RoomCandidateAnnouncement` carries only public identity and fingerprints.
//! Full 65-byte pinned signing keys stay in endpoint-owned pin storage.

use crate::call_room_candidate::{RoomEpochTip, RoomMember, RoomTrackRoute};
use crate::call_room_keys::{
    ROOM_KEY_V2_VERSION, ROOM_KEY_VERSION, ROOM_MAX_DEVICES, ROOM_SEALED_KEYS_BYTES,
};

pub const ROOM_CONTROL_VERSION: u8 = 1;
pub const ROOM_CONTROL_PHASE_CANDIDATE: u8 = 1;
pub const ROOM_CONTROL_PHASE_KEY_ENVELOPE: u8 = 2;
pub const ROOM_CONTROL_PHASE_READY: u8 = 3;
pub const ROOM_CONTROL_PHASE_COMMIT: u8 = 4;
/// Version, phase, then the phase payload.
pub const ROOM_CONTROL_HEADER_BYTES: usize = 2;
/// Bounded body budget; one candidate with eight members and 32 routes fits.
pub const ROOM_CONTROL_MAX_BODY_BYTES: usize = 8192;

const CANDIDATE_FIXED_BYTES: usize = 8 + 8 + 32 + 1 + 1;
const MEMBER_BYTES: usize = 16 + 16 + 32;
const ROUTE_FIXED_BYTES: usize = 16 + 1 + 2 + 1;
const MAX_ROUTES: usize = ROOM_MAX_DEVICES * 4;
/// Target epoch(8) + commitment(32) + sender(16) + sealed keys.
const KEY_ENVELOPE_PAYLOAD_BYTES: usize = 8 + 32 + 16 + ROOM_SEALED_KEYS_BYTES;
/// Target epoch(8) + commitment(32) + signature(64).
const READY_PAYLOAD_BYTES: usize = 8 + 32 + 64;
/// Target epoch(8) + commitment(32) + predecessor epoch(8) + predecessor commitment(32).
const COMMIT_PAYLOAD_BYTES: usize = 8 + 32 + 8 + 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoomControlError {
    InvalidInput,
    UnsupportedVersion,
    UnsupportedPhase,
    Bounds,
    Duplicate,
}

impl core::fmt::Display for RoomControlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid room-control body",
            Self::UnsupportedVersion => "unsupported room-control version",
            Self::UnsupportedPhase => "unsupported room-control phase",
            Self::Bounds => "room-control body exceeds its bound",
            Self::Duplicate => "room-control roster or route is duplicated",
        })
    }
}

impl std::error::Error for RoomControlError {}

/// Canonical candidate announcement. Encode normalizes ordering; decode
/// rejects unsorted or duplicated entries, so one candidate has one encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomCandidateAnnouncement {
    pub predecessor: RoomEpochTip,
    /// The next committed epoch this candidate would install.
    pub target_epoch: u64,
    /// Exact account/device/fingerprint roster. Signing keys are resolved from
    /// local pin storage by the endpoint, never trusted from this wire body.
    pub roster: Vec<RoomMember>,
    pub routes: Vec<RoomTrackRoute>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomKeyEnvelopeBody {
    pub target_epoch: u64,
    pub commitment: [u8; 32],
    pub sender_device_id: [u8; 16],
    /// `ROOM_SEALED_KEYS_BYTES` bytes produced by the confirmed pairwise room
    /// handshake. Never raw sender secrets.
    pub envelope: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomReadyBody {
    pub target_epoch: u64,
    pub commitment: [u8; 32],
    /// Fixed-width P-256 signature over `room_ready_signing_bytes`.
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomCommitBody {
    pub predecessor: RoomEpochTip,
    pub target: RoomEpochTip,
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn read_u64(body: &[u8], cursor: &mut usize) -> Result<u64, RoomControlError> {
    let end = cursor.checked_add(8).ok_or(RoomControlError::Bounds)?;
    let slice = body.get(*cursor..end).ok_or(RoomControlError::Bounds)?;
    *cursor = end;
    Ok(u64::from_be_bytes(
        slice.try_into().map_err(|_| RoomControlError::Bounds)?,
    ))
}

fn read_fixed<const N: usize>(
    body: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], RoomControlError> {
    let end = cursor.checked_add(N).ok_or(RoomControlError::Bounds)?;
    let slice = body.get(*cursor..end).ok_or(RoomControlError::Bounds)?;
    *cursor = end;
    slice.try_into().map_err(|_| RoomControlError::Bounds)
}

fn check_envelope(
    body: &[u8],
    expected_phase: u8,
    exact_payload: Option<usize>,
) -> Result<&[u8], RoomControlError> {
    if body.len() < ROOM_CONTROL_HEADER_BYTES || body.len() > ROOM_CONTROL_MAX_BODY_BYTES {
        return Err(RoomControlError::Bounds);
    }
    if body[0] != ROOM_CONTROL_VERSION {
        return Err(RoomControlError::UnsupportedVersion);
    }
    if body[1] != expected_phase {
        return Err(RoomControlError::UnsupportedPhase);
    }
    let payload = &body[ROOM_CONTROL_HEADER_BYTES..];
    let max = ROOM_CONTROL_MAX_BODY_BYTES - ROOM_CONTROL_HEADER_BYTES;
    if payload.is_empty()
        || payload.len() > max
        || exact_payload.is_some_and(|length| payload.len() != length)
    {
        return Err(RoomControlError::Bounds);
    }
    Ok(payload)
}

/// Decoded room-control body, phase-tagged by the shared wire version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoomControlMessage {
    Candidate(RoomCandidateAnnouncement),
    KeyEnvelope(RoomKeyEnvelopeBody),
    Ready(RoomReadyBody),
    Commit(RoomCommitBody),
}

/// Decode any canonical room-control body after checking its shared version
/// byte. A wrong version, unknown phase or non-canonical body is refused.
pub fn decode_room_control(body: &[u8]) -> Result<RoomControlMessage, RoomControlError> {
    if body.len() < ROOM_CONTROL_HEADER_BYTES || body.len() > ROOM_CONTROL_MAX_BODY_BYTES {
        return Err(RoomControlError::Bounds);
    }
    if body[0] != ROOM_CONTROL_VERSION {
        return Err(RoomControlError::UnsupportedVersion);
    }
    match body[1] {
        ROOM_CONTROL_PHASE_CANDIDATE => {
            decode_room_candidate(body).map(RoomControlMessage::Candidate)
        }
        ROOM_CONTROL_PHASE_KEY_ENVELOPE => {
            decode_room_key_envelope(body).map(RoomControlMessage::KeyEnvelope)
        }
        ROOM_CONTROL_PHASE_READY => decode_room_ready(body).map(RoomControlMessage::Ready),
        ROOM_CONTROL_PHASE_COMMIT => decode_room_commit(body).map(RoomControlMessage::Commit),
        _ => Err(RoomControlError::UnsupportedPhase),
    }
}

pub fn encode_room_candidate(
    body: &RoomCandidateAnnouncement,
) -> Result<Vec<u8>, RoomControlError> {
    if body.predecessor.epoch == 0
        || is_zero(&body.predecessor.commitment)
        || body.target_epoch <= body.predecessor.epoch
        || !(2..=ROOM_MAX_DEVICES).contains(&body.roster.len())
        || body.routes.is_empty()
        || body.routes.len() > MAX_ROUTES
    {
        return Err(RoomControlError::InvalidInput);
    }
    let mut roster = body.roster.clone();
    roster.sort_unstable();
    for index in 1..roster.len() {
        let previous = &roster[index - 1];
        let current = &roster[index];
        if previous.account == current.account
            || previous.device == current.device
            || previous.signing_fingerprint == current.signing_fingerprint
        {
            return Err(RoomControlError::Duplicate);
        }
    }
    let contains = |device: [u8; 16]| roster.iter().any(|member| member.device == device);
    let mut routes = body.routes.clone();
    routes.sort_unstable_by_key(|route| (route.sender, route.kind, route.profile));
    for index in 1..routes.len() {
        if (
            routes[index - 1].sender,
            routes[index - 1].kind,
            routes[index - 1].profile,
        ) == (
            routes[index].sender,
            routes[index].kind,
            routes[index].profile,
        ) {
            return Err(RoomControlError::Duplicate);
        }
    }
    let mut normalized_routes = Vec::with_capacity(routes.len());
    for mut route in routes {
        if !matches!(route.kind, 1 | 2)
            || !matches!(route.profile, 1 | 2)
            || !contains(route.sender)
            || route.recipients.is_empty()
            || route.recipients.len() >= roster.len()
        {
            return Err(RoomControlError::InvalidInput);
        }
        route.recipients.sort_unstable();
        for index in 1..route.recipients.len() {
            if route.recipients[index - 1] == route.recipients[index] {
                return Err(RoomControlError::Duplicate);
            }
        }
        if route
            .recipients
            .iter()
            .any(|id| *id == route.sender || !contains(*id))
        {
            return Err(RoomControlError::InvalidInput);
        }
        normalized_routes.push(route);
    }
    let capacity = CANDIDATE_FIXED_BYTES
        + roster.len() * MEMBER_BYTES
        + normalized_routes
            .iter()
            .map(|route| ROUTE_FIXED_BYTES + route.recipients.len() * 16)
            .sum::<usize>();
    if capacity + ROOM_CONTROL_HEADER_BYTES > ROOM_CONTROL_MAX_BODY_BYTES {
        return Err(RoomControlError::Bounds);
    }
    let mut out = Vec::with_capacity(capacity + ROOM_CONTROL_HEADER_BYTES);
    out.push(ROOM_CONTROL_VERSION);
    out.push(ROOM_CONTROL_PHASE_CANDIDATE);
    write_u64(&mut out, body.target_epoch);
    write_u64(&mut out, body.predecessor.epoch);
    out.extend_from_slice(&body.predecessor.commitment);
    out.push(roster.len() as u8);
    out.push(normalized_routes.len() as u8);
    for member in &roster {
        out.extend_from_slice(&member.account);
        out.extend_from_slice(&member.device);
        out.extend_from_slice(&member.signing_fingerprint);
    }
    for route in &normalized_routes {
        out.extend_from_slice(&route.sender);
        out.push(route.kind);
        out.extend_from_slice(&route.profile.to_be_bytes());
        out.push(route.recipients.len() as u8);
        for recipient in &route.recipients {
            out.extend_from_slice(recipient);
        }
    }
    Ok(out)
}

pub fn decode_room_candidate(body: &[u8]) -> Result<RoomCandidateAnnouncement, RoomControlError> {
    let payload = check_envelope(body, ROOM_CONTROL_PHASE_CANDIDATE, None)?;
    if payload.len() < CANDIDATE_FIXED_BYTES {
        return Err(RoomControlError::Bounds);
    }
    let mut cursor = 0usize;
    let target_epoch = read_u64(payload, &mut cursor)?;
    let predecessor_epoch = read_u64(payload, &mut cursor)?;
    let predecessor_commitment = read_fixed::<32>(payload, &mut cursor)?;
    let roster_len = payload[cursor] as usize;
    let route_count = payload[cursor + 1] as usize;
    cursor += 2;
    if predecessor_epoch == 0
        || is_zero(&predecessor_commitment)
        || target_epoch <= predecessor_epoch
        || !(2..=ROOM_MAX_DEVICES).contains(&roster_len)
        || route_count == 0
        || route_count > MAX_ROUTES
    {
        return Err(RoomControlError::InvalidInput);
    }
    let roster_bytes = roster_len
        .checked_mul(MEMBER_BYTES)
        .ok_or(RoomControlError::Bounds)?;
    if cursor
        .checked_add(roster_bytes)
        .is_none_or(|end| end > payload.len())
    {
        return Err(RoomControlError::Bounds);
    }
    let mut roster = Vec::with_capacity(roster_len);
    for _ in 0..roster_len {
        let account = read_fixed::<16>(payload, &mut cursor)?;
        let device = read_fixed::<16>(payload, &mut cursor)?;
        let signing_fingerprint = read_fixed::<32>(payload, &mut cursor)?;
        if is_zero(&account) || is_zero(&device) || is_zero(&signing_fingerprint) {
            return Err(RoomControlError::InvalidInput);
        }
        roster.push(RoomMember {
            account,
            device,
            signing_fingerprint,
        });
    }
    // The encoded order is canonical: sorted by account, device, fingerprint.
    if roster.windows(2).any(|pair| {
        pair[0].account == pair[1].account
            || pair[0].device == pair[1].device
            || pair[0].signing_fingerprint == pair[1].signing_fingerprint
            || pair[0] > pair[1]
    }) {
        return Err(RoomControlError::Duplicate);
    }
    let mut routes: Vec<RoomTrackRoute> = Vec::with_capacity(route_count);
    for _ in 0..route_count {
        if cursor
            .checked_add(ROUTE_FIXED_BYTES)
            .is_none_or(|end| end > payload.len())
        {
            return Err(RoomControlError::Bounds);
        }
        let sender = read_fixed::<16>(payload, &mut cursor)?;
        let kind = payload[cursor];
        let profile = u16::from_be_bytes([payload[cursor + 1], payload[cursor + 2]]);
        cursor += 3;
        let count = payload[cursor] as usize;
        cursor += 1;
        if !matches!(kind, 1 | 2)
            || !matches!(profile, 1 | 2)
            || count == 0
            || count >= roster.len()
            || !roster.iter().any(|member| member.device == sender)
        {
            return Err(RoomControlError::InvalidInput);
        }
        let recipient_bytes = count.checked_mul(16).ok_or(RoomControlError::Bounds)?;
        if cursor
            .checked_add(recipient_bytes)
            .is_none_or(|end| end > payload.len())
        {
            return Err(RoomControlError::Bounds);
        }
        let mut recipients = Vec::with_capacity(count);
        for _ in 0..count {
            recipients.push(read_fixed::<16>(payload, &mut cursor)?);
        }
        if recipients.windows(2).any(|pair| pair[0] >= pair[1])
            || recipients
                .iter()
                .any(|id| *id == sender || !roster.iter().any(|member| member.device == *id))
        {
            return Err(RoomControlError::Duplicate);
        }
        let key = (sender, kind, profile);
        if routes
            .last()
            .is_some_and(|prior| (prior.sender, prior.kind, prior.profile) >= key)
        {
            return Err(RoomControlError::InvalidInput);
        }
        routes.push(RoomTrackRoute {
            sender,
            kind,
            profile,
            recipients,
        });
    }
    if cursor != payload.len() {
        return Err(RoomControlError::Bounds);
    }
    Ok(RoomCandidateAnnouncement {
        predecessor: RoomEpochTip {
            epoch: predecessor_epoch,
            commitment: predecessor_commitment,
        },
        target_epoch,
        roster,
        routes,
    })
}

pub fn encode_room_key_envelope(body: &RoomKeyEnvelopeBody) -> Result<Vec<u8>, RoomControlError> {
    if body.target_epoch == 0
        || is_zero(&body.commitment)
        || is_zero(&body.sender_device_id)
        || body.envelope.len() != ROOM_SEALED_KEYS_BYTES
        || !matches!(body.envelope[0], ROOM_KEY_VERSION | ROOM_KEY_V2_VERSION)
    {
        return Err(RoomControlError::InvalidInput);
    }
    let sealed_epoch = u64::from_be_bytes(
        body.envelope[1..9]
            .try_into()
            .map_err(|_| RoomControlError::InvalidInput)?,
    );
    if sealed_epoch != body.target_epoch
        || &body.envelope[9..25] != body.sender_device_id.as_slice()
        || &body.envelope[25..57] != body.commitment.as_slice()
    {
        return Err(RoomControlError::InvalidInput);
    }
    let mut out = Vec::with_capacity(KEY_ENVELOPE_PAYLOAD_BYTES + ROOM_CONTROL_HEADER_BYTES);
    out.push(ROOM_CONTROL_VERSION);
    out.push(ROOM_CONTROL_PHASE_KEY_ENVELOPE);
    write_u64(&mut out, body.target_epoch);
    out.extend_from_slice(&body.commitment);
    out.extend_from_slice(&body.sender_device_id);
    out.extend_from_slice(&body.envelope);
    Ok(out)
}

pub fn decode_room_key_envelope(body: &[u8]) -> Result<RoomKeyEnvelopeBody, RoomControlError> {
    let payload = check_envelope(
        body,
        ROOM_CONTROL_PHASE_KEY_ENVELOPE,
        Some(KEY_ENVELOPE_PAYLOAD_BYTES),
    )?;
    let mut cursor = 0usize;
    let target_epoch = read_u64(payload, &mut cursor)?;
    let commitment = read_fixed::<32>(payload, &mut cursor)?;
    let sender_device_id = read_fixed::<16>(payload, &mut cursor)?;
    let envelope = payload[cursor..].to_vec();
    let decoded = RoomKeyEnvelopeBody {
        target_epoch,
        commitment,
        sender_device_id,
        envelope,
    };
    // Re-encode verifies the embedded sealed-header fields and bounds.
    if encode_room_key_envelope(&decoded)?.as_slice() != body {
        return Err(RoomControlError::InvalidInput);
    }
    Ok(decoded)
}

pub fn encode_room_ready(body: &RoomReadyBody) -> Result<Vec<u8>, RoomControlError> {
    if body.target_epoch == 0 || is_zero(&body.commitment) || is_zero(&body.signature) {
        return Err(RoomControlError::InvalidInput);
    }
    let mut out = Vec::with_capacity(READY_PAYLOAD_BYTES + ROOM_CONTROL_HEADER_BYTES);
    out.push(ROOM_CONTROL_VERSION);
    out.push(ROOM_CONTROL_PHASE_READY);
    write_u64(&mut out, body.target_epoch);
    out.extend_from_slice(&body.commitment);
    out.extend_from_slice(&body.signature);
    Ok(out)
}

pub fn decode_room_ready(body: &[u8]) -> Result<RoomReadyBody, RoomControlError> {
    let payload = check_envelope(body, ROOM_CONTROL_PHASE_READY, Some(READY_PAYLOAD_BYTES))?;
    let mut cursor = 0usize;
    let target_epoch = read_u64(payload, &mut cursor)?;
    let commitment = read_fixed::<32>(payload, &mut cursor)?;
    let signature = read_fixed::<64>(payload, &mut cursor)?;
    if target_epoch == 0 || is_zero(&commitment) || is_zero(&signature) {
        return Err(RoomControlError::InvalidInput);
    }
    Ok(RoomReadyBody {
        target_epoch,
        commitment,
        signature,
    })
}

pub fn encode_room_commit(body: &RoomCommitBody) -> Result<Vec<u8>, RoomControlError> {
    if body.predecessor.epoch == 0
        || is_zero(&body.predecessor.commitment)
        || body.target.epoch <= body.predecessor.epoch
        || is_zero(&body.target.commitment)
    {
        return Err(RoomControlError::InvalidInput);
    }
    let mut out = Vec::with_capacity(COMMIT_PAYLOAD_BYTES + ROOM_CONTROL_HEADER_BYTES);
    out.push(ROOM_CONTROL_VERSION);
    out.push(ROOM_CONTROL_PHASE_COMMIT);
    write_u64(&mut out, body.target.epoch);
    out.extend_from_slice(&body.target.commitment);
    write_u64(&mut out, body.predecessor.epoch);
    out.extend_from_slice(&body.predecessor.commitment);
    Ok(out)
}

pub fn decode_room_commit(body: &[u8]) -> Result<RoomCommitBody, RoomControlError> {
    let payload = check_envelope(body, ROOM_CONTROL_PHASE_COMMIT, Some(COMMIT_PAYLOAD_BYTES))?;
    let mut cursor = 0usize;
    let target_epoch = read_u64(payload, &mut cursor)?;
    let target_commitment = read_fixed::<32>(payload, &mut cursor)?;
    let predecessor_epoch = read_u64(payload, &mut cursor)?;
    let predecessor_commitment = read_fixed::<32>(payload, &mut cursor)?;
    let decoded = RoomCommitBody {
        predecessor: RoomEpochTip {
            epoch: predecessor_epoch,
            commitment: predecessor_commitment,
        },
        target: RoomEpochTip {
            epoch: target_epoch,
            commitment: target_commitment,
        },
    };
    if encode_room_commit(&decoded)?.as_slice() != body {
        return Err(RoomControlError::InvalidInput);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_room_candidate::room_candidate_commitment;

    fn member(n: u8) -> RoomMember {
        RoomMember {
            account: [n; 16],
            device: [n + 10; 16],
            signing_fingerprint: [n + 20; 32],
        }
    }

    fn announcement() -> RoomCandidateAnnouncement {
        RoomCandidateAnnouncement {
            predecessor: RoomEpochTip {
                epoch: 2,
                commitment: [0x42; 32],
            },
            target_epoch: 3,
            roster: vec![member(2), member(1)],
            routes: vec![
                RoomTrackRoute {
                    sender: [12; 16],
                    kind: 1,
                    profile: 1,
                    recipients: vec![[11; 16]],
                },
                RoomTrackRoute {
                    sender: [11; 16],
                    kind: 1,
                    profile: 1,
                    recipients: vec![[12; 16]],
                },
            ],
        }
    }

    #[test]
    fn candidate_round_trips_canonically_and_binds_commitment() {
        let candidate = announcement();
        let encoded = encode_room_candidate(&candidate).unwrap();
        let decoded = decode_room_candidate(&encoded).unwrap();
        assert_eq!(decoded.predecessor, candidate.predecessor);
        assert_eq!(decoded.target_epoch, 3);
        assert_eq!(decoded.roster.len(), 2);
        assert_eq!(decoded.roster[0], member(1), "roster is canonically sorted");
        let mut expected_routes = candidate.routes.clone();
        expected_routes.sort_by_key(|route| (route.sender, route.kind, route.profile));
        assert_eq!(
            decoded.routes, expected_routes,
            "routes are canonically sorted"
        );
        let commitment = room_candidate_commitment(
            [7; 16],
            candidate.predecessor,
            candidate.predecessor,
            candidate.target_epoch,
            &candidate.roster,
            &candidate.routes,
        )
        .unwrap();
        assert_ne!(commitment, [0; 32]);

        let mut altered = encoded.clone();
        altered[0] ^= 1; // Invalid wire version, not a valid changed epoch.
        assert!(decode_room_candidate(&altered).is_err());
        assert!(decode_room_candidate(&encoded[..encoded.len() - 1]).is_err());
        assert!(
            decode_room_candidate(&[ROOM_CONTROL_VERSION, ROOM_CONTROL_PHASE_CANDIDATE]).is_err()
        );

        // Unsorted raw roster entries are rejected rather than silently reordered.
        let first = ROOM_CONTROL_HEADER_BYTES + CANDIDATE_FIXED_BYTES;
        let second = first + MEMBER_BYTES;
        let mut unsorted = encoded.clone();
        let a = unsorted[first..first + MEMBER_BYTES].to_vec();
        let b = unsorted[second..second + MEMBER_BYTES].to_vec();
        unsorted[first..first + MEMBER_BYTES].copy_from_slice(&b);
        unsorted[second..second + MEMBER_BYTES].copy_from_slice(&a);
        assert!(decode_room_candidate(&unsorted).is_err());
    }

    #[test]
    fn key_envelope_ready_and_commit_bodies_are_exact() {
        let mut envelope = vec![1u8; ROOM_SEALED_KEYS_BYTES];
        envelope[0] = ROOM_KEY_VERSION;
        envelope[1..9].copy_from_slice(&4u64.to_be_bytes());
        envelope[9..25].copy_from_slice(&[3u8; 16]);
        envelope[25..57].copy_from_slice(&[4u8; 32]);
        let key_body = RoomKeyEnvelopeBody {
            target_epoch: 4,
            commitment: [4; 32],
            sender_device_id: [3; 16],
            envelope,
        };
        let encoded = encode_room_key_envelope(&key_body).unwrap();
        assert_eq!(decode_room_key_envelope(&encoded).unwrap(), key_body);
        let mut altered = key_body.clone();
        altered.target_epoch = 5;
        assert!(encode_room_key_envelope(&altered).is_err());
        assert!(decode_room_key_envelope(&encoded[..encoded.len() - 1]).is_err());

        // Suite 2 (AES-256-GCM + ChaCha20-Poly1305) sender-key envelopes use version 2.
        let mut v2_envelope = vec![2u8; ROOM_SEALED_KEYS_BYTES];
        v2_envelope[0] = ROOM_KEY_V2_VERSION;
        v2_envelope[1..9].copy_from_slice(&4u64.to_be_bytes());
        v2_envelope[9..25].copy_from_slice(&[3u8; 16]);
        v2_envelope[25..57].copy_from_slice(&[4u8; 32]);
        let v2_key_body = RoomKeyEnvelopeBody {
            target_epoch: 4,
            commitment: [4; 32],
            sender_device_id: [3; 16],
            envelope: v2_envelope,
        };
        let v2_encoded = encode_room_key_envelope(&v2_key_body).unwrap();
        assert_eq!(decode_room_key_envelope(&v2_encoded).unwrap(), v2_key_body);
        let mut unknown_env = v2_key_body;
        unknown_env.envelope[0] = 3;
        assert!(encode_room_key_envelope(&unknown_env).is_err());

        let ready = RoomReadyBody {
            target_epoch: 4,
            commitment: [4; 32],
            signature: [9; 64],
        };
        let encoded = encode_room_ready(&ready).unwrap();
        assert_eq!(decode_room_ready(&encoded).unwrap(), ready);
        assert!(decode_room_ready(&encoded[..encoded.len() - 1]).is_err());

        let commit = RoomCommitBody {
            predecessor: RoomEpochTip {
                epoch: 3,
                commitment: [3; 32],
            },
            target: RoomEpochTip {
                epoch: 4,
                commitment: [4; 32],
            },
        };
        let encoded = encode_room_commit(&commit).unwrap();
        assert_eq!(decode_room_commit(&encoded).unwrap(), commit);
        assert!(decode_room_commit(&[ROOM_CONTROL_VERSION, ROOM_CONTROL_PHASE_COMMIT]).is_err());
        // A commit never moves backward or repeats the predecessor epoch.
        assert!(encode_room_commit(&RoomCommitBody {
            target: RoomEpochTip {
                epoch: 3,
                commitment: [4; 32]
            },
            ..commit
        })
        .is_err());
    }

    #[test]
    fn wrong_phase_and_version_fail_closed() {
        let encoded = encode_room_candidate(&announcement()).unwrap();
        let mut wrong_version = encoded.clone();
        wrong_version[0] = 2;
        assert_eq!(
            decode_room_candidate(&wrong_version),
            Err(RoomControlError::UnsupportedVersion)
        );
        let mut wrong_phase = encoded;
        wrong_phase[1] = ROOM_CONTROL_PHASE_COMMIT;
        assert_eq!(
            decode_room_candidate(&wrong_phase),
            Err(RoomControlError::UnsupportedPhase)
        );
    }
}
