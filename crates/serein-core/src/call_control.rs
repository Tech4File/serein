//! Signed, endpoint-verifiable call-control envelopes and in-memory replay guard.
//!
//! The relay can route the opaque encoded envelope but cannot authenticate a
//! device identity by itself. A receiver must obtain the signing key through
//! its authenticated/pinned device-directory policy and pass that exact key
//! and fingerprint here. The nonce guard is session-local and must be dropped
//! when the call or membership epoch ends. This module is a shared primitive;
//! product call controllers and transport integration are not implemented.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const DOMAIN: &[u8] = b"Serein/call-control/signed-envelope/v1\0";
const VERSION: u16 = 1;
const MIN_SIGNATURE_BYTES: usize = 8;
const MAX_SIGNATURE_BYTES: usize = 72;
pub const MAX_CALL_CONTROL_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CALL_CONTROL_REPLAY_NONCES: usize = 4096;

/// Stable v1 signed-wire kind numbers shared by all three client bindings.
/// CreateCall body v1 is `[version=1, mode=1|2, target_count, sorted UUIDs]`;
/// AcceptCall, DeclineCall, LeaveCall, and EndCall carry the one-byte body `[1]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CallControlKind {
    KeyShare = 1,
    KeyConfirmation = 2,
    RekeyShare = 3,
    CreateCall = 4,
    AcceptCall = 5,
    DeclineCall = 6,
    LeaveCall = 7,
    EndCall = 8,
}

pub const CALL_SETUP_BODY_VERSION: u8 = 1;
pub const CALL_SETUP_PUBLIC_SHARES_PHASE: u8 = 1;
pub const CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE: u8 = 2;
pub const CALL_SETUP_CONFIRMATION_PHASE: u8 = 1;

/// Versioned endpoint setup body carried inside a SignedCallControl envelope.
/// Public shares are two independent 32-byte X25519 points. Transcript
/// signatures cover the complete shared CallHandshakeTranscript. Confirmation
/// bytes are the opaque 64-byte result from the two-layer shared-core handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallSetupBody {
    PublicShares {
        layer1: [u8; 32],
        layer2: [u8; 32],
    },
    TranscriptSignature {
        transcript_hash: [u8; 32],
        signature_der: Vec<u8>,
    },
    KeyConfirmation([u8; 64]),
}

impl CallSetupBody {
    pub fn encode(&self) -> Result<(CallControlKind, u8, Vec<u8>), CallControlError> {
        match self {
            Self::PublicShares { layer1, layer2 }
                if *layer1 != [0; 32] && *layer2 != [0; 32] && layer1 != layer2 =>
            {
                let mut payload = Vec::with_capacity(64);
                payload.extend_from_slice(layer1);
                payload.extend_from_slice(layer2);
                Ok((
                    CallControlKind::KeyShare,
                    CALL_SETUP_PUBLIC_SHARES_PHASE,
                    payload,
                ))
            }
            Self::TranscriptSignature {
                transcript_hash,
                signature_der,
            } if *transcript_hash != [0; 32]
                && (MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_der.len())
                && Signature::from_der(signature_der).is_ok() =>
            {
                let mut payload = Vec::with_capacity(32 + signature_der.len());
                payload.extend_from_slice(transcript_hash);
                payload.extend_from_slice(signature_der);
                Ok((
                    CallControlKind::KeyShare,
                    CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE,
                    payload,
                ))
            }
            Self::KeyConfirmation(tags)
                if tags[..32].iter().any(|byte| *byte != 0)
                    && tags[32..].iter().any(|byte| *byte != 0) =>
            {
                Ok((
                    CallControlKind::KeyConfirmation,
                    CALL_SETUP_CONFIRMATION_PHASE,
                    tags.to_vec(),
                ))
            }
            _ => Err(CallControlError::InvalidInput),
        }
    }

    pub fn decode(
        kind: CallControlKind,
        phase: u8,
        payload: &[u8],
    ) -> Result<Self, CallControlError> {
        match (kind, phase) {
            (CallControlKind::KeyShare, CALL_SETUP_PUBLIC_SHARES_PHASE) if payload.len() == 64 => {
                let layer1: [u8; 32] = payload[..32]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let layer2: [u8; 32] = payload[32..]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if layer1 == [0; 32] || layer2 == [0; 32] || layer1 == layer2 {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::PublicShares { layer1, layer2 })
            }
            (CallControlKind::KeyShare, CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE)
                if (32 + MIN_SIGNATURE_BYTES..=32 + MAX_SIGNATURE_BYTES)
                    .contains(&payload.len()) =>
            {
                let transcript_hash = payload[..32]
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                let signature_der = payload[32..].to_vec();
                if transcript_hash == [0; 32] || Signature::from_der(&signature_der).is_err() {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::TranscriptSignature {
                    transcript_hash,
                    signature_der,
                })
            }
            (CallControlKind::KeyConfirmation, CALL_SETUP_CONFIRMATION_PHASE)
                if payload.len() == 64 =>
            {
                let tags: [u8; 64] = payload
                    .try_into()
                    .map_err(|_| CallControlError::InvalidInput)?;
                if tags[..32].iter().all(|byte| *byte == 0)
                    || tags[32..].iter().all(|byte| *byte == 0)
                {
                    return Err(CallControlError::InvalidInput);
                }
                Ok(Self::KeyConfirmation(tags))
            }
            _ => Err(CallControlError::InvalidInput),
        }
    }
}

pub fn encode_call_setup_body(message: &CallSetupBody) -> Result<Vec<u8>, CallControlError> {
    let (_, phase, payload) = message.encode()?;
    let mut body = Vec::with_capacity(payload.len() + 2);
    body.push(CALL_SETUP_BODY_VERSION);
    body.push(phase);
    body.extend_from_slice(&payload);
    Ok(body)
}

pub fn decode_call_setup_body(
    kind: CallControlKind,
    body: &[u8],
) -> Result<(u8, CallSetupBody), CallControlError> {
    if body.len() < 3 || body[0] != CALL_SETUP_BODY_VERSION {
        return Err(CallControlError::InvalidInput);
    }
    let phase = body[1];
    let message = CallSetupBody::decode(kind, phase, &body[2..])?;
    let (_, canonical_phase, canonical_payload) = message.encode()?;
    if canonical_phase != phase || canonical_payload != body[2..] {
        return Err(CallControlError::InvalidInput);
    }
    Ok((phase, message))
}

impl TryFrom<u8> for CallControlKind {
    type Error = CallControlError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::KeyShare),
            2 => Ok(Self::KeyConfirmation),
            3 => Ok(Self::RekeyShare),
            4 => Ok(Self::CreateCall),
            5 => Ok(Self::AcceptCall),
            6 => Ok(Self::DeclineCall),
            7 => Ok(Self::LeaveCall),
            8 => Ok(Self::EndCall),
            _ => Err(CallControlError::InvalidInput),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallControlError {
    InvalidInput,
    InvalidSignature,
    IdentityMismatch,
    ContextMismatch,
    Replay,
    Capacity,
}

impl core::fmt::Display for CallControlError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "invalid call-control envelope",
            Self::InvalidSignature => "call-control signature is invalid",
            Self::IdentityMismatch => "call-control sender identity does not match its pinned key",
            Self::ContextMismatch => {
                "call-control envelope belongs to another call or membership epoch"
            }
            Self::Replay => "call-control nonce was already accepted",
            Self::Capacity => "call-control replay window is full",
        })
    }
}

impl std::error::Error for CallControlError {}

/// Canonical signed message. Signatures cover the complete routing and
/// membership context as well as the body; changing any field invalidates it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCallControl {
    kind: CallControlKind,
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device_id: [u8; 16],
    recipient_device_id: [u8; 16],
    nonce: [u8; 32],
    body: Vec<u8>,
    signature_der: Vec<u8>,
}

impl SignedCallControl {
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes(
        kind: CallControlKind,
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        recipient_device_id: [u8; 16],
        nonce: [u8; 32],
        body: &[u8],
    ) -> Result<Vec<u8>, CallControlError> {
        validate_fields(
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
        )?;
        let mut bytes =
            Vec::with_capacity(DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4 + body.len());
        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        bytes.push(kind as u8);
        bytes.extend_from_slice(&call_id);
        bytes.extend_from_slice(&membership_epoch.to_be_bytes());
        bytes.extend_from_slice(&sender_device_id);
        bytes.extend_from_slice(&recipient_device_id);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(body);
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        kind: CallControlKind,
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        recipient_device_id: [u8; 16],
        nonce: [u8; 32],
        body: Vec<u8>,
        signature_der: Vec<u8>,
    ) -> Result<Self, CallControlError> {
        Self::signing_bytes(
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            &body,
        )?;
        if !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_der.len()) {
            return Err(CallControlError::InvalidInput);
        }
        Ok(Self {
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
            signature_der,
        })
    }

    pub fn decode(wire: &[u8]) -> Result<Self, CallControlError> {
        let fixed = DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4;
        if wire.len() < fixed + 1 || !wire.starts_with(DOMAIN) {
            return Err(CallControlError::InvalidInput);
        }
        let mut cursor = DOMAIN.len();
        let version = read_u16(wire, &mut cursor)?;
        if version != VERSION {
            return Err(CallControlError::InvalidInput);
        }
        let kind = CallControlKind::try_from(read_u8(wire, &mut cursor)?)?;
        let call_id = read_array::<16>(wire, &mut cursor)?;
        let membership_epoch = read_u64(wire, &mut cursor)?;
        let sender_device_id = read_array::<16>(wire, &mut cursor)?;
        let recipient_device_id = read_array::<16>(wire, &mut cursor)?;
        let nonce = read_array::<32>(wire, &mut cursor)?;
        let body_len = read_u32(wire, &mut cursor)? as usize;
        if body_len == 0 || body_len > MAX_CALL_CONTROL_BODY_BYTES {
            return Err(CallControlError::InvalidInput);
        }
        let body_end = cursor
            .checked_add(body_len)
            .ok_or(CallControlError::InvalidInput)?;
        if body_end >= wire.len() {
            return Err(CallControlError::InvalidInput);
        }
        let body = wire[cursor..body_end].to_vec();
        cursor = body_end;
        let signature_len = read_u8(wire, &mut cursor)? as usize;
        if !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_len)
            || cursor.checked_add(signature_len) != Some(wire.len())
        {
            return Err(CallControlError::InvalidInput);
        }
        let signature_der = wire[cursor..].to_vec();
        Self::from_signed_parts(
            kind,
            call_id,
            membership_epoch,
            sender_device_id,
            recipient_device_id,
            nonce,
            body,
            signature_der,
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, CallControlError> {
        let mut wire = Self::signing_bytes(
            self.kind,
            self.call_id,
            self.membership_epoch,
            self.sender_device_id,
            self.recipient_device_id,
            self.nonce,
            &self.body,
        )?;
        wire.push(self.signature_der.len() as u8);
        wire.extend_from_slice(&self.signature_der);
        Ok(wire)
    }

    pub fn verify_signature(
        &self,
        sender_signing_public_sec1: &[u8],
        expected_signing_fingerprint: &[u8; 32],
    ) -> Result<(), CallControlError> {
        if sender_signing_public_sec1.len() != 65 || sender_signing_public_sec1[0] != 4 {
            return Err(CallControlError::InvalidSignature);
        }
        let actual_fingerprint: [u8; 32] = Sha256::digest(sender_signing_public_sec1).into();
        if &actual_fingerprint != expected_signing_fingerprint {
            return Err(CallControlError::IdentityMismatch);
        }
        let key = VerifyingKey::from_sec1_bytes(sender_signing_public_sec1)
            .map_err(|_| CallControlError::InvalidSignature)?;
        let signature = Signature::from_der(&self.signature_der)
            .map_err(|_| CallControlError::InvalidSignature)?;
        key.verify(&self.canonical_signed_bytes()?, &signature)
            .map_err(|_| CallControlError::InvalidSignature)
    }

    pub fn kind(&self) -> CallControlKind {
        self.kind
    }
    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }
    pub fn membership_epoch(&self) -> u64 {
        self.membership_epoch
    }
    pub fn sender_device_id(&self) -> &[u8; 16] {
        &self.sender_device_id
    }
    pub fn recipient_device_id(&self) -> &[u8; 16] {
        &self.recipient_device_id
    }
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    fn canonical_signed_bytes(&self) -> Result<Vec<u8>, CallControlError> {
        Self::signing_bytes(
            self.kind,
            self.call_id,
            self.membership_epoch,
            self.sender_device_id,
            self.recipient_device_id,
            self.nonce,
            &self.body,
        )
    }
}

/// Per-call, per-epoch duplicate/replay guard. Construct a new guard for each
/// authorized membership epoch and drop it when that session is torn down.
pub struct CallControlReplayGuard {
    call_id: [u8; 16],
    membership_epoch: u64,
    local_device_id: [u8; 16],
    peer_device_id: [u8; 16],
    nonces: HashSet<[u8; 32]>,
}

impl CallControlReplayGuard {
    pub fn new(
        call_id: [u8; 16],
        membership_epoch: u64,
        local_device_id: [u8; 16],
        peer_device_id: [u8; 16],
    ) -> Result<Self, CallControlError> {
        if call_id == [0; 16]
            || membership_epoch == 0
            || local_device_id == [0; 16]
            || peer_device_id == [0; 16]
            || local_device_id == peer_device_id
        {
            return Err(CallControlError::InvalidInput);
        }
        Ok(Self {
            call_id,
            membership_epoch,
            local_device_id,
            peer_device_id,
            nonces: HashSet::new(),
        })
    }

    /// Verifies exact call/epoch/device context, the pinned sender-key
    /// fingerprint, signature and one-time nonce before allowing processing.
    /// A failed check never consumes a nonce.
    pub fn verify_and_accept(
        &mut self,
        envelope: &SignedCallControl,
        sender_signing_public_sec1: &[u8],
        expected_signing_fingerprint: &[u8; 32],
    ) -> Result<(), CallControlError> {
        if envelope.call_id != self.call_id
            || envelope.membership_epoch != self.membership_epoch
            || envelope.sender_device_id != self.peer_device_id
            || envelope.recipient_device_id != self.local_device_id
        {
            return Err(CallControlError::ContextMismatch);
        }
        envelope.verify_signature(sender_signing_public_sec1, expected_signing_fingerprint)?;
        if self.nonces.contains(&envelope.nonce) {
            return Err(CallControlError::Replay);
        }
        if self.nonces.len() >= MAX_CALL_CONTROL_REPLAY_NONCES {
            return Err(CallControlError::Capacity);
        }
        self.nonces.insert(envelope.nonce);
        Ok(())
    }
}

fn validate_fields(
    call_id: [u8; 16],
    membership_epoch: u64,
    sender_device_id: [u8; 16],
    recipient_device_id: [u8; 16],
    nonce: [u8; 32],
    body: &[u8],
) -> Result<(), CallControlError> {
    if call_id == [0; 16]
        || membership_epoch == 0
        || sender_device_id == [0; 16]
        || recipient_device_id == [0; 16]
        || sender_device_id == recipient_device_id
        || nonce == [0; 32]
        || body.is_empty()
        || body.len() > MAX_CALL_CONTROL_BODY_BYTES
    {
        return Err(CallControlError::InvalidInput);
    }
    Ok(())
}

fn read_u8(wire: &[u8], cursor: &mut usize) -> Result<u8, CallControlError> {
    let value = *wire.get(*cursor).ok_or(CallControlError::InvalidInput)?;
    *cursor += 1;
    Ok(value)
}
fn read_u16(wire: &[u8], cursor: &mut usize) -> Result<u16, CallControlError> {
    let bytes = read_array::<2>(wire, cursor)?;
    Ok(u16::from_be_bytes(bytes))
}
fn read_u32(wire: &[u8], cursor: &mut usize) -> Result<u32, CallControlError> {
    let bytes = read_array::<4>(wire, cursor)?;
    Ok(u32::from_be_bytes(bytes))
}
fn read_u64(wire: &[u8], cursor: &mut usize) -> Result<u64, CallControlError> {
    let bytes = read_array::<8>(wire, cursor)?;
    Ok(u64::from_be_bytes(bytes))
}
fn read_array<const N: usize>(
    wire: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], CallControlError> {
    let end = (*cursor)
        .checked_add(N)
        .ok_or(CallControlError::InvalidInput)?;
    let bytes = wire
        .get(*cursor..end)
        .ok_or(CallControlError::InvalidInput)?
        .try_into()
        .map_err(|_| CallControlError::InvalidInput)?;
    *cursor = end;
    Ok(bytes)
}

/// Encode a v1 setup body. `payload` excludes the two-byte body version/phase
/// header; the shared codec validates the kind/phase-specific exact layout.
/// Returns encoded bytes, zero for insufficient output capacity, negative on invalid input.
/// # Safety
/// Payload/output pointers must be valid for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_setup_body_encode(
    kind: u8,
    phase: u8,
    payload: *const u8,
    payload_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let Some(kind) = CallControlKind::try_from(kind).ok() else {
        return -1;
    };
    if payload.is_null() || payload_len == 0 || payload_len > 104 {
        return -1;
    }
    let payload = unsafe { core::slice::from_raw_parts(payload, payload_len) };
    let Ok(message) = CallSetupBody::decode(kind, phase, payload) else {
        return -1;
    };
    let Ok(body) = encode_call_setup_body(&message) else {
        return -1;
    };
    copy_ffi_output(&body, output, capacity)
}

/// Decode a v1 setup body to its phase and canonical phase payload.
/// # Safety
/// Body, phase output and payload output ranges must be valid.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_setup_body_decode(
    kind: u8,
    body: *const u8,
    body_len: usize,
    phase_out: *mut u8,
    payload_out: *mut u8,
    capacity: usize,
) -> isize {
    let Some(kind) = CallControlKind::try_from(kind).ok() else {
        return -1;
    };
    if body.is_null() || phase_out.is_null() || body_len < 3 || body_len > 110 {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) };
    let Ok((phase, message)) = decode_call_setup_body(kind, body) else {
        return -1;
    };
    let Ok((_, canonical_phase, payload)) = message.encode() else {
        return -1;
    };
    if phase != canonical_phase {
        return -1;
    }
    let written = copy_ffi_output(&payload, payload_out, capacity);
    if written > 0 {
        unsafe {
            *phase_out = phase;
        }
    }
    written
}

/// Create canonical bytes for endpoint signing. The caller signs these bytes with
/// its platform-held device key; private keys never enter this API.
/// Returns written bytes, zero for insufficient output capacity, negative for invalid input.
/// # Safety
/// Fixed pointers must reference the documented sizes; body/output ranges must be valid.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_signing_bytes(
    kind: u8,
    call_id: *const u8,
    epoch: u64,
    sender: *const u8,
    recipient: *const u8,
    nonce: *const u8,
    body: *const u8,
    body_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let (Some(kind), Some(call_id), Some(sender), Some(recipient), Some(nonce)) = (
        CallControlKind::try_from(kind).ok(),
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(sender) },
        unsafe { read_ffi_array::<16>(recipient) },
        unsafe { read_ffi_array::<32>(nonce) },
    ) else {
        return -1;
    };
    if body.is_null() || body_len == 0 || body_len > MAX_CALL_CONTROL_BODY_BYTES {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) };
    let Ok(bytes) =
        SignedCallControl::signing_bytes(kind, call_id, epoch, sender, recipient, nonce, body)
    else {
        return -1;
    };
    copy_ffi_output(&bytes, output, capacity)
}

/// Assemble a canonical signed envelope after platform signing.
/// # Safety
/// Input/output pointers must be valid for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_encode(
    kind: u8,
    call_id: *const u8,
    epoch: u64,
    sender: *const u8,
    recipient: *const u8,
    nonce: *const u8,
    body: *const u8,
    body_len: usize,
    signature: *const u8,
    signature_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    let (Some(kind), Some(call_id), Some(sender), Some(recipient), Some(nonce)) = (
        CallControlKind::try_from(kind).ok(),
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(sender) },
        unsafe { read_ffi_array::<16>(recipient) },
        unsafe { read_ffi_array::<32>(nonce) },
    ) else {
        return -1;
    };
    if body.is_null()
        || body_len == 0
        || body_len > MAX_CALL_CONTROL_BODY_BYTES
        || signature.is_null()
        || !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&signature_len)
    {
        return -1;
    }
    let body = unsafe { core::slice::from_raw_parts(body, body_len) }.to_vec();
    let signature = unsafe { core::slice::from_raw_parts(signature, signature_len) }.to_vec();
    let Ok(envelope) = SignedCallControl::from_signed_parts(
        kind, call_id, epoch, sender, recipient, nonce, body, signature,
    ) else {
        return -1;
    };
    match envelope.encode() {
        Ok(wire) => copy_ffi_output(&wire, output, capacity),
        Err(_) => -1,
    }
}

/// Decode one canonical signed envelope into an opaque handle.
/// # Safety
/// `wire` must be readable for `wire_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_decode(
    wire: *const u8,
    wire_len: usize,
) -> *mut SignedCallControl {
    if wire.is_null() || wire_len > MAX_CALL_CONTROL_BODY_BYTES + 256 {
        return core::ptr::null_mut();
    }
    match SignedCallControl::decode(unsafe { core::slice::from_raw_parts(wire, wire_len) }) {
        Ok(value) => Box::into_raw(Box::new(value)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Copy envelope metadata into caller-owned buffers. Returns one on success.
/// # Safety
/// Handle and output buffers must be live and disjoint.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_metadata(
    handle: *const SignedCallControl,
    kind_out: *mut u8,
    call_id_out: *mut u8,
    epoch_out: *mut u64,
    sender_out: *mut u8,
    recipient_out: *mut u8,
    nonce_out: *mut u8,
) -> i32 {
    if handle.is_null()
        || kind_out.is_null()
        || call_id_out.is_null()
        || epoch_out.is_null()
        || sender_out.is_null()
        || recipient_out.is_null()
        || nonce_out.is_null()
    {
        return 0;
    }
    let value = unsafe { &*handle };
    unsafe {
        *kind_out = value.kind as u8;
        *epoch_out = value.membership_epoch;
        core::ptr::copy_nonoverlapping(value.call_id.as_ptr(), call_id_out, 16);
        core::ptr::copy_nonoverlapping(value.sender_device_id.as_ptr(), sender_out, 16);
        core::ptr::copy_nonoverlapping(value.recipient_device_id.as_ptr(), recipient_out, 16);
        core::ptr::copy_nonoverlapping(value.nonce.as_ptr(), nonce_out, 32);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_body_len(
    handle: *const SignedCallControl,
) -> usize {
    if handle.is_null() {
        return 0;
    }
    unsafe { &*handle }.body.len()
}

/// Copy the opaque control body. Returns bytes written, negative on failure.
/// # Safety
/// Handle must be live and output must be writable for capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_body_copy(
    handle: *const SignedCallControl,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    copy_ffi_output(unsafe { &*handle }.body(), output, capacity)
}

#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_free(handle: *mut SignedCallControl) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Create a bounded replay guard for one exact live call/epoch and peer pair.
/// # Safety
/// Fixed input arrays must be readable for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_new(
    call_id: *const u8,
    epoch: u64,
    local_device: *const u8,
    peer_device: *const u8,
) -> *mut CallControlReplayGuard {
    let (Some(call), Some(local), Some(peer)) = (
        unsafe { read_ffi_array::<16>(call_id) },
        unsafe { read_ffi_array::<16>(local_device) },
        unsafe { read_ffi_array::<16>(peer_device) },
    ) else {
        return core::ptr::null_mut();
    };
    match CallControlReplayGuard::new(call, epoch, local, peer) {
        Ok(value) => Box::into_raw(Box::new(value)),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Verify envelope context, pinned-key fingerprint, signature and nonce exactly once.
/// Result: 1 accepted; -1 bad arguments; -2 context mismatch; -3 identity mismatch;
/// -4 signature invalid; -5 replay; -6 guard capacity; -7 malformed envelope.
/// # Safety
/// Handles must be live, public key readable for 65 bytes, fingerprint for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_verify(
    guard: *mut CallControlReplayGuard,
    envelope: *const SignedCallControl,
    public_key: *const u8,
    fingerprint: *const u8,
) -> i32 {
    if guard.is_null() || envelope.is_null() || public_key.is_null() || fingerprint.is_null() {
        return -1;
    }
    let public = unsafe { core::slice::from_raw_parts(public_key, 65) };
    let fingerprint: &[u8; 32] =
        match unsafe { core::slice::from_raw_parts(fingerprint, 32) }.try_into() {
            Ok(v) => v,
            Err(_) => return -1,
        };
    match unsafe { &mut *guard }.verify_and_accept(unsafe { &*envelope }, public, fingerprint) {
        Ok(()) => 1,
        Err(CallControlError::ContextMismatch) => -2,
        Err(CallControlError::IdentityMismatch) => -3,
        Err(CallControlError::InvalidSignature) => -4,
        Err(CallControlError::Replay) => -5,
        Err(CallControlError::Capacity) => -6,
        Err(CallControlError::InvalidInput) => -7,
    }
}

#[no_mangle]
pub unsafe extern "C" fn serein_core_call_control_replay_guard_free(
    guard: *mut CallControlReplayGuard,
) {
    if !guard.is_null() {
        drop(unsafe { Box::from_raw(guard) });
    }
}

unsafe fn read_ffi_array<const N: usize>(ptr: *const u8) -> Option<[u8; N]> {
    if ptr.is_null() {
        return None;
    }
    Some(
        unsafe { core::slice::from_raw_parts(ptr, N) }
            .try_into()
            .ok()?,
    )
}

fn copy_ffi_output(bytes: &[u8], output: *mut u8, capacity: usize) -> isize {
    if output.is_null() {
        return -1;
    }
    if bytes.len() > capacity {
        return 0;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    bytes.len() as isize
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, DerSignature, SigningKey};

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn signed_fixture(nonce: [u8; 32]) -> (SignedCallControl, Vec<u8>, [u8; 32]) {
        let key = signing_key(0x31);
        let public = key.verifying_key().to_encoded_point(false);
        let signing_bytes = SignedCallControl::signing_bytes(
            CallControlKind::KeyShare,
            [1; 16],
            7,
            [2; 16],
            [3; 16],
            nonce,
            b"public key share bytes",
        )
        .unwrap();
        let signature: DerSignature = key.sign(&signing_bytes);
        let envelope = SignedCallControl::from_signed_parts(
            CallControlKind::KeyShare,
            [1; 16],
            7,
            [2; 16],
            [3; 16],
            nonce,
            b"public key share bytes".to_vec(),
            signature.as_bytes().to_vec(),
        )
        .unwrap();
        let fingerprint = Sha256::digest(public.as_bytes()).into();
        (envelope, public.as_bytes().to_vec(), fingerprint)
    }

    #[test]
    fn signed_envelope_round_trips_and_nonce_is_accepted_once() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let encoded = envelope.encode().unwrap();
        let decoded = SignedCallControl::decode(&encoded).unwrap();
        assert_eq!(decoded, envelope);
        let mut guard = CallControlReplayGuard::new([1; 16], 7, [3; 16], [2; 16]).unwrap();
        guard
            .verify_and_accept(&decoded, &public, &fingerprint)
            .unwrap();
        assert_eq!(
            guard.verify_and_accept(&decoded, &public, &fingerprint),
            Err(CallControlError::Replay)
        );
    }

    #[test]
    fn ffi_signing_encode_decode_and_replay_guard_round_trip() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let body = envelope.body();
        let mut signing = vec![0; DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4 + body.len()];
        let written = unsafe {
            serein_core_call_control_signing_bytes(
                envelope.kind as u8,
                envelope.call_id.as_ptr(),
                envelope.membership_epoch,
                envelope.sender_device_id.as_ptr(),
                envelope.recipient_device_id.as_ptr(),
                envelope.nonce.as_ptr(),
                body.as_ptr(),
                body.len(),
                signing.as_mut_ptr(),
                signing.len(),
            )
        };
        assert_eq!(written as usize, signing.len());
        assert_eq!(
            signing,
            SignedCallControl::signing_bytes(
                envelope.kind,
                envelope.call_id,
                envelope.membership_epoch,
                envelope.sender_device_id,
                envelope.recipient_device_id,
                envelope.nonce,
                body,
            )
            .unwrap()
        );
        let wire = envelope.encode().unwrap();
        let decoded = unsafe { serein_core_call_control_decode(wire.as_ptr(), wire.len()) };
        assert!(!decoded.is_null());
        let mut guard = unsafe {
            serein_core_call_control_replay_guard_new(
                envelope.call_id.as_ptr(),
                envelope.membership_epoch,
                envelope.recipient_device_id.as_ptr(),
                envelope.sender_device_id.as_ptr(),
            )
        };
        assert!(!guard.is_null());
        assert_eq!(
            unsafe {
                serein_core_call_control_replay_guard_verify(
                    guard,
                    decoded,
                    public.as_ptr(),
                    fingerprint.as_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_control_replay_guard_verify(
                    guard,
                    decoded,
                    public.as_ptr(),
                    fingerprint.as_ptr(),
                )
            },
            -5
        );
        let mut kind = 0;
        let mut call = [0; 16];
        let mut epoch = 0;
        let mut sender = [0; 16];
        let mut recipient = [0; 16];
        let mut nonce = [0; 32];
        assert_eq!(
            unsafe {
                serein_core_call_control_metadata(
                    decoded,
                    &mut kind,
                    call.as_mut_ptr(),
                    &mut epoch,
                    sender.as_mut_ptr(),
                    recipient.as_mut_ptr(),
                    nonce.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(kind, 1);
        assert_eq!(call, envelope.call_id);
        assert_eq!(epoch, 7);
        assert_eq!(sender, envelope.sender_device_id);
        assert_eq!(recipient, envelope.recipient_device_id);
        assert_eq!(nonce, envelope.nonce);
        let mut copied = vec![0; body.len()];
        assert_eq!(
            unsafe {
                serein_core_call_control_body_copy(decoded, copied.as_mut_ptr(), copied.len())
            } as usize,
            body.len()
        );
        assert_eq!(copied, body);
        unsafe {
            serein_core_call_control_free(decoded);
            serein_core_call_control_replay_guard_free(guard);
        }
        guard = core::ptr::null_mut();
        assert!(guard.is_null());
    }

    #[test]
    fn signature_binds_call_epoch_sender_recipient_nonce_and_body() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        envelope.verify_signature(&public, &fingerprint).unwrap();
        let mut wire = envelope.encode().unwrap();
        let body_offset = DOMAIN.len() + 2 + 1 + 16 + 8 + 16 + 16 + 32 + 4;
        wire[body_offset] ^= 1;
        let changed = SignedCallControl::decode(&wire).unwrap();
        assert_eq!(
            changed.verify_signature(&public, &fingerprint),
            Err(CallControlError::InvalidSignature)
        );
        let wrong_fingerprint = [0x77; 32];
        assert_eq!(
            envelope.verify_signature(&public, &wrong_fingerprint),
            Err(CallControlError::IdentityMismatch)
        );
        assert_eq!(
            envelope.verify_signature(&[1; 65], &fingerprint),
            Err(CallControlError::InvalidSignature)
        );
    }

    #[test]
    fn replay_guard_rejects_wrong_context_without_consuming_valid_nonce() {
        let (envelope, public, fingerprint) = signed_fixture([9; 32]);
        let mut wrong_guard = CallControlReplayGuard::new([1; 16], 8, [3; 16], [2; 16]).unwrap();
        assert_eq!(
            wrong_guard.verify_and_accept(&envelope, &public, &fingerprint),
            Err(CallControlError::ContextMismatch)
        );
        let mut guard = CallControlReplayGuard::new([1; 16], 7, [3; 16], [2; 16]).unwrap();
        let wrong_key = signing_key(0x52);
        let wrong_public = wrong_key.verifying_key().to_encoded_point(false);
        let wrong_fingerprint = Sha256::digest(wrong_public.as_bytes()).into();
        assert_eq!(
            guard.verify_and_accept(&envelope, wrong_public.as_bytes(), &wrong_fingerprint),
            Err(CallControlError::InvalidSignature)
        );
        guard
            .verify_and_accept(&envelope, &public, &fingerprint)
            .unwrap();
    }

    #[test]
    fn signed_call_lifecycle_kinds_round_trip_with_shared_wire_values() {
        let kinds = [
            CallControlKind::CreateCall,
            CallControlKind::AcceptCall,
            CallControlKind::DeclineCall,
            CallControlKind::LeaveCall,
            CallControlKind::EndCall,
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            let envelope = SignedCallControl::from_signed_parts(
                kind,
                [1; 16],
                1,
                [2; 16],
                [3; 16],
                [index as u8 + 1; 32],
                vec![1],
                vec![0x30; 8],
            )
            .unwrap();
            assert_eq!(
                SignedCallControl::decode(&envelope.encode().unwrap()),
                Ok(envelope)
            );
        }
    }

    #[test]
    fn shared_setup_body_codec_round_trips_all_phases_and_rejects_bad_shapes() {
        let share = CallSetupBody::PublicShares {
            layer1: [1; 32],
            layer2: [2; 32],
        };
        let share_body = encode_call_setup_body(&share).unwrap();
        assert_eq!(&share_body[..2], &[1, CALL_SETUP_PUBLIC_SHARES_PHASE]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &share_body),
            Ok((1, share.clone()))
        );

        let signer = signing_key(0x62);
        let signature: Signature = signer.sign(b"Serein transcript fixture");
        let transcript_signature = CallSetupBody::TranscriptSignature {
            transcript_hash: [3; 32],
            signature_der: signature.to_der().as_bytes().to_vec(),
        };
        let transcript_body = encode_call_setup_body(&transcript_signature).unwrap();
        assert_eq!(
            &transcript_body[..2],
            &[1, CALL_SETUP_TRANSCRIPT_SIGNATURE_PHASE]
        );
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &transcript_body),
            Ok((2, transcript_signature.clone()))
        );

        let confirmation =
            CallSetupBody::KeyConfirmation([[4; 32], [5; 32]].concat().try_into().unwrap());
        let confirmation_body = encode_call_setup_body(&confirmation).unwrap();
        assert_eq!(&confirmation_body[..2], &[1, CALL_SETUP_CONFIRMATION_PHASE]);
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyConfirmation, &confirmation_body),
            Ok((1, confirmation))
        );

        let mut bad_version = confirmation_body.clone();
        bad_version[0] = 2;
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyConfirmation, &bad_version),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            decode_call_setup_body(CallControlKind::KeyShare, &[1, 1]),
            Err(CallControlError::InvalidInput)
        );
        assert!(CallSetupBody::decode(CallControlKind::KeyShare, 2, &[3; 64]).is_err());

        let (_, phase, payload) = share.encode().unwrap();
        let mut encoded = [0_u8; 110];
        let written = unsafe {
            serein_core_call_setup_body_encode(
                1,
                phase,
                payload.as_ptr(),
                payload.len(),
                encoded.as_mut_ptr(),
                encoded.len(),
            )
        };
        assert_eq!(&encoded[..written as usize], share_body);
        let mut decoded_phase = 0;
        let mut decoded_payload = [0_u8; 104];
        let decoded = unsafe {
            serein_core_call_setup_body_decode(
                1,
                encoded.as_ptr(),
                written as usize,
                &mut decoded_phase,
                decoded_payload.as_mut_ptr(),
                decoded_payload.len(),
            )
        };
        assert_eq!(decoded_phase, 1);
        assert_eq!(&decoded_payload[..decoded as usize], payload);
    }

    #[test]
    fn decoder_rejects_trailing_data_unknown_version_kind_and_oversized_body() {
        let (envelope, _, _) = signed_fixture([9; 32]);
        let wire = envelope.encode().unwrap();
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(
            SignedCallControl::decode(&trailing),
            Err(CallControlError::InvalidInput)
        );
        let mut bad_version = wire.clone();
        bad_version[DOMAIN.len() + 1] = 2;
        assert_eq!(
            SignedCallControl::decode(&bad_version),
            Err(CallControlError::InvalidInput)
        );
        let mut bad_kind = wire.clone();
        bad_kind[DOMAIN.len() + 2] = 0xff;
        assert_eq!(
            SignedCallControl::decode(&bad_kind),
            Err(CallControlError::InvalidInput)
        );
        assert_eq!(
            SignedCallControl::signing_bytes(
                CallControlKind::KeyShare,
                [1; 16],
                7,
                [2; 16],
                [3; 16],
                [9; 32],
                &vec![0; MAX_CALL_CONTROL_BODY_BYTES + 1],
            ),
            Err(CallControlError::InvalidInput)
        );
    }
}
