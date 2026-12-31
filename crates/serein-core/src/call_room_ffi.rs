//! C ABI for the staged sender-key room runtime.
//!
//! These handles wrap [`RoomMediaRuntime`] in a mutex and never export raw
//! sender keys or call secrets. Platform-held P-256 device signing keys stay in
//! platform key stores: sealing returns the exact signing bytes and the caller
//! returns a DER signature which shared core verifies against the locally
//! pinned device key before producing the publishable frame.
//!
//! Error codes used by the functions below:
//!  -1 null/invalid argument
//!  -2 invalid state / staged keys still incomplete
//!  -3 malformed or oversized input
//!  -4 wrong pair, duplicate key, or key that does not match the pinned identity
//!  -5 invalid candidate or readiness proof set
//!  -6 track not authorized for this device/epoch
//!  -7 media context/authentication mismatch
//!  -8 output too small
//!  -9 replay or too-old media frame
//! -10 invalid media signature
//! -11 media sequence exhausted
//! -12 unsupported or unimplemented call cipher suite

use std::sync::Mutex;

use crate::call_handshake::EstablishedCallHandshake;
use crate::call_room_candidate::{RoomEpochTip, RoomMember, RoomTrackRoute};
use crate::call_room_control::{
    decode_room_candidate, decode_room_commit, decode_room_key_envelope, decode_room_ready,
    encode_room_candidate, encode_room_commit, encode_room_key_envelope, encode_room_ready,
    RoomCandidateAnnouncement, RoomCommitBody, RoomControlMessage, RoomKeyEnvelopeBody,
    RoomReadyBody, ROOM_CONTROL_MAX_BODY_BYTES, ROOM_CONTROL_PHASE_CANDIDATE,
    ROOM_CONTROL_PHASE_COMMIT, ROOM_CONTROL_PHASE_KEY_ENVELOPE, ROOM_CONTROL_PHASE_READY,
    ROOM_CONTROL_VERSION,
};
use crate::call_room_keys::{RoomSenderKeys, ROOM_MAX_DEVICES, ROOM_SEALED_KEYS_BYTES};
use crate::call_room_media::{
    PinnedRoomMember, RoomMediaError, RoomMediaRuntime, RoomRuntimeError, ROOM_FRAME_HEADER_BYTES,
    ROOM_FRAME_TAG_BYTES,
};

const MAX_PIN_BLOCK_BYTES: usize = 1 + ROOM_MAX_DEVICES * (16 + 65);
const MAX_SIGNATURE_BLOCK_BYTES: usize = 1 + ROOM_MAX_DEVICES * (16 + 64);

/// Opaque synchronized room runtime shared by C, JNI, Swift, and WebAssembly.
pub struct SereinRoomMediaRuntime(Mutex<RoomMediaRuntime>);

/// Create a runtime at an already authenticated bootstrap/committed tip.
///
/// # Safety
/// `call_id`, `local_device_id`, and `commitment` must be readable for 16, 16,
/// and 32 bytes respectively.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_new(
    call_id: *const u8,
    local_device_id: *const u8,
    epoch: u64,
    commitment: *const u8,
) -> *mut SereinRoomMediaRuntime {
    let (Some(call), Some(local), Some(commitment)) = (
        unsafe { read_array::<16>(call_id) },
        unsafe { read_array::<16>(local_device_id) },
        unsafe { read_array::<32>(commitment) },
    ) else {
        return core::ptr::null_mut();
    };
    match RoomMediaRuntime::new(call, local, RoomEpochTip { epoch, commitment }) {
        Ok(runtime) => Box::into_raw(Box::new(SereinRoomMediaRuntime(Mutex::new(runtime)))),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Create a runtime at an already authenticated bootstrap/committed tip bound
/// to an explicit, implemented call cipher suite. Returns null for reserved or
/// unknown suites.
///
/// # Safety
/// `call_id`, `local_device_id`, and `commitment` must be readable for 16, 16,
/// and 32 bytes respectively.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_new_with_suite(
    call_id: *const u8,
    local_device_id: *const u8,
    epoch: u64,
    commitment: *const u8,
    cipher_suite: u16,
) -> *mut SereinRoomMediaRuntime {
    let (Some(call), Some(local), Some(commitment)) = (
        unsafe { read_array::<16>(call_id) },
        unsafe { read_array::<16>(local_device_id) },
        unsafe { read_array::<32>(commitment) },
    ) else {
        return core::ptr::null_mut();
    };
    match RoomMediaRuntime::new_for_suite(cipher_suite, call, local, RoomEpochTip { epoch, commitment }) {
        Ok(runtime) => Box::into_raw(Box::new(SereinRoomMediaRuntime(Mutex::new(runtime)))),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Return the negotiated call cipher suite ID active for this room runtime, or
/// `0` for a null/poisoned handle.
///
/// # Safety
/// A non-null handle must be live.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_suite(handle: *const SereinRoomMediaRuntime) -> u16 {
    if handle.is_null() {
        return 0;
    }
    match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime.cipher_suite(),
        Err(_) => 0,
    }
}

/// Copy the runtime's current authenticated epoch tip.
/// Returns 1 on success or a negative error code.
///
/// # Safety
/// `handle` must be live; outputs must be writable for 8 and 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_tip(
    handle: *const SereinRoomMediaRuntime,
    epoch_out: *mut u64,
    commitment_out: *mut u8,
) -> i32 {
    if handle.is_null() || epoch_out.is_null() || commitment_out.is_null() {
        return -1;
    }
    let runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    let tip = runtime.tip();
    unsafe {
        epoch_out.write(tip.epoch);
        std::ptr::copy_nonoverlapping(tip.commitment.as_ptr(), commitment_out, 32);
    }
    1
}

/// Stage one candidate announcement for this runtime.
///
/// `candidate_body` is the canonical bytes produced by the room-candidate
/// encoder (version/phase/roster/routes). `pin_block` is `u8 count` followed by
/// `count` entries of `device_id[16] || signing_public_sec1[65]`; every roster
/// member must appear exactly once. `local_layer1_private` and
/// `local_layer2_private` are 32 fresh platform-CSPRNG sender key layers; they
/// are copied into zeroizing Rust storage and never exported again.
/// Writes the staged target epoch and commitment to the two out pointers.
/// Returns 1 on success or a negative error code.
///
/// # Safety
/// Pointers must be readable for their documented lengths; outputs writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_stage(
    handle: *mut SereinRoomMediaRuntime,
    candidate_body: *const u8,
    candidate_body_len: usize,
    pin_block: *const u8,
    pin_block_len: usize,
    local_layer1_private: *const u8,
    local_layer2_private: *const u8,
    epoch_out: *mut u64,
    commitment_out: *mut u8,
) -> i32 {
    if handle.is_null() || epoch_out.is_null() || commitment_out.is_null() {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(candidate_body, candidate_body_len, 8192) }) else {
        return -1;
    };
    let Ok(announcement) = decode_room_candidate(body) else {
        return -3;
    };
    let Some(pin_bytes) = (unsafe { read_bytes(pin_block, pin_block_len, MAX_PIN_BLOCK_BYTES) })
    else {
        return -1;
    };
    let (Some(layer1), Some(layer2)) =
        (unsafe { read_array::<32>(local_layer1_private) }, unsafe {
            read_array::<32>(local_layer2_private)
        })
    else {
        return -1;
    };
    let Ok(local_keys) = RoomSenderKeys::from_bytes(layer1, layer2) else {
        return -4;
    };
    let Some(pins) = decode_pins(pin_bytes, &announcement.roster) else {
        return -4;
    };
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.stage(
        announcement.predecessor,
        announcement.target_epoch,
        pins,
        announcement.routes,
        local_keys,
    ) {
        Ok(tip) => {
            unsafe {
                epoch_out.write(tip.epoch);
                std::ptr::copy_nonoverlapping(tip.commitment.as_ptr(), commitment_out, 32);
            }
            1
        }
        Err(error) => map_runtime_error(error),
    }
}

/// Wrap this runtime's staged sender keys for one peer using the confirmed pair
/// handshake bound to the staged candidate. `nonce1` and `nonce2` are fresh
/// 12-byte CSPRNG inputs. Writes exactly `ROOM_SEALED_KEYS_BYTES` to `output`.
/// Returns bytes written or a negative error code.
///
/// # Safety
/// `handle` and `pair` must be live; fixed-size inputs readable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_wrap_for(
    handle: *mut SereinRoomMediaRuntime,
    peer_device_id: *const u8,
    pair: *const EstablishedCallHandshake,
    nonce1: *const u8,
    nonce2: *const u8,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || pair.is_null() || output.is_null() {
        return -1;
    }
    let (Some(peer), Some(nonce1), Some(nonce2)) = (
        unsafe { read_array::<16>(peer_device_id) },
        unsafe { read_array::<12>(nonce1) },
        unsafe { read_array::<12>(nonce2) },
    ) else {
        return -1;
    };
    if output_capacity < ROOM_SEALED_KEYS_BYTES {
        return -8;
    }
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.wrap_for(peer, unsafe { &*pair }, nonce1, nonce2) {
        Ok(envelope) => unsafe { write_output(&envelope, output, output_capacity) }
            .unwrap_or_else(|error| error),
        Err(error) => map_runtime_error(error) as isize,
    }
}

/// Install one peer's sealed sender-key envelope into the staged candidate.
/// The caller must have already verified the enclosing signed control and its
/// replay fence. Returns 1 on success or a negative error code.
///
/// # Safety
/// `handle`, `pair`, and `envelope` must be live/readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_install_from(
    handle: *mut SereinRoomMediaRuntime,
    peer_device_id: *const u8,
    pair: *const EstablishedCallHandshake,
    envelope: *const u8,
    envelope_len: usize,
) -> i32 {
    if handle.is_null() || pair.is_null() {
        return -1;
    }
    let Some(peer) = (unsafe { read_array::<16>(peer_device_id) }) else {
        return -1;
    };
    let Some(envelope) = (unsafe { read_bytes(envelope, envelope_len, ROOM_SEALED_KEYS_BYTES) })
    else {
        return -1;
    };
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.install_from(peer, unsafe { &*pair }, envelope) {
        Ok(()) => 1,
        Err(error) => map_runtime_error(error),
    }
}

/// Copy the exact bytes this device must sign with its pinned P-256 device
/// signing key once all peer key envelopes are installed. SHA-256 ECDSA over
/// these bytes yields the fixed-width signature expected by `commit`.
/// Returns bytes written or a negative error code.
///
/// # Safety
/// `handle` must be live; `output` writable for `output_capacity`.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_ready_signing_bytes(
    handle: *const SereinRoomMediaRuntime,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    let runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.ready_signing_bytes() {
        Ok(bytes) => {
            if output_capacity < bytes.len() {
                return -8;
            }
            unsafe { write_output(&bytes, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(error) => map_runtime_error(error) as isize,
    }
}

/// Abandon the staged candidate for `target_epoch`/`target_commitment`.
/// Returns 1 if a matching stage was aborted, 0 otherwise.
///
/// # Safety
/// `handle` must be live; `target_commitment` readable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_abort(
    handle: *mut SereinRoomMediaRuntime,
    target_epoch: u64,
    target_commitment: *const u8,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(target_commitment) = (unsafe { read_array::<32>(target_commitment) }) else {
        return -1;
    };
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    i32::from(runtime.abort(RoomEpochTip {
        epoch: target_epoch,
        commitment: target_commitment,
    }))
}

/// Commit the staged candidate to become the active media epoch.
/// `signatures` is `u8 count` followed by `count` entries of
/// `device_id[16] || signature[64]` (fixed-width r||s). Every roster member
/// must be present exactly once; proofs are verified against locally pinned
/// signing keys before the active epoch changes. Returns 1 on success or a
/// negative error code.
///
/// # Safety
/// `handle` must be live; buffers readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_commit(
    handle: *mut SereinRoomMediaRuntime,
    target_epoch: u64,
    target_commitment: *const u8,
    signatures: *const u8,
    signatures_len: usize,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(target_commitment) = (unsafe { read_array::<32>(target_commitment) }) else {
        return -1;
    };
    let Some(signature_bytes) =
        (unsafe { read_bytes(signatures, signatures_len, MAX_SIGNATURE_BLOCK_BYTES) })
    else {
        return -1;
    };
    let Some(decoded) = decode_proofs(signature_bytes) else {
        return -3;
    };
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.commit(
        RoomEpochTip {
            epoch: target_epoch,
            commitment: target_commitment,
        },
        &decoded,
    ) {
        Ok(()) => 1,
        Err(error) => map_runtime_error(error),
    }
}

/// Seal one already-encoded audio/video frame for external signing.
///
/// Writes the sealed-but-unsigned group frame to `sealed_out` and the exact
/// signing bytes for the platform device key to `signing_out`. The sequence is
/// consumed even if the platform signing step later fails. Returns the sealed
/// frame length or a negative error code.
///
/// # Safety
/// `handle` must be live; input readable and outputs writable for capacities.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_seal_for_signature(
    handle: *mut SereinRoomMediaRuntime,
    media_kind: u8,
    codec_profile: u16,
    plaintext: *const u8,
    plaintext_len: usize,
    sealed_out: *mut u8,
    sealed_capacity: usize,
    signing_out: *mut u8,
    signing_capacity: usize,
) -> isize {
    if handle.is_null() || plaintext.is_null() || sealed_out.is_null() || signing_out.is_null() {
        return -1;
    }
    let max_plaintext = if media_kind == 1 {
        crate::call_media::CALL_MEDIA_MAX_AUDIO_FRAME_BYTES
    } else if media_kind == 2 {
        crate::call_room_media::ROOM_FRAME_MAX_PLAINTEXT_BYTES
    } else {
        return -1;
    };
    if plaintext_len == 0 || plaintext_len > max_plaintext {
        return -3;
    }
    let required_sealed = plaintext_len
        .checked_add(ROOM_FRAME_HEADER_BYTES)
        .and_then(|value| value.checked_add(2 * ROOM_FRAME_TAG_BYTES));
    let Some(required_sealed) = required_sealed else {
        return -3;
    };
    if sealed_capacity < required_sealed
        || signing_capacity < crate::call_room_keys::ROOM_FRAME_SIGNING_BYTES
    {
        return -8;
    }
    let plaintext = unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) };
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.seal_for_external_signature(media_kind, codec_profile, plaintext) {
        Ok((sealed, signing)) => {
            let written = match unsafe { write_output(&sealed, sealed_out, sealed_capacity) } {
                Ok(length) => length,
                Err(error) => return error,
            };
            if let Err(error) = unsafe { write_output(&signing, signing_out, signing_capacity) } {
                return error;
            }
            written
        }
        Err(error) => map_runtime_error(error) as isize,
    }
}

/// Attach a platform-produced DER P-256 signature to a sealed group frame. The
/// signature is verified against the locally pinned device signing key before
/// returning the publishable frame. Returns bytes written or a negative error.
///
/// # Safety
/// `handle` must be live; buffers readable/writable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_attach_signature(
    handle: *const SereinRoomMediaRuntime,
    sealed_frame: *const u8,
    sealed_frame_len: usize,
    signature_der: *const u8,
    signature_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    let Some(sealed) = (unsafe { read_bytes(sealed_frame, sealed_frame_len, 2 * 1024 * 1024) })
    else {
        return -1;
    };
    let Some(signature) = (unsafe { read_bytes(signature_der, signature_len, 72) }) else {
        return -1;
    };
    let required = match sealed.len().checked_add(signature.len() + 2) {
        Some(required) => required,
        None => return -3,
    };
    if output_capacity < required {
        return -8;
    }
    let runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.attach_signed_frame(sealed, signature) {
        Ok(frame) => {
            unsafe { write_output(&frame, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(error) => map_runtime_error(error) as isize,
    }
}

/// Open one incoming sender-attributed room frame for an authorized remote
/// sender in the runtime's active epoch. Returns plaintext bytes or a negative
/// error code. The expected output capacity is checked before replay state is
/// committed.
///
/// # Safety
/// `handle` must be live; buffers readable/writable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_open(
    handle: *mut SereinRoomMediaRuntime,
    media_kind: u8,
    codec_profile: u16,
    sender_device_id: *const u8,
    frame: *const u8,
    frame_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    let Some(sender) = (unsafe { read_array::<16>(sender_device_id) }) else {
        return -1;
    };
    let Some(frame) = (unsafe { read_bytes(frame, frame_len, 2 * 1024 * 1024) }) else {
        return -1;
    };
    if frame.len() < 2 {
        return -3;
    }
    let signature_len = frame[1] as usize;
    let header_start = match 2usize.checked_add(signature_len) {
        Some(start) => start,
        None => return -3,
    };
    let header_end = match header_start.checked_add(ROOM_FRAME_HEADER_BYTES) {
        Some(end) if end <= frame.len() => end,
        _ => return -3,
    };
    let header = &frame[header_start..header_end];
    let declared = u32::from_be_bytes([header[84], header[85], header[86], header[87]]) as usize;
    if output_capacity < declared {
        return -8;
    }
    let mut runtime = match unsafe { &*handle }.0.lock() {
        Ok(runtime) => runtime,
        Err(_) => return -2,
    };
    match runtime.open_from_sender(media_kind, codec_profile, sender, frame) {
        Ok(plaintext) => unsafe { write_output(&plaintext, output, output_capacity) }
            .unwrap_or_else(|error| error),
        Err(error) => map_runtime_error(error) as isize,
    }
}

/// Convert a DER-encoded P-256 ECDSA signature (the form produced by platform
/// key stores and WebCrypto) into the fixed-width 64-byte `r || s` form used by
/// room readiness proofs. Writes exactly 64 bytes to `output`. Returns 1 on
/// success or a negative error code.
///
/// # Safety
/// Input must be readable for `der_len` bytes and `output` writable for 64.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_p256_fixed_signature(
    der: *const u8,
    der_len: usize,
    output: *mut u8,
) -> i32 {
    if output.is_null() {
        return -1;
    }
    let Some(der) = (unsafe { read_bytes(der, der_len, 72) }) else {
        return -1;
    };
    let Ok(signature) = p256::ecdsa::Signature::from_der(der) else {
        return -3;
    };
    let fixed = signature.to_bytes();
    unsafe { std::ptr::copy_nonoverlapping(fixed.as_ptr(), output, 64) };
    1
}

const MAX_ROSTER_BLOCK_BYTES: usize = 1 + ROOM_MAX_DEVICES * (16 + 16 + 32);
const MAX_ROUTE_BLOCK_BYTES: usize =
    1 + ROOM_MAX_DEVICES * 4 * (16 + 1 + 2 + 1 + ROOM_MAX_DEVICES * 16);

fn decode_roster_block(bytes: &[u8]) -> Option<Vec<RoomMember>> {
    let count = *bytes.first()? as usize;
    if !(2..=ROOM_MAX_DEVICES).contains(&count) {
        return None;
    }
    let entry = 16 + 16 + 32;
    if bytes.len() != 1 + count * entry {
        return None;
    }
    let mut roster = Vec::with_capacity(count);
    for index in 0..count {
        let start = 1 + index * entry;
        let mut account = [0u8; 16];
        account.copy_from_slice(&bytes[start..start + 16]);
        let mut device = [0u8; 16];
        device.copy_from_slice(&bytes[start + 16..start + 32]);
        let mut signing_fingerprint = [0u8; 32];
        signing_fingerprint.copy_from_slice(&bytes[start + 32..start + entry]);
        roster.push(RoomMember {
            account,
            device,
            signing_fingerprint,
        });
    }
    Some(roster)
}

fn decode_route_block(bytes: &[u8]) -> Option<Vec<RoomTrackRoute>> {
    let count = *bytes.first()? as usize;
    if count == 0 || count > ROOM_MAX_DEVICES * 4 {
        return None;
    }
    let mut cursor = 1usize;
    let mut routes = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 20 > bytes.len() {
            return None;
        }
        let mut sender = [0u8; 16];
        sender.copy_from_slice(&bytes[cursor..cursor + 16]);
        cursor += 16;
        let kind = bytes[cursor];
        let profile = u16::from_be_bytes([bytes[cursor + 1], bytes[cursor + 2]]);
        let recipient_count = bytes[cursor + 3] as usize;
        cursor += 4;
        if recipient_count == 0 || recipient_count >= ROOM_MAX_DEVICES {
            return None;
        }
        let recipient_end = cursor.checked_add(recipient_count.checked_mul(16)?)?;
        if recipient_end > bytes.len() {
            return None;
        }
        let mut recipients = Vec::with_capacity(recipient_count);
        for _ in 0..recipient_count {
            let mut device = [0u8; 16];
            device.copy_from_slice(&bytes[cursor..cursor + 16]);
            cursor += 16;
            recipients.push(device);
        }
        routes.push(RoomTrackRoute {
            sender,
            kind,
            profile,
            recipients,
        });
    }
    (cursor == bytes.len()).then_some(routes)
}

/// Encode one canonical room candidate announcement. `roster_block` is
/// `u8 count || count * (account[16] || device[16] || signing_fingerprint[32])`.
/// `route_block` is `u8 count || count * (sender[16] || kind || profile_be16 ||
/// recipient_count || recipients[16 * recipient_count])`. The encoder sorts and
/// validates; clients must not pre-sort. Returns bytes written or a negative code.
///
/// # Safety
/// Pointers must be readable for their lengths and output writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_candidate_encode(
    predecessor_epoch: u64,
    predecessor_commitment: *const u8,
    target_epoch: u64,
    roster_block: *const u8,
    roster_block_len: usize,
    route_block: *const u8,
    route_block_len: usize,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let Some(predecessor_commitment) = (unsafe { read_array::<32>(predecessor_commitment) }) else {
        return -1;
    };
    let Some(roster_bytes) =
        (unsafe { read_bytes(roster_block, roster_block_len, MAX_ROSTER_BLOCK_BYTES) })
    else {
        return -1;
    };
    let Some(route_bytes) =
        (unsafe { read_bytes(route_block, route_block_len, MAX_ROUTE_BLOCK_BYTES) })
    else {
        return -1;
    };
    let (Some(roster), Some(routes)) = (
        decode_roster_block(roster_bytes),
        decode_route_block(route_bytes),
    ) else {
        return -3;
    };
    let announcement = RoomCandidateAnnouncement {
        predecessor: RoomEpochTip {
            epoch: predecessor_epoch,
            commitment: predecessor_commitment,
        },
        target_epoch,
        roster,
        routes,
    };
    match encode_room_candidate(&announcement) {
        Ok(body) => {
            unsafe { write_output(&body, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(_) => -3,
    }
}

/// Compute the deterministic bootstrap commitment for an already-established
/// joined device roster (account/device/fingerprint block as for candidate encode).
/// Writes 32 bytes to `output` and returns 1, or a negative error code.
///
/// # Safety
/// Fixed buffers must be readable/writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_bootstrap_commitment(
    call_id: *const u8,
    epoch: u64,
    roster_block: *const u8,
    roster_block_len: usize,
    output: *mut u8,
) -> i32 {
    if output.is_null() {
        return -1;
    }
    let Some(call) = (unsafe { read_array::<16>(call_id) }) else {
        return -1;
    };
    let Some(roster_bytes) =
        (unsafe { read_bytes(roster_block, roster_block_len, MAX_ROSTER_BLOCK_BYTES) })
    else {
        return -1;
    };
    let Some(roster) = decode_roster_block(roster_bytes) else {
        return -3;
    };
    // Reuse the canonical roster validation/commitment path.
    match crate::call_room_candidate::room_bootstrap_commitment(call, epoch, &roster) {
        Ok(commitment) => {
            unsafe { std::ptr::copy_nonoverlapping(commitment.as_ptr(), output, 32) };
            1
        }
        Err(_) => -3,
    }
}

/// Encode a canonical room key-envelope control body from a sealed envelope.
/// `sealed_envelope` is exactly `SEREIN_CALL_ROOM_SEALED_KEYS_BYTES` bytes.
/// Returns bytes written or a negative error code.
///
/// # Safety
/// Fixed buffers must be readable/writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_key_envelope_encode(
    target_epoch: u64,
    commitment: *const u8,
    sender_device_id: *const u8,
    sealed_envelope: *const u8,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let (Some(commitment), Some(sender_device_id)) =
        (unsafe { read_array::<32>(commitment) }, unsafe {
            read_array::<16>(sender_device_id)
        })
    else {
        return -1;
    };
    let Some(envelope) = (unsafe {
        read_bytes(
            sealed_envelope,
            ROOM_SEALED_KEYS_BYTES,
            ROOM_SEALED_KEYS_BYTES,
        )
    }) else {
        return -1;
    };
    let body = RoomKeyEnvelopeBody {
        target_epoch,
        commitment,
        sender_device_id,
        envelope: envelope.to_vec(),
    };
    match encode_room_key_envelope(&body) {
        Ok(encoded) => {
            unsafe { write_output(&encoded, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(_) => -3,
    }
}

/// Encode a canonical room readiness control body from a fixed 64-byte P-256
/// signature over `room_ready_signing_bytes`. Returns bytes written or negative.
///
/// # Safety
/// Fixed buffers must be readable/writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_ready_encode(
    target_epoch: u64,
    commitment: *const u8,
    signature_fixed: *const u8,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let (Some(commitment), Some(signature)) = (unsafe { read_array::<32>(commitment) }, unsafe {
        read_array::<64>(signature_fixed)
    }) else {
        return -1;
    };
    let body = RoomReadyBody {
        target_epoch,
        commitment,
        signature,
    };
    match encode_room_ready(&body) {
        Ok(encoded) => {
            unsafe { write_output(&encoded, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(_) => -3,
    }
}

/// Encode a canonical room commit control body. Returns bytes written or negative.
///
/// # Safety
/// Fixed buffers must be readable/writable.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_commit_encode(
    predecessor_epoch: u64,
    predecessor_commitment: *const u8,
    target_epoch: u64,
    target_commitment: *const u8,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let (Some(predecessor_commitment), Some(target_commitment)) = (
        unsafe { read_array::<32>(predecessor_commitment) },
        unsafe { read_array::<32>(target_commitment) },
    ) else {
        return -1;
    };
    let body = RoomCommitBody {
        predecessor: RoomEpochTip {
            epoch: predecessor_epoch,
            commitment: predecessor_commitment,
        },
        target: RoomEpochTip {
            epoch: target_epoch,
            commitment: target_commitment,
        },
    };
    match encode_room_commit(&body) {
        Ok(encoded) => {
            unsafe { write_output(&encoded, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(_) => -3,
    }
}

/// Identify a room-control body's phase: 1 candidate, 2 key envelope, 3 ready,
/// 4 commit. Returns the phase or a negative error code.
///
/// # Safety
/// `body` must be readable for `body_len`.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_control_phase(
    body: *const u8,
    body_len: usize,
) -> i32 {
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    if body.len() < 2 || body[0] != ROOM_CONTROL_VERSION {
        return -3;
    }
    match crate::call_room_control::decode_room_control(body) {
        Ok(RoomControlMessage::Candidate(_)) => ROOM_CONTROL_PHASE_CANDIDATE as i32,
        Ok(RoomControlMessage::KeyEnvelope(_)) => ROOM_CONTROL_PHASE_KEY_ENVELOPE as i32,
        Ok(RoomControlMessage::Ready(_)) => ROOM_CONTROL_PHASE_READY as i32,
        Ok(RoomControlMessage::Commit(_)) => ROOM_CONTROL_PHASE_COMMIT as i32,
        Err(_) => -3,
    }
}

/// Read candidate metadata and counts. The candidate body does not carry the
/// call ID, so the target commitment is produced later by
/// `serein_core_call_room_stage`, which binds it to the call. Roster/route
/// entries are copied by index with the dedicated copy functions.
///
/// # Safety
/// Outputs must be writable for their documented sizes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_candidate_inspect(
    body: *const u8,
    body_len: usize,
    target_epoch_out: *mut u64,
    predecessor_epoch_out: *mut u64,
    predecessor_commitment_out: *mut u8,
    roster_count_out: *mut u8,
    route_count_out: *mut u8,
) -> i32 {
    if target_epoch_out.is_null()
        || predecessor_epoch_out.is_null()
        || predecessor_commitment_out.is_null()
        || roster_count_out.is_null()
        || route_count_out.is_null()
    {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(announcement) = decode_room_candidate(body) else {
        return -3;
    };
    let Ok(roster_count) = u8::try_from(announcement.roster.len()) else {
        return -3;
    };
    let Ok(route_count) = u8::try_from(announcement.routes.len()) else {
        return -3;
    };
    if roster_count == 0 || route_count == 0 {
        return -3;
    }
    unsafe {
        target_epoch_out.write(announcement.target_epoch);
        predecessor_epoch_out.write(announcement.predecessor.epoch);
        std::ptr::copy_nonoverlapping(
            announcement.predecessor.commitment.as_ptr(),
            predecessor_commitment_out,
            32,
        );
        roster_count_out.write(roster_count);
        route_count_out.write(route_count);
    }
    1
}

/// Copy one candidate roster entry by index.
///
/// # Safety
/// Outputs writable for 16/16/32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_candidate_roster_copy(
    body: *const u8,
    body_len: usize,
    index: u8,
    account_out: *mut u8,
    device_out: *mut u8,
    fingerprint_out: *mut u8,
) -> i32 {
    if account_out.is_null() || device_out.is_null() || fingerprint_out.is_null() {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(announcement) = decode_room_candidate(body) else {
        return -3;
    };
    let Some(member) = announcement.roster.get(index as usize) else {
        return -3;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(member.account.as_ptr(), account_out, 16);
        std::ptr::copy_nonoverlapping(member.device.as_ptr(), device_out, 16);
        std::ptr::copy_nonoverlapping(member.signing_fingerprint.as_ptr(), fingerprint_out, 32);
    }
    1
}

/// Copy one candidate route's header fields and recipient count.
///
/// # Safety
/// Outputs writable for 16 bytes/1/2/1.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_candidate_route_meta(
    body: *const u8,
    body_len: usize,
    index: u8,
    sender_out: *mut u8,
    kind_out: *mut u8,
    profile_out: *mut u16,
    recipients_count_out: *mut u8,
) -> i32 {
    if sender_out.is_null()
        || kind_out.is_null()
        || profile_out.is_null()
        || recipients_count_out.is_null()
    {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(announcement) = decode_room_candidate(body) else {
        return -3;
    };
    let Some(route) = announcement.routes.get(index as usize) else {
        return -3;
    };
    let Ok(count) = u8::try_from(route.recipients.len()) else {
        return -3;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(route.sender.as_ptr(), sender_out, 16);
        kind_out.write(route.kind);
        profile_out.write(route.profile);
        recipients_count_out.write(count);
    }
    1
}

/// Copy one candidate route recipient device ID by route/recipient index.
///
/// # Safety
/// `device_out` writable for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_candidate_route_recipient_copy(
    body: *const u8,
    body_len: usize,
    route_index: u8,
    recipient_index: u8,
    device_out: *mut u8,
) -> i32 {
    if device_out.is_null() {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(announcement) = decode_room_candidate(body) else {
        return -3;
    };
    let Some(route) = announcement.routes.get(route_index as usize) else {
        return -3;
    };
    let Some(device) = route.recipients.get(recipient_index as usize) else {
        return -3;
    };
    unsafe { std::ptr::copy_nonoverlapping(device.as_ptr(), device_out, 16) };
    1
}

/// Inspect a decoded key-envelope body for exact recipient/candidate context.
///
/// # Safety
/// Outputs writable for 8/32/16 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_key_envelope_inspect(
    body: *const u8,
    body_len: usize,
    target_epoch_out: *mut u64,
    commitment_out: *mut u8,
    sender_device_id_out: *mut u8,
) -> i32 {
    if target_epoch_out.is_null() || commitment_out.is_null() || sender_device_id_out.is_null() {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(decoded) = decode_room_key_envelope(body) else {
        return -3;
    };
    unsafe {
        target_epoch_out.write(decoded.target_epoch);
        std::ptr::copy_nonoverlapping(decoded.commitment.as_ptr(), commitment_out, 32);
        std::ptr::copy_nonoverlapping(decoded.sender_device_id.as_ptr(), sender_device_id_out, 16);
    }
    1
}

/// Inspect a decoded readiness body.
///
/// # Safety
/// Outputs writable for 8/32/64 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_ready_inspect(
    body: *const u8,
    body_len: usize,
    target_epoch_out: *mut u64,
    commitment_out: *mut u8,
    signature_out: *mut u8,
) -> i32 {
    if target_epoch_out.is_null() || commitment_out.is_null() || signature_out.is_null() {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(decoded) = decode_room_ready(body) else {
        return -3;
    };
    unsafe {
        target_epoch_out.write(decoded.target_epoch);
        std::ptr::copy_nonoverlapping(decoded.commitment.as_ptr(), commitment_out, 32);
        std::ptr::copy_nonoverlapping(decoded.signature.as_ptr(), signature_out, 64);
    }
    1
}

/// Inspect a decoded commit body.
///
/// # Safety
/// Outputs writable for 8/32/8/32 bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_commit_inspect(
    body: *const u8,
    body_len: usize,
    predecessor_epoch_out: *mut u64,
    predecessor_commitment_out: *mut u8,
    target_epoch_out: *mut u64,
    target_commitment_out: *mut u8,
) -> i32 {
    if predecessor_epoch_out.is_null()
        || predecessor_commitment_out.is_null()
        || target_epoch_out.is_null()
        || target_commitment_out.is_null()
    {
        return -1;
    }
    let Some(body) = (unsafe { read_bytes(body, body_len, ROOM_CONTROL_MAX_BODY_BYTES) }) else {
        return -1;
    };
    let Ok(decoded) = decode_room_commit(body) else {
        return -3;
    };
    unsafe {
        predecessor_epoch_out.write(decoded.predecessor.epoch);
        std::ptr::copy_nonoverlapping(
            decoded.predecessor.commitment.as_ptr(),
            predecessor_commitment_out,
            32,
        );
        target_epoch_out.write(decoded.target.epoch);
        std::ptr::copy_nonoverlapping(
            decoded.target.commitment.as_ptr(),
            target_commitment_out,
            32,
        );
    }
    1
}

/// Destroy a room runtime handle. A null pointer is a no-op.
///
/// # Safety
/// A non-null pointer must be a live handle from `serein_core_call_room_new`.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_free(handle: *mut SereinRoomMediaRuntime) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
    }
}

/// Opaque synchronized reassembler for signed sender-key room media frames.
pub struct SereinRoomPacketReassembler(Mutex<crate::call_room_packet::RoomPacketReassembler>);

/// Split a signed room frame into `u64_be object_id || u16_be len || SRGP` records.
///
/// # Safety
/// Buffers must be valid and non-overlapping for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_packetize(
    signed_frame: *const u8,
    frame_len: usize,
    first_object_id: u64,
    records_out: *mut u8,
    records_capacity: usize,
) -> isize {
    if records_out.is_null() {
        return -1;
    }
    let Some(frame) = (unsafe {
        read_bytes(
            signed_frame,
            frame_len,
            crate::call_room_packet::ROOM_PACKET_MAX_FRAME_BYTES,
        )
    }) else {
        return -1;
    };
    let Ok(packets) = crate::call_room_packet::packetize_room_frame(frame, first_object_id) else {
        return -3;
    };
    let mut required = 0usize;
    for packet in &packets {
        let Some(next) = required.checked_add(10 + packet.len()) else {
            return -3;
        };
        required = next;
    }
    if records_capacity < required {
        return -8;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(records_out, required) };
    let mut write = 0usize;
    for (index, packet) in packets.iter().enumerate() {
        let Some(object_id) = first_object_id.checked_add(index as u64) else {
            return -3;
        };
        let Ok(packet_len) = u16::try_from(packet.len()) else {
            return -3;
        };
        out[write..write + 8].copy_from_slice(&object_id.to_be_bytes());
        out[write + 8..write + 10].copy_from_slice(&packet_len.to_be_bytes());
        write += 10;
        out[write..write + packet.len()].copy_from_slice(packet);
        write += packet.len();
    }
    write as isize
}

/// Frame `u64_be object_id || u16_be len || SRGP` records into relay-facing
/// `u64_be object_id || u16_be len || SRGM_object` records for one room track.
///
/// # Safety
/// Buffers must be valid and non-overlapping for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_media_objects_encode(
    records: *const u8,
    records_len: usize,
    media_kind: u8,
    codec_profile: u16,
    call_id: *const u8,
    epoch: u64,
    sender_id: *const u8,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let Some(records) = (unsafe { read_bytes(records, records_len, 4 * 1024 * 1024) }) else {
        return -1;
    };
    let (Some(call_id), Some(sender_device_id)) = (unsafe { read_array::<16>(call_id) }, unsafe {
        read_array::<16>(sender_id)
    }) else {
        return -1;
    };
    let track = crate::call_room_packet::RoomObjectTrack {
        media_kind,
        call_id,
        membership_epoch: epoch,
        sender_device_id,
        codec_profile,
    };
    let mut source = 0usize;
    let mut required = 0usize;
    while source < records_len {
        if records_len - source < 10 {
            return -3;
        }
        let len = usize::from(u16::from_be_bytes([
            records[source + 8],
            records[source + 9],
        ]));
        if len == 0
            || len > crate::call_room_packet::ROOM_PACKET_MAX_OBJECT_BYTES
            || records_len - source - 10 < len
        {
            return -3;
        }
        let fragment = &records[source + 10..source + 10 + len];
        let Ok(packet) = crate::call_room_packet::parse_room_fragment(fragment) else {
            return -3;
        };
        if packet.header[1] != media_kind
            || u16::from_be_bytes([packet.header[2], packet.header[3]]) != codec_profile
            || &packet.header[4..20] != call_id.as_slice()
            || u64::from_be_bytes([
                packet.header[20],
                packet.header[21],
                packet.header[22],
                packet.header[23],
                packet.header[24],
                packet.header[25],
                packet.header[26],
                packet.header[27],
            ]) != epoch
            || &packet.header[60..76] != sender_device_id.as_slice()
        {
            return -6;
        }
        let Some(next) = required
            .checked_add(10)
            .and_then(|value| {
                value.checked_add(crate::call_room_packet::ROOM_MEDIA_OBJECT_HEADER_BYTES)
            })
            .and_then(|value| value.checked_add(len))
        else {
            return -3;
        };
        required = next;
        source += 10 + len;
    }
    if capacity < required {
        return -8;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(output, required) };
    let mut read = 0usize;
    let mut write = 0usize;
    while read < records_len {
        let len = usize::from(u16::from_be_bytes([records[read + 8], records[read + 9]]));
        let fragment = &records[read + 10..read + 10 + len];
        let Ok(object) = crate::call_room_packet::encode_room_media_object(&track, fragment) else {
            return -3;
        };
        let Ok(object_len) = u16::try_from(object.len()) else {
            return -3;
        };
        out[write..write + 8].copy_from_slice(&records[read..read + 8]);
        out[write + 8..write + 10].copy_from_slice(&object_len.to_be_bytes());
        write += 10;
        out[write..write + object.len()].copy_from_slice(&object);
        write += object.len();
        read += 10 + len;
    }
    write as isize
}

/// Validate a received `SRGM` room media object against the exact authorized
/// track and copy its `SRGP` fragment.
///
/// # Safety
/// Pointers must reference valid, non-overlapping regions of their stated sizes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_media_object_extract(
    object: *const u8,
    object_len: usize,
    media_kind: u8,
    codec_profile: u16,
    call_id: *const u8,
    epoch: u64,
    sender_id: *const u8,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if output.is_null() {
        return -1;
    }
    let Some(data) = (unsafe {
        read_bytes(
            object,
            object_len,
            crate::call_room_packet::ROOM_MEDIA_OBJECT_MAX_BYTES,
        )
    }) else {
        return -1;
    };
    let (Some(expected_call), Some(expected_sender)) =
        (unsafe { read_array::<16>(call_id) }, unsafe {
            read_array::<16>(sender_id)
        })
    else {
        return -1;
    };
    let Ok((track, fragment)) = crate::call_room_packet::decode_room_media_object(data) else {
        return -3;
    };
    if track.media_kind != media_kind
        || track.codec_profile != codec_profile
        || track.call_id != expected_call
        || track.membership_epoch != epoch
        || track.sender_device_id != expected_sender
    {
        return -6;
    }
    unsafe { write_output(fragment, output, capacity) }.unwrap_or_else(|error| error)
}

#[no_mangle]
pub extern "C" fn serein_core_call_room_packet_reassembler_new() -> *mut SereinRoomPacketReassembler
{
    Box::into_raw(Box::new(SereinRoomPacketReassembler(Mutex::new(
        crate::call_room_packet::RoomPacketReassembler::default(),
    ))))
}

/// Push one `SRGP` room fragment. Returns 0 while incomplete, completed signed
/// frame length on completion, or negative error (`-1` null/invalid, `-2` lock
/// poisoned, `-3` malformed/in-flight limit, `-8` output too small).
///
/// # Safety
/// `handle` must be live; buffers valid and non-overlapping.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_packet_reassembler_push(
    handle: *mut SereinRoomPacketReassembler,
    packet: *const u8,
    packet_len: usize,
    object_id: u64,
    now_ms: u64,
    output: *mut u8,
    output_capacity: usize,
) -> isize {
    if handle.is_null() || output.is_null() {
        return -1;
    }
    let Some(packet) = (unsafe {
        read_bytes(
            packet,
            packet_len,
            crate::call_room_packet::ROOM_PACKET_MAX_OBJECT_BYTES,
        )
    }) else {
        return -1;
    };
    let Ok(parsed) = crate::call_room_packet::parse_room_fragment(packet) else {
        return -3;
    };
    if parsed.object_id() != Some(object_id) {
        return -3;
    }
    let mut reassembler = match unsafe { &*handle }.0.lock() {
        Ok(guard) => guard,
        Err(_) => return -2,
    };
    match reassembler.push(packet, now_ms) {
        Ok(None) => 0,
        Ok(Some(frame)) => {
            if output_capacity < frame.len() {
                return -8;
            }
            unsafe { write_output(&frame, output, output_capacity) }.unwrap_or_else(|error| error)
        }
        Err(_) => -3,
    }
}

/// # Safety
/// `handle` must be null or a live handle from `serein_core_call_room_packet_reassembler_new`.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_room_packet_reassembler_free(
    handle: *mut SereinRoomPacketReassembler,
) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
    }
}

unsafe fn read_array<const N: usize>(ptr: *const u8) -> Option<[u8; N]> {
    if ptr.is_null() {
        return None;
    }
    let mut out = [0u8; N];
    unsafe { std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), N) };
    Some(out)
}

unsafe fn read_bytes<'a>(ptr: *const u8, len: usize, max: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 || len > max {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn write_output(bytes: &[u8], output: *mut u8, capacity: usize) -> Result<isize, isize> {
    if output.is_null() {
        return Err(-1);
    }
    if capacity < bytes.len() {
        return Err(-8);
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    Ok(bytes.len() as isize)
}

fn decode_pins(
    bytes: &[u8],
    roster: &[crate::call_room_candidate::RoomMember],
) -> Option<Vec<PinnedRoomMember>> {
    let count = *bytes.first()? as usize;
    if count != roster.len() || !(2..=ROOM_MAX_DEVICES).contains(&count) {
        return None;
    }
    let entry = 16 + 65;
    if bytes.len() != 1 + count * entry {
        return None;
    }
    let mut pins = Vec::with_capacity(count);
    let mut seen = Vec::with_capacity(count);
    for index in 0..count {
        let start = 1 + index * entry;
        let mut device = [0u8; 16];
        device.copy_from_slice(&bytes[start..start + 16]);
        if seen.contains(&device) {
            return None;
        }
        seen.push(device);
        let member = roster.iter().find(|member| member.device == device)?;
        let mut signing_key = [0u8; 65];
        signing_key.copy_from_slice(&bytes[start + 16..start + entry]);
        if signing_key[0] != 4 {
            return None;
        }
        pins.push(PinnedRoomMember {
            member: *member,
            signing_key,
        });
    }
    (pins.len() == roster.len()).then_some(pins)
}

fn decode_proofs(bytes: &[u8]) -> Option<Vec<([u8; 16], [u8; 64])>> {
    let count = *bytes.first()? as usize;
    if !(2..=ROOM_MAX_DEVICES).contains(&count) {
        return None;
    }
    let entry = 16 + 64;
    if bytes.len() != 1 + count * entry {
        return None;
    }
    let mut proofs = Vec::with_capacity(count);
    for index in 0..count {
        let start = 1 + index * entry;
        let mut device = [0u8; 16];
        device.copy_from_slice(&bytes[start..start + 16]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[start + 16..start + entry]);
        proofs.push((device, signature));
    }
    Some(proofs)
}

fn map_media_error(error: RoomMediaError) -> i32 {
    match error {
        RoomMediaError::InvalidContext | RoomMediaError::WrongRoomContext => -7,
        RoomMediaError::InvalidFrame | RoomMediaError::FrameTooLarge => -3,
        RoomMediaError::AuthenticationFailed => -7,
        RoomMediaError::ReplayOrTooOld => -9,
        RoomMediaError::InvalidSignature => -10,
        RoomMediaError::SequenceExhausted => -11,
        RoomMediaError::UnsupportedSuite => -12,
    }
}

fn map_runtime_error(error: RoomRuntimeError) -> i32 {
    match error {
        RoomRuntimeError::InvalidCandidate => -5,
        RoomRuntimeError::WrongPair | RoomRuntimeError::DuplicateKey => -4,
        RoomRuntimeError::NotReady => -2,
        RoomRuntimeError::InvalidProof => -5,
        RoomRuntimeError::TrackNotAuthorized => -6,
        RoomRuntimeError::Media(media) => map_media_error(media),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_ffi_lifecycle_handles_null_and_reports_tip() {
        let call = [0x41u8; 16];
        let local = [0x51u8; 16];
        let commitment = [0x61u8; 32];
        let handle = unsafe {
            serein_core_call_room_new(call.as_ptr(), local.as_ptr(), 3, commitment.as_ptr())
        };
        assert!(!handle.is_null());
        assert_eq!(
            unsafe { serein_core_call_room_suite(handle) },
            crate::call_suite::CALL_SUITE_LEGACY_V1_AES256GCM_DUAL
        );
        let v2_handle = unsafe {
            serein_core_call_room_new_with_suite(
                call.as_ptr(),
                local.as_ptr(),
                3,
                commitment.as_ptr(),
                crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305,
            )
        };
        assert!(!v2_handle.is_null());
        assert_eq!(
            unsafe { serein_core_call_room_suite(v2_handle) },
            crate::call_suite::CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305
        );
        unsafe { serein_core_call_room_free(v2_handle) };
        assert!(unsafe {
            serein_core_call_room_new_with_suite(
                call.as_ptr(),
                local.as_ptr(),
                3,
                commitment.as_ptr(),
                99,
            )
        }
        .is_null());
        let mut epoch = 0u64;
        let mut out = [0u8; 32];
        assert_eq!(
            unsafe { serein_core_call_room_tip(handle, &mut epoch, out.as_mut_ptr()) },
            1
        );
        assert_eq!(epoch, 3);
        assert_eq!(out, commitment);
        // Null handle is refused by every operation.
        assert_eq!(
            unsafe { serein_core_call_room_tip(core::ptr::null(), &mut epoch, out.as_mut_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { serein_core_call_room_abort(core::ptr::null_mut(), 3, commitment.as_ptr()) },
            -1
        );
        assert!(unsafe {
            serein_core_call_room_new(core::ptr::null(), local.as_ptr(), 1, commitment.as_ptr())
        }
        .is_null());
        unsafe { serein_core_call_room_free(handle) };
        unsafe { serein_core_call_room_free(core::ptr::null_mut()) };
    }

    #[test]
    fn room_ffi_stage_refuses_malformed_candidate_and_incomplete_ready_state() {
        let call = [0x41u8; 16];
        let local = [0x51u8; 16];
        let commitment = [0x61u8; 32];
        let handle = unsafe {
            serein_core_call_room_new(call.as_ptr(), local.as_ptr(), 2, commitment.as_ptr())
        };
        assert!(!handle.is_null());
        let candidate = [1u8, 1, 0];
        let mut epoch = 0u64;
        let mut out = [0u8; 32];
        let status = unsafe {
            serein_core_call_room_stage(
                handle,
                candidate.as_ptr(),
                candidate.len(),
                [0u8; 1].as_ptr(),
                1,
                [0x11u8; 32].as_ptr(),
                [0x22u8; 32].as_ptr(),
                &mut epoch,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(status, -3);
        // No staged keys yet: readiness signing bytes and wrap/commit fail closed.
        assert_eq!(
            unsafe {
                serein_core_call_room_ready_signing_bytes(handle, out.as_mut_ptr(), out.len())
            },
            -2
        );
        assert_eq!(
            unsafe { serein_core_call_room_commit(handle, 3, out.as_ptr(), [0u8, 0].as_ptr(), 2) },
            -3
        );
        unsafe { serein_core_call_room_free(handle) };
    }

    #[test]
    fn room_ffi_full_lifecycle_handshake_stage_commit_seal_packetize_open() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let call = [0x10u8; 16];
        let nonce = [0x20u8; 32];
        let account_a = [0x31u8; 16];
        let account_b = [0x32u8; 16];
        let dev_a = [0x41u8; 16];
        let dev_b = [0x42u8; 16];
        let key_a = SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let key_b = SigningKey::from_bytes(&[0x22u8; 32].into()).unwrap();
        let pub_a: [u8; 65] = key_a
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let pub_b: [u8; 65] = key_b
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let fp_a: [u8; 32] = Sha256::digest(pub_a).into();
        let fp_b: [u8; 32] = Sha256::digest(pub_b).into();

        let mut roster_block = vec![2u8];
        for (acct, dev, fp) in [(account_a, dev_a, fp_a), (account_b, dev_b, fp_b)] {
            roster_block.extend_from_slice(&acct);
            roster_block.extend_from_slice(&dev);
            roster_block.extend_from_slice(&fp);
        }
        let mut pred_commit = [0u8; 32];
        assert_eq!(
            unsafe {
                serein_core_call_room_bootstrap_commitment(
                    call.as_ptr(),
                    2,
                    roster_block.as_ptr(),
                    roster_block.len(),
                    pred_commit.as_mut_ptr(),
                )
            },
            1
        );
        let mut route_block = vec![2u8];
        for (sender, recipient) in [(dev_a, dev_b), (dev_b, dev_a)] {
            route_block.extend_from_slice(&sender);
            route_block.push(1);
            route_block.extend_from_slice(&2u16.to_be_bytes());
            route_block.push(1);
            route_block.extend_from_slice(&recipient);
        }
        let mut candidate = vec![0u8; 1024];
        let cand_len = unsafe {
            serein_core_call_room_candidate_encode(
                2,
                pred_commit.as_ptr(),
                3,
                roster_block.as_ptr(),
                roster_block.len(),
                route_block.as_ptr(),
                route_block.len(),
                candidate.as_mut_ptr(),
                candidate.len(),
            )
        };
        assert!(cand_len > 0);
        candidate.truncate(cand_len as usize);

        let mut pin_block = vec![2u8];
        for (dev, pubkey) in [(dev_a, pub_a), (dev_b, pub_b)] {
            pin_block.extend_from_slice(&dev);
            pin_block.extend_from_slice(&pubkey);
        }

        let room_a = unsafe {
            serein_core_call_room_new(call.as_ptr(), dev_a.as_ptr(), 2, pred_commit.as_ptr())
        };
        let room_b = unsafe {
            serein_core_call_room_new(call.as_ptr(), dev_b.as_ptr(), 2, pred_commit.as_ptr())
        };
        assert!(!room_a.is_null() && !room_b.is_null());

        let (mut epoch_a, mut epoch_b) = (0u64, 0u64);
        let (mut commit_a, mut commit_b) = ([0u8; 32], [0u8; 32]);
        assert_eq!(
            unsafe {
                serein_core_call_room_stage(
                    room_a,
                    candidate.as_ptr(),
                    candidate.len(),
                    pin_block.as_ptr(),
                    pin_block.len(),
                    [0x31u8; 32].as_ptr(),
                    [0x32u8; 32].as_ptr(),
                    &mut epoch_a,
                    commit_a.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_stage(
                    room_b,
                    candidate.as_ptr(),
                    candidate.len(),
                    pin_block.as_ptr(),
                    pin_block.len(),
                    [0x41u8; 32].as_ptr(),
                    [0x42u8; 32].as_ptr(),
                    &mut epoch_b,
                    commit_b.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!((epoch_a, commit_a), (3, commit_b));

        // Pairwise room-bound handshake using transcript_for_room.
        let eph_a = unsafe {
            crate::call_handshake::serein_core_call_handshake_ephemeral_new(
                [0x51u8; 32].as_ptr(),
                [0x52u8; 32].as_ptr(),
            )
        };
        let eph_b = unsafe {
            crate::call_handshake::serein_core_call_handshake_ephemeral_new(
                [0x61u8; 32].as_ptr(),
                [0x62u8; 32].as_ptr(),
            )
        };
        let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_ephemeral_public(
                    eph_a,
                    a1.as_mut_ptr(),
                    a2.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_ephemeral_public(
                    eph_b,
                    b1.as_mut_ptr(),
                    b2.as_mut_ptr(),
                )
            },
            1
        );
        let transcript = unsafe {
            crate::call_handshake::serein_core_call_handshake_transcript_for_room(
                call.as_ptr(),
                3,
                nonce.as_ptr(),
                2,
                commit_a.as_ptr(),
                dev_a.as_ptr(),
                a1.as_ptr(),
                a2.as_ptr(),
                pub_a.as_ptr(),
                dev_b.as_ptr(),
                b1.as_ptr(),
                b2.as_ptr(),
                pub_b.as_ptr(),
            )
        };
        assert!(!transcript.is_null());
        let t_len =
            unsafe { crate::call_handshake::serein_core_call_handshake_transcript_len(transcript) };
        let mut t_bytes = vec![0u8; t_len];
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_transcript_copy(
                    transcript,
                    t_bytes.as_mut_ptr(),
                    t_bytes.len(),
                )
            },
            t_len as isize
        );
        let sig_a: p256::ecdsa::Signature = key_a.sign(&t_bytes);
        let sig_b: p256::ecdsa::Signature = key_b.sign(&t_bytes);
        let sig_a_der = sig_a.to_der();
        let sig_b_der = sig_b.to_der();
        let est_a = unsafe {
            crate::call_handshake::serein_core_call_handshake_establish(
                eph_a,
                transcript,
                0,
                dev_a.as_ptr(),
                pub_a.as_ptr(),
                sig_a_der.as_bytes().as_ptr(),
                sig_a_der.as_bytes().len(),
                pub_b.as_ptr(),
                sig_b_der.as_bytes().as_ptr(),
                sig_b_der.as_bytes().len(),
            )
        };
        let est_b = unsafe {
            crate::call_handshake::serein_core_call_handshake_establish(
                eph_b,
                transcript,
                1,
                dev_b.as_ptr(),
                pub_a.as_ptr(),
                sig_a_der.as_bytes().as_ptr(),
                sig_a_der.as_bytes().len(),
                pub_b.as_ptr(),
                sig_b_der.as_bytes().as_ptr(),
                sig_b_der.as_bytes().len(),
            )
        };
        assert!(!est_a.is_null() && !est_b.is_null());
        let (mut conf_a, mut conf_b) = ([0u8; 64], [0u8; 64]);
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_make_confirmation(
                    est_a,
                    conf_a.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_make_confirmation(
                    est_b,
                    conf_b.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_verify_confirmation(
                    est_a,
                    conf_b.as_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                crate::call_handshake::serein_core_call_handshake_verify_confirmation(
                    est_b,
                    conf_a.as_ptr(),
                )
            },
            1
        );

        let (mut env_ab, mut env_ba) = ([0u8; 177], [0u8; 177]);
        assert_eq!(
            unsafe {
                serein_core_call_room_wrap_for(
                    room_a,
                    dev_b.as_ptr(),
                    est_a,
                    [1u8; 12].as_ptr(),
                    [2u8; 12].as_ptr(),
                    env_ab.as_mut_ptr(),
                    env_ab.len(),
                )
            },
            177
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_wrap_for(
                    room_b,
                    dev_a.as_ptr(),
                    est_b,
                    [3u8; 12].as_ptr(),
                    [4u8; 12].as_ptr(),
                    env_ba.as_mut_ptr(),
                    env_ba.len(),
                )
            },
            177
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_install_from(
                    room_b,
                    dev_a.as_ptr(),
                    est_b,
                    env_ab.as_ptr(),
                    env_ab.len(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_install_from(
                    room_a,
                    dev_b.as_ptr(),
                    est_a,
                    env_ba.as_ptr(),
                    env_ba.len(),
                )
            },
            1
        );

        let (mut ready_a_bytes, mut ready_b_bytes) = ([0u8; 256], [0u8; 256]);
        let rlen_a = unsafe {
            serein_core_call_room_ready_signing_bytes(
                room_a,
                ready_a_bytes.as_mut_ptr(),
                ready_a_bytes.len(),
            )
        };
        let rlen_b = unsafe {
            serein_core_call_room_ready_signing_bytes(
                room_b,
                ready_b_bytes.as_mut_ptr(),
                ready_b_bytes.len(),
            )
        };
        assert!(rlen_a > 0 && rlen_b > 0);
        let rsig_a: p256::ecdsa::Signature = key_a.sign(&ready_a_bytes[..rlen_a as usize]);
        let rsig_b: p256::ecdsa::Signature = key_b.sign(&ready_b_bytes[..rlen_b as usize]);
        let (mut fixed_a, mut fixed_b) = ([0u8; 64], [0u8; 64]);
        assert_eq!(
            unsafe {
                serein_core_call_room_p256_fixed_signature(
                    rsig_a.to_der().as_bytes().as_ptr(),
                    rsig_a.to_der().as_bytes().len(),
                    fixed_a.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_p256_fixed_signature(
                    rsig_b.to_der().as_bytes().as_ptr(),
                    rsig_b.to_der().as_bytes().len(),
                    fixed_b.as_mut_ptr(),
                )
            },
            1
        );
        let mut proofs = vec![2u8];
        for (dev, sig) in [(dev_a, fixed_a), (dev_b, fixed_b)] {
            proofs.extend_from_slice(&dev);
            proofs.extend_from_slice(&sig);
        }
        assert_eq!(
            unsafe {
                serein_core_call_room_commit(
                    room_a,
                    3,
                    commit_a.as_ptr(),
                    proofs.as_ptr(),
                    proofs.len(),
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                serein_core_call_room_commit(
                    room_b,
                    3,
                    commit_b.as_ptr(),
                    proofs.as_ptr(),
                    proofs.len(),
                )
            },
            1
        );

        // Seal -> sign -> attach -> packetize -> encode SRGM -> extract -> reassemble -> open.
        let plaintext = vec![0x7au8; 640];
        let mut sealed = vec![0u8; plaintext.len() + 88 + 32];
        let mut signing = [0u8; 146];
        let slen = unsafe {
            serein_core_call_room_seal_for_signature(
                room_a,
                1,
                2,
                plaintext.as_ptr(),
                plaintext.len(),
                sealed.as_mut_ptr(),
                sealed.len(),
                signing.as_mut_ptr(),
                signing.len(),
            )
        };
        assert!(slen > 0);
        let fsig: p256::ecdsa::Signature = key_a.sign(&signing);
        let fsig_der = fsig.to_der();
        let mut signed = vec![0u8; slen as usize + fsig_der.as_bytes().len() + 2];
        let signed_len = unsafe {
            serein_core_call_room_attach_signature(
                room_a,
                sealed.as_ptr(),
                slen as usize,
                fsig_der.as_bytes().as_ptr(),
                fsig_der.as_bytes().len(),
                signed.as_mut_ptr(),
                signed.len(),
            )
        };
        assert!(signed_len > 0);
        signed.truncate(signed_len as usize);

        let mut records = vec![0u8; 4096];
        let rec_len = unsafe {
            serein_core_call_room_packetize(
                signed.as_ptr(),
                signed.len(),
                1,
                records.as_mut_ptr(),
                records.len(),
            )
        };
        assert!(rec_len > 0);
        records.truncate(rec_len as usize);
        let mut objects = vec![0u8; 8192];
        let obj_len = unsafe {
            serein_core_call_room_media_objects_encode(
                records.as_ptr(),
                records.len(),
                1,
                2,
                call.as_ptr(),
                3,
                dev_a.as_ptr(),
                objects.as_mut_ptr(),
                objects.len(),
            )
        };
        assert!(obj_len > 0);
        objects.truncate(obj_len as usize);

        let reasm = serein_core_call_room_packet_reassembler_new();
        assert!(!reasm.is_null());
        let mut cursor = 0usize;
        let mut reassembled = None;
        while cursor < objects.len() {
            let oid = u64::from_be_bytes(objects[cursor..cursor + 8].try_into().unwrap());
            let olen = u16::from_be_bytes([objects[cursor + 8], objects[cursor + 9]]) as usize;
            let obj = &objects[cursor + 10..cursor + 10 + olen];
            cursor += 10 + olen;
            // Wrong profile/epoch must fail extraction.
            let mut frag = vec![0u8; 900];
            assert!(
                unsafe {
                    serein_core_call_room_media_object_extract(
                        obj.as_ptr(),
                        obj.len(),
                        1,
                        1,
                        call.as_ptr(),
                        3,
                        dev_a.as_ptr(),
                        frag.as_mut_ptr(),
                        frag.len(),
                    )
                } < 0
            );
            assert!(
                unsafe {
                    serein_core_call_room_media_object_extract(
                        obj.as_ptr(),
                        obj.len(),
                        1,
                        2,
                        call.as_ptr(),
                        2,
                        dev_a.as_ptr(),
                        frag.as_mut_ptr(),
                        frag.len(),
                    )
                } < 0
            );
            let flen = unsafe {
                serein_core_call_room_media_object_extract(
                    obj.as_ptr(),
                    obj.len(),
                    1,
                    2,
                    call.as_ptr(),
                    3,
                    dev_a.as_ptr(),
                    frag.as_mut_ptr(),
                    frag.len(),
                )
            };
            assert!(flen > 0);
            let mut out = vec![0u8; signed.len()];
            let push = unsafe {
                serein_core_call_room_packet_reassembler_push(
                    reasm,
                    frag.as_ptr(),
                    flen as usize,
                    oid,
                    1000,
                    out.as_mut_ptr(),
                    out.len(),
                )
            };
            assert!(push >= 0);
            if push > 0 {
                out.truncate(push as usize);
                reassembled = Some(out);
            }
        }
        let completed = reassembled.expect("room frame reassembled");
        let mut clear = vec![0u8; plaintext.len()];
        let clen = unsafe {
            serein_core_call_room_open(
                room_b,
                1,
                2,
                dev_a.as_ptr(),
                completed.as_ptr(),
                completed.len(),
                clear.as_mut_ptr(),
                clear.len(),
            )
        };
        assert_eq!(clen, plaintext.len() as isize);
        assert_eq!(clear, plaintext);

        unsafe {
            serein_core_call_room_packet_reassembler_free(reasm);
            crate::call_handshake::serein_core_call_handshake_free(est_a);
            crate::call_handshake::serein_core_call_handshake_free(est_b);
            crate::call_handshake::serein_core_call_handshake_transcript_free(transcript);
            crate::call_handshake::serein_core_call_handshake_ephemeral_free(eph_a);
            crate::call_handshake::serein_core_call_handshake_ephemeral_free(eph_b);
            serein_core_call_room_free(room_a);
            serein_core_call_room_free(room_b);
        }
    }
}
