//! QUIC v1 Initial-key derivation, AES-128-GCM packet protection, AES
//! header protection, and bounded Initial-packet encode/decode.
//!
//! This module does not implement a TLS 1.3 handshake or a complete QUIC
//! transport. It reuses cryptographic primitives already present in
//! `serein-core`; no QUIC/TLS dependency is added. These are protocol building
//! blocks only, not a usable transport or call feature.

use aes_gcm::aes::{
    cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit as BlockKeyInit},
    Aes128,
};
use aes_gcm::{
    aead::{Aead, AeadInPlace, Payload, Tag},
    Aes128Gcm, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serein_quic_core::{
    decode_frames, encode_frames, encode_varint, packet_number_width, parse_long_header,
    reconstruct_packet_number, truncate_packet_number, Frame, FrameEncodeError, FrameParseError,
    LongHeader, LongPacketType, PacketHeaderError, PacketNumberError, VarIntError, QUIC_V1_VERSION,
};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use sha2::Sha256 as HmacSha256;
type HmacSha256Mac = Hmac<HmacSha256>;

/// Keyed HMAC-SHA256 over an ordered list of byte slices. Used for QUIС stateless
/// cookies (stateless-reset tokens and Retry tokens) so both live in one place and
/// share one implementation.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <HmacSha256Mac as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// RFC 9000 §10.3 stateless reset token: `HMAC-SHA256(secret, connection_id)`
/// truncated to 16 bytes. The secret is per-process and volatile, so a token can
/// never be forged by another party and is worthless after a restart.
pub fn stateless_reset_token(secret: &[u8; 32], connection_id: &[u8]) -> [u8; 16] {
    let digest = hmac_sha256(secret, &[connection_id]);
    let mut token = [0u8; 16];
    token.copy_from_slice(&digest[..16]);
    token
}

/// Verify a peer's stateless reset token in constant time. Used by clients that
/// chose to detect resets instead of ignoring unknown packets.
pub fn verify_stateless_reset_token(
    secret: &[u8; 32],
    connection_id: &[u8],
    candidate: &[u8],
) -> bool {
    if candidate.len() != 16 {
        return false;
    }
    let expected = stateless_reset_token(secret, connection_id);
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(candidate.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";
const SHA256_OUTPUT_LEN: usize = 32;
const QUIC_V1_AEAD_KEY_LEN: usize = 16;
const QUIC_V1_IV_LEN: usize = 12;
const QUIC_V1_HP_KEY_LEN: usize = 16;
const HEADER_PROTECTION_SAMPLE_LEN: usize = 16;
const MAX_CONNECTION_ID_LEN: usize = 20;
const MAX_QUIC_PACKET_NUMBER: u64 = (1_u64 << 62) - 1;
const MAX_UDP_PAYLOAD_BYTES: usize = 65_527;
/// A Retry token is a cookie the client echoes; keep it small and bounded.
pub const MAX_RETRY_TOKEN_BYTES: usize = 128;
const AEAD_TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicCryptoError {
    InvalidDestinationConnectionId,
    InvalidHkdfInput,
    KdfFailure,
    InvalidPacketNumberLength,
    InvalidPacketNumber,
    AeadFailure,
    InvalidHeaderForm,
    FixedBitNotSet,
    ReservedBitsSet,
    PacketTooShort,
    PacketTooLarge,
    InvalidRetryToken,
}

impl core::fmt::Display for QuicCryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidDestinationConnectionId => {
                f.write_str("invalid QUIC Initial destination connection ID")
            }
            Self::InvalidHkdfInput => f.write_str("invalid TLS 1.3 HKDF label or output length"),
            Self::KdfFailure => f.write_str("QUIC Initial HKDF operation failed"),
            Self::InvalidPacketNumberLength => f.write_str("invalid QUIC packet-number length"),
            Self::InvalidRetryToken => f.write_str("invalid QUIC Retry token"),
            Self::InvalidPacketNumber => f.write_str("QUIC packet number exceeds the 62-bit limit"),
            Self::AeadFailure => f.write_str("QUIC packet AEAD authentication failed"),
            Self::InvalidHeaderForm => {
                f.write_str("QUIC header form does not match protection mode")
            }
            Self::FixedBitNotSet => f.write_str("QUIC fixed bit is not set"),
            Self::ReservedBitsSet => {
                f.write_str("QUIC reserved bits are non-zero after unprotection")
            }
            Self::PacketTooShort => f.write_str("QUIC packet is too short for header protection"),
            Self::PacketTooLarge => f.write_str("QUIC packet exceeds the UDP payload limit"),
        }
    }
}

impl std::error::Error for QuicCryptoError {}

/// A direction's QUIC v1 Initial packet-protection and header-protection keys.
/// Secret fields are zeroized when this value is dropped.
pub struct InitialKeys {
    pub key: [u8; QUIC_V1_AEAD_KEY_LEN],
    pub iv: [u8; QUIC_V1_IV_LEN],
    pub header_protection_key: [u8; QUIC_V1_HP_KEY_LEN],
}

impl Drop for InitialKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.header_protection_key.zeroize();
    }
}

/// Derive client and server QUIC v1 Initial keys from the first Initial DCID.
///
/// The return order is `(client_keys, server_keys)`. These keys are public
/// protocol keys derived from the Initial DCID; they do not authenticate a peer
/// and do not replace the TLS 1.3 handshake. QUIC Initial protection is not
/// application end-to-end encryption.
pub fn derive_v1_initial_keys(
    initial_destination_connection_id: &[u8],
) -> Result<(InitialKeys, InitialKeys), QuicCryptoError> {
    if !(8..=MAX_CONNECTION_ID_LEN).contains(&initial_destination_connection_id.len()) {
        return Err(QuicCryptoError::InvalidDestinationConnectionId);
    }

    let (mut initial_prk, _) = Hkdf::<Sha256>::extract(
        Some(&QUIC_V1_INITIAL_SALT),
        initial_destination_connection_id,
    );
    let mut initial_secret = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    initial_secret.copy_from_slice(&initial_prk);
    initial_prk.as_mut_slice().zeroize();

    let mut client_secret = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    let mut server_secret = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    expand_label(&initial_secret[..], b"client in", &mut client_secret[..])?;
    expand_label(&initial_secret[..], b"server in", &mut server_secret[..])?;

    let client_keys = derive_directional_keys(&client_secret)?;
    let server_keys = derive_directional_keys(&server_secret)?;
    Ok((client_keys, server_keys))
}

fn derive_directional_keys(
    secret: &[u8; SHA256_OUTPUT_LEN],
) -> Result<InitialKeys, QuicCryptoError> {
    let mut key = Zeroizing::new([0_u8; QUIC_V1_AEAD_KEY_LEN]);
    let mut iv = Zeroizing::new([0_u8; QUIC_V1_IV_LEN]);
    let mut header_protection_key = Zeroizing::new([0_u8; QUIC_V1_HP_KEY_LEN]);
    expand_label(secret, b"quic key", &mut key[..])?;
    expand_label(secret, b"quic iv", &mut iv[..])?;
    expand_label(secret, b"quic hp", &mut header_protection_key[..])?;
    Ok(InitialKeys {
        key: *key,
        iv: *iv,
        header_protection_key: *header_protection_key,
    })
}

/// Encrypt a QUIC v1 packet payload with AES-128-GCM.
///
/// `associated_header` must be the unprotected packet header through the
/// packet-number field. This function does not encode frames, set the QUIC
/// packet Length field, or apply header protection.
pub fn encrypt_packet_payload(
    keys: &InitialKeys,
    packet_number: u64,
    associated_header: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, QuicCryptoError> {
    validate_packet_aead_lengths(associated_header.len(), plaintext.len(), AEAD_TAG_LEN)?;
    let nonce = packet_nonce(&keys.iv, packet_number)?;
    let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| QuicCryptoError::AeadFailure)?;
    cipher
        .encrypt(
            Nonce::from_slice(&nonce[..]),
            Payload {
                msg: plaintext,
                aad: associated_header,
            },
        )
        .map_err(|_| QuicCryptoError::AeadFailure)
}

/// Authenticate and decrypt a QUIC v1 packet payload with AES-128-GCM.
///
/// Returns an error on an invalid packet number, oversized input, or any AEAD
/// authentication failure. No plaintext is returned unless the tag verifies.
pub fn decrypt_packet_payload(
    keys: &InitialKeys,
    packet_number: u64,
    associated_header: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, QuicCryptoError> {
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(QuicCryptoError::AeadFailure);
    }
    validate_packet_aead_lengths(associated_header.len(), ciphertext_and_tag.len(), 0)?;
    let nonce = packet_nonce(&keys.iv, packet_number)?;
    let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| QuicCryptoError::AeadFailure)?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce[..]),
            Payload {
                msg: ciphertext_and_tag,
                aad: associated_header,
            },
        )
        .map_err(|_| QuicCryptoError::AeadFailure)
}

fn validate_packet_aead_lengths(
    header_len: usize,
    payload_len: usize,
    overhead: usize,
) -> Result<(), QuicCryptoError> {
    let total_len = header_len
        .checked_add(payload_len)
        .and_then(|length| length.checked_add(overhead))
        .ok_or(QuicCryptoError::PacketTooLarge)?;
    if total_len > MAX_UDP_PAYLOAD_BYTES {
        return Err(QuicCryptoError::PacketTooLarge);
    }
    Ok(())
}

fn packet_nonce(
    iv: &[u8; QUIC_V1_IV_LEN],
    packet_number: u64,
) -> Result<Zeroizing<[u8; QUIC_V1_IV_LEN]>, QuicCryptoError> {
    if packet_number > MAX_QUIC_PACKET_NUMBER {
        return Err(QuicCryptoError::InvalidPacketNumber);
    }
    let mut nonce = Zeroizing::new(*iv);
    let encoded_packet_number = packet_number.to_be_bytes();
    for (nonce_byte, packet_number_byte) in nonce[4..].iter_mut().zip(encoded_packet_number) {
        *nonce_byte ^= packet_number_byte;
    }
    Ok(nonce)
}

fn expand_label(secret: &[u8], label: &[u8], output: &mut [u8]) -> Result<(), QuicCryptoError> {
    let full_label_len = TLS13_LABEL_PREFIX
        .len()
        .checked_add(label.len())
        .ok_or(QuicCryptoError::InvalidHkdfInput)?;
    let output_len = u16::try_from(output.len()).map_err(|_| QuicCryptoError::InvalidHkdfInput)?;
    let label_len = u8::try_from(full_label_len).map_err(|_| QuicCryptoError::InvalidHkdfInput)?;

    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&output_len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(TLS13_LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(0); // Empty HKDF context.

    let hkdf = Hkdf::<Sha256>::from_prk(secret).map_err(|_| QuicCryptoError::KdfFailure)?;
    let result = hkdf
        .expand(&info, output)
        .map_err(|_| QuicCryptoError::KdfFailure);
    info.zeroize();
    result
}

/// Compute the QUIC AES-128 header-protection mask from a 16-byte sample.
pub fn header_protection_mask(
    header_protection_key: &[u8; QUIC_V1_HP_KEY_LEN],
    sample: &[u8; HEADER_PROTECTION_SAMPLE_LEN],
) -> [u8; 5] {
    let cipher = Aes128::new_from_slice(header_protection_key)
        .expect("fixed-size QUIC AES-128 header-protection key");
    let mut block = GenericArray::clone_from_slice(sample);
    cipher.encrypt_block(&mut block);
    let mut mask = [0_u8; 5];
    mask.copy_from_slice(&block[..5]);
    block.as_mut_slice().zeroize();
    mask
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderProtectionMode {
    Long,
    Short,
}

/// Apply QUIC v1 header protection to a packet after its payload is encrypted.
/// `packet_number_len` is the unprotected packet-number width (1–4 bytes).
pub fn apply_header_protection(
    packet: &mut [u8],
    packet_number_offset: usize,
    packet_number_len: usize,
    mode: HeaderProtectionMode,
    header_protection_key: &[u8; QUIC_V1_HP_KEY_LEN],
) -> Result<(), QuicCryptoError> {
    if !(1..=4).contains(&packet_number_len) {
        return Err(QuicCryptoError::InvalidPacketNumberLength);
    }
    validate_visible_header(packet, mode)?;
    if usize::from(packet[0] & 0x03) + 1 != packet_number_len {
        return Err(QuicCryptoError::InvalidPacketNumberLength);
    }
    let reserved_mask = match mode {
        HeaderProtectionMode::Long => 0x0c,
        HeaderProtectionMode::Short => 0x18,
    };
    if packet[0] & reserved_mask != 0 {
        return Err(QuicCryptoError::ReservedBitsSet);
    }
    let packet_number_end = packet_number_offset
        .checked_add(packet_number_len)
        .ok_or(QuicCryptoError::PacketTooShort)?;
    if packet_number_end > packet.len() {
        return Err(QuicCryptoError::PacketTooShort);
    }
    let sample = header_sample(packet, packet_number_offset)?;
    let mask = header_protection_mask(header_protection_key, &sample);
    let first_mask = match mode {
        HeaderProtectionMode::Long => 0x0f,
        HeaderProtectionMode::Short => 0x1f,
    };
    packet[0] ^= mask[0] & first_mask;
    for index in 0..packet_number_len {
        packet[packet_number_offset + index] ^= mask[index + 1];
    }
    Ok(())
}

/// Remove QUIC v1 header protection and return the recovered packet-number width.
/// The caller must authenticate/decrypt the packet before trusting its contents.
pub fn remove_header_protection(
    packet: &mut [u8],
    packet_number_offset: usize,
    mode: HeaderProtectionMode,
    header_protection_key: &[u8; QUIC_V1_HP_KEY_LEN],
) -> Result<usize, QuicCryptoError> {
    validate_visible_header(packet, mode)?;
    let sample = header_sample(packet, packet_number_offset)?;
    let mask = header_protection_mask(header_protection_key, &sample);
    let first_mask = match mode {
        HeaderProtectionMode::Long => 0x0f,
        HeaderProtectionMode::Short => 0x1f,
    };
    let unprotected_first = packet[0] ^ (mask[0] & first_mask);
    let reserved_mask = match mode {
        HeaderProtectionMode::Long => 0x0c,
        HeaderProtectionMode::Short => 0x18,
    };
    if unprotected_first & reserved_mask != 0 {
        return Err(QuicCryptoError::ReservedBitsSet);
    }
    let packet_number_len = usize::from(unprotected_first & 0x03) + 1;
    let packet_number_end = packet_number_offset
        .checked_add(packet_number_len)
        .ok_or(QuicCryptoError::PacketTooShort)?;
    if packet_number_end > packet.len() {
        return Err(QuicCryptoError::PacketTooShort);
    }
    packet[0] = unprotected_first;
    for index in 0..packet_number_len {
        packet[packet_number_offset + index] ^= mask[index + 1];
    }
    Ok(packet_number_len)
}

const QUIC_V1_RETRY_INTEGRITY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const QUIC_V1_RETRY_INTEGRITY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Verify the QUIC v1 Retry integrity tag against the client's original DCID.
/// This authenticates only the Retry packet's integrity, not the server identity;
/// TLS certificate validation and the QUIC handshake remain required.
/// Encode a QUIC v1 Retry packet (RFC 9000 §17.2.5) with a valid RFC 9001 §5.8
/// integrity tag.
///
/// `original_destination_connection_id` is the client's first DCID and is only
/// used to compute the tag; `destination_connection_id` must be the client's
/// source connection ID, and `source_connection_id` is the new CID the client must
/// adopt as its destination CID on the next Initial.
pub fn encode_v1_retry_packet(
    original_destination_connection_id: &[u8],
    destination_connection_id: &[u8],
    source_connection_id: &[u8],
    token: &[u8],
) -> Result<Vec<u8>, QuicCryptoError> {
    if !(8..=MAX_CONNECTION_ID_LEN).contains(&original_destination_connection_id.len())
        || destination_connection_id.len() > MAX_CONNECTION_ID_LEN
        || source_connection_id.is_empty()
        || source_connection_id.len() > MAX_CONNECTION_ID_LEN
    {
        return Err(QuicCryptoError::InvalidDestinationConnectionId);
    }
    if token.is_empty() || token.len() > MAX_RETRY_TOKEN_BYTES {
        return Err(QuicCryptoError::InvalidRetryToken);
    }
    let mut packet = Vec::with_capacity(
        1 + 4
            + 1
            + destination_connection_id.len()
            + 1
            + source_connection_id.len()
            + token.len()
            + 16,
    );
    packet.push(0xf0);
    packet.extend_from_slice(&QUIC_V1_VERSION.to_be_bytes());
    packet.push(destination_connection_id.len() as u8);
    packet.extend_from_slice(destination_connection_id);
    packet.push(source_connection_id.len() as u8);
    packet.extend_from_slice(source_connection_id);
    packet.extend_from_slice(token);

    let mut pseudo_packet =
        Vec::with_capacity(1 + original_destination_connection_id.len() + packet.len());
    pseudo_packet.push(original_destination_connection_id.len() as u8);
    pseudo_packet.extend_from_slice(original_destination_connection_id);
    pseudo_packet.extend_from_slice(&packet);
    let cipher = Aes128Gcm::new_from_slice(&QUIC_V1_RETRY_INTEGRITY_KEY)
        .map_err(|_| QuicCryptoError::AeadFailure)?;
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&QUIC_V1_RETRY_INTEGRITY_NONCE),
            &pseudo_packet,
            &mut [],
        )
        .map_err(|_| QuicCryptoError::AeadFailure)?;
    packet.extend_from_slice(&tag);
    Ok(packet)
}

pub fn verify_v1_retry_integrity(
    original_destination_connection_id: &[u8],
    retry_packet: &[u8],
) -> Result<(), QuicCryptoError> {
    if !(8..=MAX_CONNECTION_ID_LEN).contains(&original_destination_connection_id.len()) {
        return Err(QuicCryptoError::InvalidDestinationConnectionId);
    }
    let (packet_without_tag, tag) =
        match parse_long_header(retry_packet).map_err(|_| QuicCryptoError::InvalidHeaderForm)? {
            LongHeader::Retry {
                version: QUIC_V1_VERSION,
                integrity_tag,
                packet_len,
                ..
            } if packet_len == retry_packet.len() && retry_packet.len() >= 16 => {
                (&retry_packet[..retry_packet.len() - 16], integrity_tag)
            }
            _ => return Err(QuicCryptoError::InvalidHeaderForm),
        };
    let mut pseudo_packet =
        Vec::with_capacity(1 + original_destination_connection_id.len() + packet_without_tag.len());
    pseudo_packet.push(original_destination_connection_id.len() as u8);
    pseudo_packet.extend_from_slice(original_destination_connection_id);
    pseudo_packet.extend_from_slice(packet_without_tag);
    let cipher = Aes128Gcm::new_from_slice(&QUIC_V1_RETRY_INTEGRITY_KEY)
        .map_err(|_| QuicCryptoError::AeadFailure)?;
    let mut empty_payload = [];
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&QUIC_V1_RETRY_INTEGRITY_NONCE),
            &pseudo_packet,
            &mut empty_payload,
            Tag::<Aes128Gcm>::from_slice(tag),
        )
        .map_err(|_| QuicCryptoError::AeadFailure)
}

pub const QUIC_V1_INITIAL_MIN_DATAGRAM_BYTES: usize = 1200;
const QUIC_V1_INITIAL_VERSION: u32 = 1;
const QUIC_V1_INITIAL_TAG_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialPacketError {
    Crypto(QuicCryptoError),
    Header(PacketHeaderError),
    VarInt(VarIntError),
    FrameEncode(FrameEncodeError),
    FrameParse(FrameParseError),
    PacketNumber(PacketNumberError),
    InvalidConnectionId,
    InvalidPacketType,
    ForbiddenFrame,
    PacketTooLarge,
    Truncated,
}
impl From<QuicCryptoError> for InitialPacketError {
    fn from(value: QuicCryptoError) -> Self {
        Self::Crypto(value)
    }
}
impl From<PacketHeaderError> for InitialPacketError {
    fn from(value: PacketHeaderError) -> Self {
        Self::Header(value)
    }
}
impl From<VarIntError> for InitialPacketError {
    fn from(value: VarIntError) -> Self {
        Self::VarInt(value)
    }
}
impl From<FrameEncodeError> for InitialPacketError {
    fn from(value: FrameEncodeError) -> Self {
        Self::FrameEncode(value)
    }
}
impl From<FrameParseError> for InitialPacketError {
    fn from(value: FrameParseError) -> Self {
        Self::FrameParse(value)
    }
}
impl From<PacketNumberError> for InitialPacketError {
    fn from(value: PacketNumberError) -> Self {
        Self::PacketNumber(value)
    }
}
impl core::fmt::Display for InitialPacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Crypto(error) => error.fmt(f),
            Self::Header(error) => error.fmt(f),
            Self::VarInt(error) => error.fmt(f),
            Self::FrameEncode(error) => error.fmt(f),
            Self::FrameParse(error) => error.fmt(f),
            Self::PacketNumber(error) => error.fmt(f),
            Self::InvalidConnectionId => f.write_str("invalid QUIC Initial connection ID"),
            Self::InvalidPacketType => f.write_str("packet is not a QUIC v1 Initial packet"),
            Self::ForbiddenFrame => f.write_str("frame type is forbidden in a QUIC Initial packet"),
            Self::PacketTooLarge => f.write_str("QUIC Initial packet exceeds UDP payload bounds"),
            Self::Truncated => f.write_str("truncated QUIC Initial packet"),
        }
    }
}
impl std::error::Error for InitialPacketError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedInitialPacket {
    pub destination_connection_id: Vec<u8>,
    pub source_connection_id: Vec<u8>,
    pub token: Vec<u8>,
    pub packet_number: u64,
    pub frames: Vec<Frame>,
    /// Set by the checked packet-number-window adapter for authenticated
    /// duplicates/too-old packets; callers must ACK as appropriate but never
    /// process their frames again.
    pub replayed: bool,
    /// Number of bytes consumed from a possibly coalesced UDP datagram.
    pub consumed: usize,
}

/// Build one protected QUIC v1 Initial packet. Frames are validated against the
/// Initial packet-type rules and client-size padding is applied to reach 1200 B.
pub fn encode_v1_initial_packet(
    keys: &InitialKeys,
    destination_connection_id: &[u8],
    source_connection_id: &[u8],
    token: &[u8],
    packet_number: u64,
    largest_acked: Option<u64>,
    frames: &[Frame],
) -> Result<Vec<u8>, InitialPacketError> {
    if destination_connection_id.len() > MAX_CONNECTION_ID_LEN
        || source_connection_id.len() > MAX_CONNECTION_ID_LEN
        || destination_connection_id.len() > u8::MAX as usize
        || source_connection_id.len() > u8::MAX as usize
    {
        return Err(InitialPacketError::InvalidConnectionId);
    }
    if token.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(InitialPacketError::PacketTooLarge);
    }
    if packet_number > MAX_QUIC_PACKET_NUMBER {
        return Err(InitialPacketError::PacketNumber(
            PacketNumberError::ReconstructedValueOutOfRange,
        ));
    }
    if frames.iter().any(|frame| !allowed_initial_frame(frame)) {
        return Err(InitialPacketError::ForbiddenFrame);
    }
    let packet_number_len = packet_number_width(packet_number, largest_acked)?;
    let mut plaintext = encode_frames(frames, 4096)?;
    let mut prefix = Vec::with_capacity(64 + token.len());
    prefix.push(0xc0 | (packet_number_len as u8 - 1));
    prefix.extend_from_slice(&QUIC_V1_INITIAL_VERSION.to_be_bytes());
    prefix.push(destination_connection_id.len() as u8);
    prefix.extend_from_slice(destination_connection_id);
    prefix.push(source_connection_id.len() as u8);
    prefix.extend_from_slice(source_connection_id);
    append_packet_varint(&mut prefix, token.len() as u64)?;
    prefix.extend_from_slice(token);
    let mut padding = 0usize;
    loop {
        let protected_payload_len = packet_number_len
            .checked_add(plaintext.len())
            .and_then(|length| length.checked_add(padding))
            .and_then(|length| length.checked_add(QUIC_V1_INITIAL_TAG_BYTES))
            .ok_or(InitialPacketError::PacketTooLarge)?;
        let length_width = serein_quic_core::varint_width(protected_payload_len as u64)?;
        let total = prefix
            .len()
            .checked_add(length_width)
            .and_then(|length| length.checked_add(protected_payload_len))
            .ok_or(InitialPacketError::PacketTooLarge)?;
        if total >= QUIC_V1_INITIAL_MIN_DATAGRAM_BYTES {
            break;
        }
        padding = padding
            .checked_add(QUIC_V1_INITIAL_MIN_DATAGRAM_BYTES - total)
            .ok_or(InitialPacketError::PacketTooLarge)?;
    }
    let protected_payload_len =
        packet_number_len + plaintext.len() + padding + QUIC_V1_INITIAL_TAG_BYTES;
    let mut header = prefix;
    append_packet_varint(&mut header, protected_payload_len as u64)?;
    header.extend_from_slice(&truncate_packet_number(packet_number, packet_number_len)?);
    plaintext.resize(
        plaintext
            .len()
            .checked_add(padding)
            .ok_or(InitialPacketError::PacketTooLarge)?,
        0,
    );
    let encrypted = encrypt_packet_payload(keys, packet_number, &header, &plaintext)?;
    let total_len = header
        .len()
        .checked_add(encrypted.len())
        .ok_or(InitialPacketError::PacketTooLarge)?;
    if total_len > MAX_UDP_PAYLOAD_BYTES {
        return Err(InitialPacketError::PacketTooLarge);
    }
    let packet_number_offset = header.len() - packet_number_len;
    let mut packet = header;
    packet.extend_from_slice(&encrypted);
    apply_header_protection(
        &mut packet,
        packet_number_offset,
        packet_number_len,
        HeaderProtectionMode::Long,
        &keys.header_protection_key,
    )?;
    Ok(packet)
}

/// Authenticate and decode the first Initial packet in a UDP datagram. Coalesced
/// trailing packets remain untouched and `consumed` identifies the packet boundary.
pub fn decode_v1_initial_packet(
    keys: &InitialKeys,
    datagram: &[u8],
    largest_received: Option<u64>,
    max_frames: usize,
) -> Result<DecodedInitialPacket, InitialPacketError> {
    let (packet_len, packet_number_offset, destination_connection_id, source_connection_id, token) =
        match parse_long_header(datagram)? {
            LongHeader::Protected {
                version,
                packet_type: LongPacketType::Initial,
                destination_connection_id,
                source_connection_id,
                token,
                packet_number_offset,
                packet_len,
                ..
            } if version == QUIC_V1_INITIAL_VERSION => (
                packet_len,
                packet_number_offset,
                destination_connection_id.to_vec(),
                source_connection_id.to_vec(),
                token.unwrap_or_default().to_vec(),
            ),
            _ => return Err(InitialPacketError::InvalidPacketType),
        };
    let mut packet = datagram
        .get(..packet_len)
        .ok_or(InitialPacketError::Truncated)?
        .to_vec();
    let packet_number_len = remove_header_protection(
        &mut packet,
        packet_number_offset,
        HeaderProtectionMode::Long,
        &keys.header_protection_key,
    )?;
    let packet_number_end = packet_number_offset
        .checked_add(packet_number_len)
        .ok_or(InitialPacketError::Truncated)?;
    let raw_number = packet
        .get(packet_number_offset..packet_number_end)
        .ok_or(InitialPacketError::Truncated)?;
    let truncated = raw_number
        .iter()
        .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
    let packet_number = reconstruct_packet_number(truncated, packet_number_len, largest_received)?;
    let plaintext = decrypt_packet_payload(
        keys,
        packet_number,
        &packet[..packet_number_end],
        &packet[packet_number_end..packet_len],
    )?;
    let frames = decode_frames(&plaintext, max_frames)?;
    if frames.iter().any(|frame| !allowed_initial_frame(frame)) {
        return Err(InitialPacketError::ForbiddenFrame);
    }
    Ok(DecodedInitialPacket {
        destination_connection_id,
        source_connection_id,
        token,
        packet_number,
        frames,
        replayed: false,
        consumed: packet_len,
    })
}

fn allowed_initial_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Padding
            | Frame::Ping
            | Frame::Ack { .. }
            | Frame::Crypto { .. }
            | Frame::ConnectionClose {
                application: false,
                frame_type: Some(_),
                ..
            }
    )
}
fn append_packet_varint(output: &mut Vec<u8>, value: u64) -> Result<(), VarIntError> {
    let mut bytes = [0u8; 8];
    let width = encode_varint(value, &mut bytes)?;
    output.extend_from_slice(&bytes[..width]);
    Ok(())
}

fn validate_visible_header(
    packet: &[u8],
    mode: HeaderProtectionMode,
) -> Result<(), QuicCryptoError> {
    let first = *packet.first().ok_or(QuicCryptoError::PacketTooShort)?;
    let long_header = first & 0x80 != 0;
    if long_header != (mode == HeaderProtectionMode::Long) {
        return Err(QuicCryptoError::InvalidHeaderForm);
    }
    if first & 0x40 == 0 {
        return Err(QuicCryptoError::FixedBitNotSet);
    }
    Ok(())
}

fn header_sample(
    packet: &[u8],
    packet_number_offset: usize,
) -> Result<[u8; HEADER_PROTECTION_SAMPLE_LEN], QuicCryptoError> {
    let sample_start = packet_number_offset
        .checked_add(4)
        .ok_or(QuicCryptoError::PacketTooShort)?;
    let sample_end = sample_start
        .checked_add(HEADER_PROTECTION_SAMPLE_LEN)
        .ok_or(QuicCryptoError::PacketTooShort)?;
    packet
        .get(sample_start..sample_end)
        .ok_or(QuicCryptoError::PacketTooShort)?
        .try_into()
        .map_err(|_| QuicCryptoError::PacketTooShort)
}

#[cfg(test)]
mod tests {

    #[test]
    fn retry_packets_round_trip_through_the_integrity_tag() {
        let odcid = [0x33_u8; 8];
        let client_scid = [0x11_u8; 8];
        let server_cid = [0x22_u8; 8];
        let token = [0x5a_u8; 40];
        let retry = encode_v1_retry_packet(&odcid, &client_scid, &server_cid, &token).unwrap();
        assert!(verify_v1_retry_integrity(&odcid, &retry).is_ok());
        // Any other original DCID invalidates the tag.
        assert!(verify_v1_retry_integrity(&[0x34_u8; 8], &retry).is_err());
        // A single flipped byte invalidates it too.
        let mut corrupted = retry.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(verify_v1_retry_integrity(&odcid, &corrupted).is_err());

        match parse_long_header(&retry).unwrap() {
            LongHeader::Retry {
                version,
                destination_connection_id,
                source_connection_id,
                token: carried,
                packet_len,
                ..
            } => {
                assert_eq!(version, QUIC_V1_VERSION);
                assert_eq!(destination_connection_id, client_scid);
                assert_eq!(source_connection_id, server_cid);
                assert_eq!(carried, token);
                assert_eq!(packet_len, retry.len());
            }
            other => panic!("expected a Retry header, got {other:?}"),
        }

        // Malformed inputs fail closed instead of emitting a bogus Retry.
        assert!(encode_v1_retry_packet(&odcid, &client_scid, &server_cid, &[]).is_err());
        assert!(encode_v1_retry_packet(&[], &client_scid, &server_cid, &token).is_err());
        // RFC 9000 permits an empty client Source Connection ID (used by Chrome/QUICHE),
        // echoed back as an empty Retry Destination Connection ID.
        let empty_scid_retry = encode_v1_retry_packet(&odcid, &[], &server_cid, &token).unwrap();
        assert!(verify_v1_retry_integrity(&odcid, &empty_scid_retry).is_ok());
        assert!(encode_v1_retry_packet(&odcid, &[0u8; 21], &server_cid, &token).is_err());
        assert!(encode_v1_retry_packet(&odcid, &client_scid, &[0u8; 21], &token).is_err());
        assert!(encode_v1_retry_packet(
            &odcid,
            &client_scid,
            &server_cid,
            &[0u8; MAX_RETRY_TOKEN_BYTES + 1]
        )
        .is_err());
    }

    #[test]
    fn stateless_reset_tokens_are_stable_per_secret_and_connection_id() {
        let secret = [7u8; 32];
        let other_secret = [8u8; 32];
        let token = stateless_reset_token(&secret, &[0x11; 8]);
        assert_eq!(token, stateless_reset_token(&secret, &[0x11; 8]));
        assert_ne!(token, stateless_reset_token(&secret, &[0x12; 8]));
        assert_ne!(token, stateless_reset_token(&other_secret, &[0x11; 8]));
        assert!(verify_stateless_reset_token(&secret, &[0x11; 8], &token));
        assert!(!verify_stateless_reset_token(
            &secret, &[0x11; 8], &[0u8; 16]
        ));
        assert!(!verify_stateless_reset_token(
            &secret,
            &[0x11; 8],
            &token[..15]
        ));
        assert!(!verify_stateless_reset_token(
            &other_secret,
            &[0x11; 8],
            &token
        ));
        // A different connection ID must never verify against this token.
        assert!(!verify_stateless_reset_token(&secret, &[0x13; 8], &token));
    }
    use super::*;

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut output = [0_u8; N];
        for (index, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
            let text = core::str::from_utf8(pair).unwrap();
            output[index] = u8::from_str_radix(text, 16).unwrap();
        }
        output
    }

    #[test]
    fn rfc_9001_appendix_a_retry_integrity_tag_verifies_and_tampering_fails() {
        let odcid = decode_hex::<8>("8394c8f03e515708");
        let retry = decode_hex::<36>(
            "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
        );
        assert_eq!(verify_v1_retry_integrity(&odcid, &retry), Ok(()));
        let wrong_odcid = decode_hex::<8>("8394c8f03e515709");
        assert_eq!(
            verify_v1_retry_integrity(&wrong_odcid, &retry),
            Err(QuicCryptoError::AeadFailure)
        );
        let mut tampered = retry;
        tampered[20] ^= 1;
        assert_eq!(
            verify_v1_retry_integrity(&odcid, &tampered),
            Err(QuicCryptoError::AeadFailure)
        );
        assert_eq!(
            verify_v1_retry_integrity(&odcid, &[0xc0; 32]),
            Err(QuicCryptoError::InvalidHeaderForm)
        );
    }

    #[test]
    fn initial_packet_codec_protects_round_trips_and_bounds_coalesced_datagrams() {
        let dcid = decode_hex::<8>("8394c8f03e515708");
        let (client_keys, _) = derive_v1_initial_keys(&dcid).unwrap();
        let scid = decode_hex::<8>("f067a5502a4262b5");
        let token = b"retry-token";
        let frames = vec![
            Frame::Crypto {
                offset: 0,
                data: b"first party handshake bytes".to_vec(),
            },
            Frame::Ping,
        ];
        let packet =
            encode_v1_initial_packet(&client_keys, &dcid, &scid, token, 0, None, &frames).unwrap();
        assert!(packet.len() >= QUIC_V1_INITIAL_MIN_DATAGRAM_BYTES);
        let decoded = decode_v1_initial_packet(&client_keys, &packet, None, 2048).unwrap();
        assert_eq!(decoded.destination_connection_id, dcid);
        assert_eq!(decoded.source_connection_id, scid);
        assert_eq!(decoded.token, token);
        assert_eq!(decoded.packet_number, 0);
        assert_eq!(&decoded.frames[..2], &frames);
        assert_eq!(decoded.consumed, packet.len());

        let mut coalesced = packet.clone();
        coalesced.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        assert_eq!(
            decode_v1_initial_packet(&client_keys, &coalesced, None, 2048)
                .unwrap()
                .consumed,
            packet.len()
        );
        assert!(matches!(
            decode_v1_initial_packet(&client_keys, &packet, None, 1),
            Err(InitialPacketError::FrameParse(
                FrameParseError::TooManyFrames
            ))
        ));

        // A server Initial may target a peer-selected zero-length source CID.
        let zero_dcid =
            encode_v1_initial_packet(&client_keys, &[], &scid, &[], 1, Some(0), &[Frame::Ping])
                .unwrap();
        assert!(
            decode_v1_initial_packet(&client_keys, &zero_dcid, None, 2048)
                .unwrap()
                .destination_connection_id
                .is_empty()
        );

        let mut damaged = packet.clone();
        *damaged.last_mut().unwrap() ^= 0x80;
        assert!(matches!(
            decode_v1_initial_packet(&client_keys, &damaged, None, 2048),
            Err(InitialPacketError::Crypto(QuicCryptoError::AeadFailure))
        ));
    }

    #[test]
    fn initial_packet_codec_refuses_application_stream_frames() {
        let dcid = decode_hex::<8>("8394c8f03e515708");
        let (keys, _) = derive_v1_initial_keys(&dcid).unwrap();
        assert_eq!(
            encode_v1_initial_packet(
                &keys,
                &dcid,
                &[],
                &[],
                0,
                None,
                &[Frame::Stream {
                    stream_id: 0,
                    offset: 0,
                    fin: false,
                    data: vec![1]
                }]
            ),
            Err(InitialPacketError::ForbiddenFrame)
        );
    }

    #[test]
    fn rfc_9001_appendix_a_initial_keys_match_both_directions() {
        let dcid = decode_hex::<8>("8394c8f03e515708");
        let (client, server) = derive_v1_initial_keys(&dcid).unwrap();
        assert_eq!(client.key, decode_hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(client.iv, decode_hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(
            client.header_protection_key,
            decode_hex("9f50449e04a0e810283a1e9933adedd2")
        );
        assert_eq!(server.key, decode_hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(server.iv, decode_hex("0ac1493ca1905853b0bba03e"));
        assert_eq!(
            server.header_protection_key,
            decode_hex("c206b8d9b9f0f37644430b490eeaa314")
        );
    }

    #[test]
    fn rfc_9001_appendix_a_header_protection_mask_matches() {
        let hp_key = decode_hex::<16>("9f50449e04a0e810283a1e9933adedd2");
        let sample = decode_hex::<16>("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(
            header_protection_mask(&hp_key, &sample),
            decode_hex("437b9aec36")
        );
    }

    #[test]
    fn long_and_short_header_protection_round_trip() {
        let hp_key = decode_hex::<16>("9f50449e04a0e810283a1e9933adedd2");
        for (mode, first, offset, pn_len) in [
            (HeaderProtectionMode::Long, 0xc1, 5, 2),
            (HeaderProtectionMode::Short, 0x41, 5, 2),
        ] {
            let mut packet = vec![0_u8; 32];
            packet[0] = first;
            packet[offset..offset + pn_len].copy_from_slice(&[0x12, 0x34][..pn_len]);
            for (index, byte) in packet.iter_mut().enumerate().skip(offset + 4) {
                *byte = index as u8;
            }
            let original = packet.clone();
            apply_header_protection(&mut packet, offset, pn_len, mode, &hp_key).unwrap();
            assert_ne!(packet, original);
            assert_eq!(
                remove_header_protection(&mut packet, offset, mode, &hp_key).unwrap(),
                pn_len
            );
            assert_eq!(packet, original);
        }
    }

    #[test]
    fn rfc_9001_appendix_a_client_initial_header_unprotects_exactly() {
        let hp_key = decode_hex::<16>("9f50449e04a0e810283a1e9933adedd2");
        let mut protected =
            decode_hex::<22>("c000000001088394c8f03e5157080000449e7b9aec34").to_vec();
        protected.extend_from_slice(&decode_hex::<16>("d1b1c98dd7689fb8ec11d242b123dc9b"));
        assert_eq!(
            remove_header_protection(&mut protected, 18, HeaderProtectionMode::Long, &hp_key),
            Ok(4)
        );
        assert_eq!(
            &protected[..22],
            &decode_hex::<22>("c300000001088394c8f03e5157080000449e00000002")
        );
    }

    #[test]
    fn packet_aead_matches_independent_vector_and_fails_closed_on_tampering() {
        let dcid = decode_hex::<8>("8394c8f03e515708");
        let (client, _) = derive_v1_initial_keys(&dcid).unwrap();
        let header = decode_hex::<22>("c300000001088394c8f03e5157080000449e00000002");
        let plaintext = [0x01, 0x02, 0x03];
        // Cross-checked with Node.js/OpenSSL AES-128-GCM using the RFC 9001
        // Initial keys, packet number 2, and this header as associated data.
        let expected = decode_hex::<19>("d6b38ac20a996bbfbb84bae6672bba7fd95611");
        let encrypted = encrypt_packet_payload(&client, 2, &header, &plaintext).unwrap();
        assert_eq!(encrypted, expected);
        assert_eq!(
            decrypt_packet_payload(&client, 2, &header, &encrypted).unwrap(),
            plaintext
        );

        let mut tampered = encrypted.clone();
        tampered[0] ^= 1;
        assert_eq!(
            decrypt_packet_payload(&client, 2, &header, &tampered),
            Err(QuicCryptoError::AeadFailure)
        );
        let mut wrong_header = header;
        wrong_header[0] ^= 1;
        assert_eq!(
            decrypt_packet_payload(&client, 2, &wrong_header, &encrypted),
            Err(QuicCryptoError::AeadFailure)
        );
        assert_eq!(
            encrypt_packet_payload(&client, 1_u64 << 62, &header, &plaintext),
            Err(QuicCryptoError::InvalidPacketNumber)
        );
    }

    #[test]
    fn rejects_invalid_initial_cid_and_header_inputs_without_panicking() {
        assert_eq!(
            derive_v1_initial_keys(&[]).err(),
            Some(QuicCryptoError::InvalidDestinationConnectionId)
        );
        assert_eq!(
            derive_v1_initial_keys(&[0; 7]).err(),
            Some(QuicCryptoError::InvalidDestinationConnectionId)
        );
        assert_eq!(
            derive_v1_initial_keys(&[0; 21]).err(),
            Some(QuicCryptoError::InvalidDestinationConnectionId)
        );
        assert_eq!(
            remove_header_protection(&mut [], 0, HeaderProtectionMode::Long, &[0; 16]),
            Err(QuicCryptoError::PacketTooShort)
        );
        assert_eq!(
            apply_header_protection(&mut [0x40; 32], 5, 2, HeaderProtectionMode::Long, &[0; 16]),
            Err(QuicCryptoError::InvalidHeaderForm)
        );
    }
}
