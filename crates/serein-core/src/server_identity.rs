//! Serein server identity certificates layered on top of platform-authenticated TLS.
//!
//! This is not a TLS certificate validator. A first identity must only be pinned
//! after the caller has successfully validated HTTPS using the platform/browser
//! CA store. Renewals retain the offline recovery key and are monotonic; never
//! treat a certificate fetched over an unauthenticated ping as trusted.

use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"SRID";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"Serein/server-identity-certificate/v1\0";
const PROOF_DOMAIN: &[u8] = b"Serein/server-identity-proof/v1\0";
const PUBKEY_LEN: usize = 65;
const MIN_SIGNATURE_LEN: usize = 8;
const MAX_SIGNATURE_LEN: usize = 72;
pub const SERVER_IDENTITY_CERTIFICATE_MAX_BYTES: usize =
    4 + 1 + 16 + 8 + PUBKEY_LEN * 2 + 1 + MAX_SIGNATURE_LEN;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerIdentityCertificate {
    server_id: [u8; 16],
    generation: u64,
    identity_public_key: [u8; PUBKEY_LEN],
    recovery_public_key: [u8; PUBKEY_LEN],
    signature_der: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerIdentityPin {
    server_id: [u8; 16],
    generation: u64,
    recovery_public_key: [u8; PUBKEY_LEN],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerIdentityError {
    InvalidEncoding,
    InvalidIdentity,
    InvalidRecoverySignature,
    WrongServer,
    Rollback,
    InvalidServerProof,
}
impl core::fmt::Display for ServerIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "invalid Serein server identity certificate encoding",
            Self::InvalidIdentity => "invalid Serein server identity key or generation",
            Self::InvalidRecoverySignature => {
                "server identity is not authorized by the pinned recovery key"
            }
            Self::WrongServer => "server identity belongs to a different server",
            Self::Rollback => "server identity certificate generation is stale",
            Self::InvalidServerProof => "server did not prove possession of its identity key",
        })
    }
}
impl std::error::Error for ServerIdentityError {}

impl ServerIdentityCertificate {
    /// Issue a certificate for an identity signing key using a separately stored
    /// offline recovery key. The recovery private key must never be shipped in
    /// client builds or used for routine network handshakes.
    pub fn issue(
        server_id: [u8; 16],
        generation: u64,
        identity_public_key: [u8; PUBKEY_LEN],
        recovery_key: &SigningKey,
    ) -> Result<Self, ServerIdentityError> {
        if server_id == [0; 16]
            || generation == 0
            || parse_public_key(&identity_public_key).is_err()
        {
            return Err(ServerIdentityError::InvalidIdentity);
        }
        let recovery_public_key: [u8; PUBKEY_LEN] = recovery_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| ServerIdentityError::InvalidIdentity)?;
        let payload = signed_payload(
            &server_id,
            generation,
            &identity_public_key,
            &recovery_public_key,
        );
        let signature: Signature = recovery_key.sign(&payload);
        let certificate = Self {
            server_id,
            generation,
            identity_public_key,
            recovery_public_key,
            signature_der: signature.to_der().as_bytes().to_vec(),
        };
        if !(MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&certificate.signature_der.len()) {
            return Err(ServerIdentityError::InvalidIdentity);
        }
        Ok(certificate)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, ServerIdentityError> {
        const FIXED: usize = 4 + 1 + 16 + 8 + PUBKEY_LEN * 2 + 1;
        if wire.len() < FIXED + MIN_SIGNATURE_LEN
            || wire.len() > SERVER_IDENTITY_CERTIFICATE_MAX_BYTES
            || &wire[..4] != MAGIC
            || wire[4] != VERSION
        {
            return Err(ServerIdentityError::InvalidEncoding);
        }
        let mut cursor = 5;
        let server_id = take_array::<16>(wire, &mut cursor)?;
        let generation = u64::from_be_bytes(take_array::<8>(wire, &mut cursor)?);
        let identity_public_key = take_array::<PUBKEY_LEN>(wire, &mut cursor)?;
        let recovery_public_key = take_array::<PUBKEY_LEN>(wire, &mut cursor)?;
        let signature_len = usize::from(
            *wire
                .get(cursor)
                .ok_or(ServerIdentityError::InvalidEncoding)?,
        );
        cursor += 1;
        if !(MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&signature_len)
            || cursor.checked_add(signature_len) != Some(wire.len())
        {
            return Err(ServerIdentityError::InvalidEncoding);
        }
        let certificate = Self {
            server_id,
            generation,
            identity_public_key,
            recovery_public_key,
            signature_der: wire[cursor..].to_vec(),
        };
        certificate.validate_fields()?;
        Ok(certificate)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ServerIdentityError> {
        self.validate_fields()?;
        let mut wire = Vec::with_capacity(SERVER_IDENTITY_CERTIFICATE_MAX_BYTES);
        wire.extend_from_slice(MAGIC);
        wire.push(VERSION);
        wire.extend_from_slice(&self.server_id);
        wire.extend_from_slice(&self.generation.to_be_bytes());
        wire.extend_from_slice(&self.identity_public_key);
        wire.extend_from_slice(&self.recovery_public_key);
        wire.push(self.signature_der.len() as u8);
        wire.extend_from_slice(&self.signature_der);
        Ok(wire)
    }

    /// Call only after platform TLS has authenticated the configured HTTPS
    /// origin. A self-signature alone does not authenticate first contact.
    pub fn pin_after_authenticated_bootstrap(
        &self,
    ) -> Result<ServerIdentityPin, ServerIdentityError> {
        self.validate_fields()?;
        self.verify_recovery_signature(&self.recovery_public_key)?;
        Ok(ServerIdentityPin {
            server_id: self.server_id,
            generation: self.generation,
            recovery_public_key: self.recovery_public_key,
        })
    }

    pub fn verify_update(&self, pin: &mut ServerIdentityPin) -> Result<(), ServerIdentityError> {
        self.validate_fields()?;
        if self.server_id != pin.server_id {
            return Err(ServerIdentityError::WrongServer);
        }
        if self.recovery_public_key != pin.recovery_public_key {
            return Err(ServerIdentityError::InvalidRecoverySignature);
        }
        if self.generation < pin.generation {
            return Err(ServerIdentityError::Rollback);
        }
        self.verify_recovery_signature(&pin.recovery_public_key)?;
        pin.generation = self.generation;
        Ok(())
    }

    pub fn verify_server_proof(
        &self,
        challenge: &[u8],
        signature_der: &[u8],
    ) -> Result<(), ServerIdentityError> {
        if challenge.len() < 16
            || challenge.len() > 64
            || !(MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&signature_der.len())
        {
            return Err(ServerIdentityError::InvalidServerProof);
        }
        let key = parse_public_key(&self.identity_public_key)
            .map_err(|_| ServerIdentityError::InvalidIdentity)?;
        let signature = Signature::from_der(signature_der)
            .map_err(|_| ServerIdentityError::InvalidServerProof)?;
        let mut message =
            Vec::with_capacity(PROOF_DOMAIN.len() + self.server_id.len() + challenge.len());
        message.extend_from_slice(PROOF_DOMAIN);
        message.extend_from_slice(&self.server_id);
        message.extend_from_slice(challenge);
        key.verify(&message, &signature)
            .map_err(|_| ServerIdentityError::InvalidServerProof)
    }

    pub fn signing_bytes_for_server_proof(
        &self,
        challenge: &[u8],
    ) -> Result<Vec<u8>, ServerIdentityError> {
        if challenge.len() < 16 || challenge.len() > 64 {
            return Err(ServerIdentityError::InvalidServerProof);
        }
        let mut message =
            Vec::with_capacity(PROOF_DOMAIN.len() + self.server_id.len() + challenge.len());
        message.extend_from_slice(PROOF_DOMAIN);
        message.extend_from_slice(&self.server_id);
        message.extend_from_slice(challenge);
        Ok(message)
    }

    pub fn server_id(&self) -> &[u8; 16] {
        &self.server_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn identity_public_key(&self) -> &[u8; PUBKEY_LEN] {
        &self.identity_public_key
    }
    pub fn recovery_public_key(&self) -> &[u8; PUBKEY_LEN] {
        &self.recovery_public_key
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.recovery_public_key).into()
    }

    fn validate_fields(&self) -> Result<(), ServerIdentityError> {
        if self.server_id == [0; 16]
            || self.generation == 0
            || parse_public_key(&self.identity_public_key).is_err()
            || parse_public_key(&self.recovery_public_key).is_err()
            || !(MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&self.signature_der.len())
        {
            return Err(ServerIdentityError::InvalidIdentity);
        }
        Ok(())
    }
    fn verify_recovery_signature(
        &self,
        trusted_key: &[u8; PUBKEY_LEN],
    ) -> Result<(), ServerIdentityError> {
        if &self.recovery_public_key != trusted_key {
            return Err(ServerIdentityError::InvalidRecoverySignature);
        }
        let key = parse_public_key(trusted_key)
            .map_err(|_| ServerIdentityError::InvalidRecoverySignature)?;
        let signature = Signature::from_der(&self.signature_der)
            .map_err(|_| ServerIdentityError::InvalidRecoverySignature)?;
        key.verify(
            &signed_payload(
                &self.server_id,
                self.generation,
                &self.identity_public_key,
                &self.recovery_public_key,
            ),
            &signature,
        )
        .map_err(|_| ServerIdentityError::InvalidRecoverySignature)
    }
}

impl ServerIdentityPin {
    pub fn encode(&self) -> Result<[u8; 94], ServerIdentityError> {
        if self.server_id == [0; 16]
            || self.generation == 0
            || parse_public_key(&self.recovery_public_key).is_err()
        {
            return Err(ServerIdentityError::InvalidIdentity);
        }
        let mut bytes = [0u8; 94];
        bytes[..4].copy_from_slice(b"SRIP");
        bytes[4] = VERSION;
        bytes[5..21].copy_from_slice(&self.server_id);
        bytes[21..29].copy_from_slice(&self.generation.to_be_bytes());
        bytes[29..].copy_from_slice(&self.recovery_public_key);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, ServerIdentityError> {
        if bytes.len() != 94 || &bytes[..4] != b"SRIP" || bytes[4] != VERSION {
            return Err(ServerIdentityError::InvalidEncoding);
        }
        let mut server_id = [0u8; 16];
        server_id.copy_from_slice(&bytes[5..21]);
        let mut generation_bytes = [0u8; 8];
        generation_bytes.copy_from_slice(&bytes[21..29]);
        let mut recovery_public_key = [0u8; PUBKEY_LEN];
        recovery_public_key.copy_from_slice(&bytes[29..94]);
        let pin = Self {
            server_id,
            generation: u64::from_be_bytes(generation_bytes),
            recovery_public_key,
        };
        if pin.server_id == [0; 16]
            || pin.generation == 0
            || parse_public_key(&pin.recovery_public_key).is_err()
        {
            return Err(ServerIdentityError::InvalidIdentity);
        }
        Ok(pin)
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.recovery_public_key).into()
    }
    pub fn server_id(&self) -> &[u8; 16] {
        &self.server_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn recovery_public_key(&self) -> &[u8; PUBKEY_LEN] {
        &self.recovery_public_key
    }
}

fn signed_payload(
    server_id: &[u8; 16],
    generation: u64,
    identity: &[u8; PUBKEY_LEN],
    recovery: &[u8; PUBKEY_LEN],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(DOMAIN.len() + 16 + 8 + PUBKEY_LEN * 2);
    output.extend_from_slice(DOMAIN);
    output.extend_from_slice(server_id);
    output.extend_from_slice(&generation.to_be_bytes());
    output.extend_from_slice(identity);
    output.extend_from_slice(recovery);
    output
}
fn parse_public_key(bytes: &[u8; PUBKEY_LEN]) -> Result<VerifyingKey, p256::ecdsa::Error> {
    if bytes[0] != 4 {
        return Err(p256::ecdsa::Error::new());
    }
    VerifyingKey::from_sec1_bytes(bytes)
}
fn take_array<const N: usize>(
    wire: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], ServerIdentityError> {
    let end = cursor
        .checked_add(N)
        .ok_or(ServerIdentityError::InvalidEncoding)?;
    let value = wire
        .get(*cursor..end)
        .ok_or(ServerIdentityError::InvalidEncoding)?;
    *cursor = end;
    value
        .try_into()
        .map_err(|_| ServerIdentityError::InvalidEncoding)
}

/// Authenticate a certificate after the caller has validated HTTPS, and write its 94-byte pin.
/// Returns 1 on success and 0 on any invalid input. The caller MUST have established
/// platform-validated HTTPS before calling this first-contact bootstrap operation.
/// # Safety
/// Non-null input/output pointers must reference the declared readable/writable ranges.
#[no_mangle]
pub unsafe extern "C" fn serein_server_identity_bootstrap(
    certificate: *const u8,
    certificate_len: usize,
    pin_out: *mut u8,
    pin_out_len: usize,
) -> u8 {
    if certificate.is_null()
        || pin_out.is_null()
        || certificate_len > SERVER_IDENTITY_CERTIFICATE_MAX_BYTES
        || pin_out_len != 94
    {
        return 0;
    }
    let wire = unsafe { core::slice::from_raw_parts(certificate, certificate_len) };
    let Ok(certificate) = ServerIdentityCertificate::decode(wire) else {
        return 0;
    };
    let Ok(pin) = certificate.pin_after_authenticated_bootstrap() else {
        return 0;
    };
    let Ok(encoded) = pin.encode() else {
        return 0;
    };
    unsafe { core::slice::from_raw_parts_mut(pin_out, pin_out_len) }.copy_from_slice(&encoded);
    1
}

/// Validate a monotonic recovery-authorized certificate update and replace the pin only on success.
/// # Safety
/// Non-null input/output pointers must reference the declared readable/writable ranges.
#[no_mangle]
pub unsafe extern "C" fn serein_server_identity_update(
    certificate: *const u8,
    certificate_len: usize,
    pin: *mut u8,
    pin_len: usize,
) -> u8 {
    if certificate.is_null()
        || pin.is_null()
        || certificate_len > SERVER_IDENTITY_CERTIFICATE_MAX_BYTES
        || pin_len != 94
    {
        return 0;
    }
    let wire = unsafe { core::slice::from_raw_parts(certificate, certificate_len) };
    let current = unsafe { core::slice::from_raw_parts(pin, pin_len) };
    let Ok(certificate) = ServerIdentityCertificate::decode(wire) else {
        return 0;
    };
    let Ok(mut current_pin) = ServerIdentityPin::decode(current) else {
        return 0;
    };
    if certificate.verify_update(&mut current_pin).is_err() {
        return 0;
    }
    let Ok(updated) = current_pin.encode() else {
        return 0;
    };
    unsafe { core::slice::from_raw_parts_mut(pin, pin_len) }.copy_from_slice(&updated);
    1
}

/// Verify a server's proof-of-possession signature over a fresh client challenge.
/// This does not establish initial trust; verify the certificate/pin and HTTPS separately.
/// # Safety
/// Non-null input pointers must reference the declared readable ranges.
#[no_mangle]
pub unsafe extern "C" fn serein_server_identity_verify_proof(
    certificate: *const u8,
    certificate_len: usize,
    challenge: *const u8,
    challenge_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> u8 {
    if certificate.is_null()
        || challenge.is_null()
        || signature.is_null()
        || certificate_len > SERVER_IDENTITY_CERTIFICATE_MAX_BYTES
        || !(16..=64).contains(&challenge_len)
        || !(MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&signature_len)
    {
        return 0;
    }
    let wire = unsafe { core::slice::from_raw_parts(certificate, certificate_len) };
    let challenge = unsafe { core::slice::from_raw_parts(challenge, challenge_len) };
    let signature = unsafe { core::slice::from_raw_parts(signature, signature_len) };
    let Ok(certificate) = ServerIdentityCertificate::decode(wire) else {
        return 0;
    };
    u8::from(
        certificate
            .verify_server_proof(challenge, signature)
            .is_ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
    }
    fn public(key: &SigningKey) -> [u8; PUBKEY_LEN] {
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    #[test]
    fn server_identity_c_abi_bootstrap_update_and_proof_are_fail_closed() {
        let recovery = key(21);
        let identity = key(22);
        let certificate =
            ServerIdentityCertificate::issue([8; 16], 1, public(&identity), &recovery).unwrap();
        let first = certificate.encode().unwrap();
        let mut pin = [0u8; 94];
        assert_eq!(
            unsafe {
                serein_server_identity_bootstrap(
                    first.as_ptr(),
                    first.len(),
                    pin.as_mut_ptr(),
                    pin.len(),
                )
            },
            1
        );
        assert_eq!(ServerIdentityPin::decode(&pin).unwrap().generation(), 1);

        let challenge = [0x44; 32];
        let signature: Signature = identity.sign(
            &certificate
                .signing_bytes_for_server_proof(&challenge)
                .unwrap(),
        );
        let signature = signature.to_der();
        assert_eq!(
            unsafe {
                serein_server_identity_verify_proof(
                    first.as_ptr(),
                    first.len(),
                    challenge.as_ptr(),
                    challenge.len(),
                    signature.as_bytes().as_ptr(),
                    signature.as_bytes().len(),
                )
            },
            1
        );
        let mut bad_challenge = challenge;
        bad_challenge[0] ^= 1;
        assert_eq!(
            unsafe {
                serein_server_identity_verify_proof(
                    first.as_ptr(),
                    first.len(),
                    bad_challenge.as_ptr(),
                    bad_challenge.len(),
                    signature.as_bytes().as_ptr(),
                    signature.as_bytes().len(),
                )
            },
            0
        );

        let second = ServerIdentityCertificate::issue([8; 16], 2, public(&identity), &recovery)
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            unsafe {
                serein_server_identity_update(
                    second.as_ptr(),
                    second.len(),
                    pin.as_mut_ptr(),
                    pin.len(),
                )
            },
            1
        );
        assert_eq!(ServerIdentityPin::decode(&pin).unwrap().generation(), 2);
        let before_bad_update = pin;
        assert_eq!(
            unsafe {
                serein_server_identity_update(
                    first.as_ptr(),
                    first.len(),
                    pin.as_mut_ptr(),
                    pin.len(),
                )
            },
            0
        );
        assert_eq!(pin, before_bad_update);
        assert_eq!(
            unsafe {
                serein_server_identity_bootstrap(first.as_ptr(), first.len(), pin.as_mut_ptr(), 93)
            },
            0
        );
    }

    #[test]
    fn server_identity_pins_after_authenticated_bootstrap_and_accepts_monotonic_updates() {
        let recovery = key(3);
        let identity = key(5);
        let certificate =
            ServerIdentityCertificate::issue([7; 16], 1, public(&identity), &recovery).unwrap();
        let wire = certificate.encode().unwrap();
        let decoded = ServerIdentityCertificate::decode(&wire).unwrap();
        let mut pin = decoded.pin_after_authenticated_bootstrap().unwrap();
        assert_eq!(pin.generation(), 1);
        assert_eq!(
            ServerIdentityPin::decode(&pin.encode().unwrap()).unwrap(),
            pin
        );
        let mut challenge = [0x91; 32];
        challenge[0] ^= 0x22;
        let proof: Signature =
            identity.sign(&decoded.signing_bytes_for_server_proof(&challenge).unwrap());
        assert_eq!(
            decoded.verify_server_proof(&challenge, proof.to_der().as_bytes()),
            Ok(())
        );
        challenge[0] ^= 0x01;
        assert_eq!(
            decoded.verify_server_proof(&challenge, proof.to_der().as_bytes()),
            Err(ServerIdentityError::InvalidServerProof)
        );

        let next =
            ServerIdentityCertificate::issue([7; 16], 2, public(&identity), &recovery).unwrap();
        assert_eq!(
            ServerIdentityCertificate::decode(&next.encode().unwrap())
                .unwrap()
                .verify_update(&mut pin),
            Ok(())
        );
        assert_eq!(pin.generation(), 2);
        assert_eq!(next.verify_update(&mut pin), Ok(()));
    }

    #[test]
    fn server_identity_rejects_wrong_recovery_key_rollback_wrong_server_and_malformed_wire() {
        let recovery = key(9);
        let wrong_recovery = key(10);
        let identity = key(11);
        let first =
            ServerIdentityCertificate::issue([1; 16], 5, public(&identity), &recovery).unwrap();
        let mut pin = first.pin_after_authenticated_bootstrap().unwrap();
        let wrong_key_cert =
            ServerIdentityCertificate::issue([1; 16], 6, public(&identity), &wrong_recovery)
                .unwrap();
        assert_eq!(
            wrong_key_cert.verify_update(&mut pin),
            Err(ServerIdentityError::InvalidRecoverySignature)
        );
        let rollback =
            ServerIdentityCertificate::issue([1; 16], 4, public(&identity), &recovery).unwrap();
        assert_eq!(
            rollback.verify_update(&mut pin),
            Err(ServerIdentityError::Rollback)
        );
        let other_server =
            ServerIdentityCertificate::issue([2; 16], 6, public(&identity), &recovery).unwrap();
        assert_eq!(
            other_server.verify_update(&mut pin),
            Err(ServerIdentityError::WrongServer)
        );
        assert_eq!(
            ServerIdentityCertificate::decode(&[0; 400]),
            Err(ServerIdentityError::InvalidEncoding)
        );
        let mut changed = first.encode().unwrap();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            ServerIdentityCertificate::decode(&changed)
                .unwrap()
                .pin_after_authenticated_bootstrap(),
            Err(ServerIdentityError::InvalidRecoverySignature)
        );
    }
}
