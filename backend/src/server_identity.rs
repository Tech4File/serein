//! Server-side loading and challenge signing for the stable Serein identity.
//! Private identity keys are local server deployment data, never API responses.

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serein_core::server_identity::{
    ServerIdentityCertificate, ServerIdentityError, WebTransportBinding,
};
use std::{fs, path::Path};
use zeroize::Zeroizing;

pub struct ServerIdentity {
    certificate: ServerIdentityCertificate,
    certificate_wire: Vec<u8>,
    signing_key: SigningKey,
}

impl ServerIdentity {
    pub fn load(directory: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let certificate_wire = fs::read(directory.join("identity.cert"))?;
        let key_bytes = Zeroizing::new(fs::read(directory.join("identity-private.key"))?);
        let secret = Zeroizing::new(<[u8; 32]>::try_from(key_bytes.as_slice()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "server identity key must be exactly 32 bytes",
            )
        })?);
        let signing_key = SigningKey::from_bytes((&*secret).into())?;
        let certificate = ServerIdentityCertificate::decode(&certificate_wire)?;
        certificate.pin_after_authenticated_bootstrap()?;
        let public = signing_key.verifying_key().to_encoded_point(false);
        if public.as_bytes() != certificate.identity_public_key() {
            return Err("server identity private key does not match its certificate".into());
        }
        Ok(Self {
            certificate,
            certificate_wire,
            signing_key,
        })
    }

    pub fn wire(&self) -> &[u8] {
        &self.certificate_wire
    }
    pub fn server_id(&self) -> &[u8; 16] {
        self.certificate.server_id()
    }
    pub fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, ServerIdentityError> {
        let bytes = self.certificate.signing_bytes_for_server_proof(challenge)?;
        let signature: Signature = self.signing_key.sign(&bytes);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    /// Sign the exact browser call endpoint with the pinned identity key. The
    /// statement is validated first, so the server never signs a malformed or
    /// over-long binding.
    pub fn sign_webtransport_binding(
        &self,
        binding: &WebTransportBinding,
        challenge: &[u8],
        now_unix_seconds: u64,
    ) -> Result<Vec<u8>, ServerIdentityError> {
        binding.validate(now_unix_seconds)?;
        let bytes = binding.signing_bytes(
            self.certificate.server_id(),
            self.certificate.generation(),
            challenge,
        )?;
        let signature: Signature = self.signing_key.sign(&bytes);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use rand_core::OsRng;
    use serein_core::server_identity::{
        ServerIdentityCertificate, ServerIdentityError, WebTransportBinding,
    };
    use std::os::unix::fs::PermissionsExt;
    use uuid::Uuid;

    #[test]
    fn loads_provisioned_server_identity_only_when_key_matches_certificate() {
        let directory = std::env::temp_dir().join(format!("serein-server-id-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let identity_key = SigningKey::random(&mut OsRng);
        let recovery_key = SigningKey::random(&mut OsRng);
        let public: [u8; 65] = identity_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let certificate =
            ServerIdentityCertificate::issue(*Uuid::new_v4().as_bytes(), 1, public, &recovery_key)
                .unwrap();
        fs::write(
            directory.join("identity.cert"),
            certificate.encode().unwrap(),
        )
        .unwrap();
        fs::write(
            directory.join("identity-private.key"),
            identity_key.to_bytes().as_slice(),
        )
        .unwrap();
        let loaded = ServerIdentity::load(&directory).unwrap();
        let challenge = [0x53; 32];
        let signature = loaded.sign_challenge(&challenge).unwrap();
        assert_eq!(
            certificate.verify_server_proof(&challenge, &signature),
            Ok(())
        );
        fs::write(directory.join("identity-private.key"), [0x91; 32]).unwrap();
        assert!(ServerIdentity::load(&directory).is_err());
        let binding = WebTransportBinding {
            origin: "https://chat.example".into(),
            authority: "chat.example:4443".into(),
            path: "/serein/webtransport/v1".into(),
            protocol: "moqt-22".into(),
            certificate_sha256: [7; 32],
            not_before: 1_000,
            not_after: 1_300,
        };
        let wt_challenge = [0x61; 32];
        let wt_signature = loaded
            .sign_webtransport_binding(&binding, &wt_challenge, 1_100)
            .unwrap();
        assert_eq!(
            certificate.verify_webtransport_binding(&binding, &wt_challenge, 1_100, &wt_signature),
            Ok(())
        );
        let moved = WebTransportBinding {
            authority: "evil.example:4443".into(),
            ..binding.clone()
        };
        assert!(certificate
            .verify_webtransport_binding(&moved, &wt_challenge, 1_100, &wt_signature)
            .is_err());
        assert!(certificate
            .verify_webtransport_binding(&binding, &wt_challenge, 1_300, &wt_signature)
            .is_err());
        fs::remove_dir_all(directory).unwrap();

        assert_eq!(
            ServerIdentityCertificate::decode(&[0; 10]),
            Err(ServerIdentityError::InvalidEncoding)
        );
    }
}
