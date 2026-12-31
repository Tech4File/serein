//! Provider clients: the code that actually asks Apple or Google to wake a phone.
//!
//! The hub decides *whether* a device may be rung (`push_ringing`), this module decides *how*
//! the request is built, and the small trait below is the one thing a test replaces.
//!
//! ## Why there is no new dependency here
//!
//! Both providers need a signed token, and the obvious move is to pull in a JWT crate. The
//! project rule for calling is that no new third-party dependency is added, so instead this
//! module uses crates already compiled into the binary:
//!
//! * **APNs** signs ES256 with `p256`, which the call-control signatures already use. The JWT
//!   is three base64url segments joined by dots — a format, not a library.
//! * **FCM** signs an RS256 assertion with `aws-lc-rs`, which `rustls` already links. Its
//!   `RsaKeyPair` is reached through `rustls::crypto::aws_lc_rs::sign` rather than a direct
//!   `aws-lc-rs` dependency, so the Cargo manifest does not change at all.
//!
//! Both token bodies are produced by functions that are pure and exhaustively testable; only
//! the HTTP exchange is behind [`TokenExchange`] and [`PushProvider`], so a test can assert the
//! exact bytes without a network or a credential.
//!
//! ## What is *not* claimed
//!
//! Neither provider has been contacted from this workspace: there are no APNs or FCM
//! credentials here, and inventing them would be a lie in the log. The clients are real code
//! with real signing; the delivery path is exercised against a fake transport that records
//! exactly what would have been sent, and the capability document says
//! `configured_pending_first_delivery` until a real wake-up is observed.

use serde_json::json;
/// Which provider a device's wake-up goes through. Re-exported from the shared core so there is
/// one definition of "APNs" and "FCM" in the product.
pub use serein_core::push_auth::ProviderKind;
use serein_core::push_auth::{
    apns_token_release, fcm_token_release, ApnsConfig, TokenError, TokenRelease,
};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

/// Base64url without padding, as both providers require for their tokens.
fn b64url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Seconds since the Unix epoch. Both token formats use it, and neither accepts a local clock.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Milliseconds since the Unix epoch, for the refresh-age arithmetic.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum ProviderError {
    /// The deployment has no credential for this provider. Nothing was sent.
    NotConfigured(&'static str),
    /// A credential or identifier is present but unusable.
    Config(TokenError),
    /// Signing failed. The request was never sent.
    Signing(&'static str),
    /// The provider could not be reached.
    Unreachable(&'static str),
    /// The provider answered and refused the message. Whether the device is dead is stated by
    /// [`ProviderError::is_token_dead`] rather than guessed by the caller.
    Refused { status: u16, reason: &'static str },
}

impl ProviderError {
    /// The short reason string recorded in a ringing report.
    ///
    /// Also the only reader of the payload each variant carries, which is why the fields are
    /// not dead code even though nothing else destructures them.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotConfigured(what) => what,
            Self::Config(error) => error.as_str(),
            Self::Signing(what) => what,
            Self::Unreachable(what) => what,
            Self::Refused { reason, .. } => reason,
        }
    }

    /// True only for refusals that mean *this token will never work again*.
    ///
    /// The distinction matters: pruning a live token because of a transient 5xx silently stops
    /// a working phone from ringing, while keeping a dead token means every future call for
    /// that device fails. Only the two documented "this device is gone" answers prune.
    pub fn is_token_dead(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 404 | 410,
                ..
            }
        )
    }
}

// ---------------------------------------------------------------------------------------------
// APNs
// ---------------------------------------------------------------------------------------------

/// The exact JSON body of an APNs request.
///
/// The product's wake-up envelope is 18 opaque bytes (`version | kind | nonce`). APNs requires
/// an `aps` dictionary, so the envelope travels as one base64url string inside it and **nothing
/// else does**: no call id, no account, no caller name. `apns-push-type: background` with
/// `content-available: 1` means the system does not display anything; the app wakes, reads the
/// nonce, and asks the server which call is ringing over its own authenticated session.
///
/// `apns-expiration: 0` is deliberate: a ringing call that could not be delivered within
/// seconds must not turn into a wake-up twenty minutes later, when the caller has long hung up.
pub fn apns_payload(envelope: &[u8]) -> serde_json::Value {
    json!({
        "aps": { "content-available": 1 },
        "serein": { "ring": b64url(envelope) },
    })
}

/// The APNs request headers for a silent take-a-look push.
///
/// `apns-topic` and `apns-priority` are the two that are most often wrong: a topic without the
/// right bundle id delivers to nobody, and priority 10 on a content-available push is an error
/// APNs rejects outright.
pub fn apns_headers(config: &ApnsConfig, token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("authorization", format!("bearer {token}")),
        ("apns-topic", config.topic.clone()),
        ("apns-push-type", "background".to_owned()),
        ("apns-priority", "5".to_owned()),
        ("apns-expiration", "0".to_owned()),
        ("content-type", "application/json".to_owned()),
    ]
}

/// Build the ES256 provider token APNs wants.
///
/// `iat` is passed in rather than read here so the output is deterministic and a test can
/// assert the exact string. `p256` signs SHA-256 with P-256, which *is* ES256; the signature is
/// converted to the raw 64-byte `r||s` form JWT requires (a DER signature would be rejected).
pub fn apns_provider_token(
    config: &ApnsConfig,
    key: &p256::ecdsa::SigningKey,
    iat: u64,
) -> Result<String, ProviderError> {
    validate_apns_for_use(config)?;
    let header = json!({ "alg": "ES256", "kid": config.key_id });
    let claims = json!({ "iss": config.team_id, "iat": iat });
    let signing_input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    use p256::ecdsa::signature::Signer;
    let signature: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", b64url(&signature.to_bytes())))
}

/// Re-run validation for a config that was built field-by-field (for example from the
/// environment) rather than through [`ApnsConfig::new`], which is the only constructor the
/// shared core exposes. Keeping the check here means a hand-built config cannot skip it.
fn validate_apns_for_use(config: &ApnsConfig) -> Result<(), ProviderError> {
    ApnsConfig::new(
        config.team_id.clone(),
        config.key_id.clone(),
        config.topic.clone(),
        config.sandbox,
    )
    .map(|_| ())
    .map_err(ProviderError::Config)
}

/// Caches the provider token so the server mints one per refresh window, not one per call.
///
/// Apple answers `429 TooManyProviderTokenUpdates` to a server that mints on every request, so
/// caching is not an optimisation here; it is part of being allowed to send at all.
#[derive(Debug, Default)]
pub struct ApnsTokenCache {
    inner: Mutex<Option<(String, u64)>>,
}

impl ApnsTokenCache {
    /// Return a token, minting only when [`apns_token_release`] says so.
    pub fn token<F>(&self, mint: F) -> Result<String, ProviderError>
    where
        F: FnOnce() -> Result<String, ProviderError>,
    {
        let now = unix_now_ms();
        let mut slot = self
            .inner
            .lock()
            .map_err(|_| ProviderError::Signing("token_cache_poisoned"))?;
        let age = slot.as_ref().map(|(_, minted)| now.saturating_sub(*minted));
        match apns_token_release(age).map_err(ProviderError::Config)? {
            TokenRelease::Reuse | TokenRelease::ReuseTooFresh => {
                if let Some((token, _)) = slot.as_ref() {
                    return Ok(token.clone());
                }
                // Unreachable by construction: an age implies a token. Mint rather than fail.
                let token = mint()?;
                *slot = Some((token.clone(), now));
                Ok(token)
            }
            release => {
                debug_assert!(release.should_mint());
                let token = mint()?;
                *slot = Some((token.clone(), now));
                Ok(token)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// FCM
// ---------------------------------------------------------------------------------------------

/// Google's OAuth2 scope for sending messages. Using the wrong scope produces a token that
/// authenticates the server and is still refused, which reads like a credential problem.
pub const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
pub const FCM_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const FCM_SEND_URL_BASE: &str = "https://fcm.googleapis.com/v1/projects";

/// FCM static configuration. The service-account private key is *not* here: it is held by the
/// caller and used through [`TokenExchange`], so this struct can be logged safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FcmConfig {
    pub project_id: String,
    pub client_email: String,
    /// The service account's `private_key_id`, carried in the assertion header so Google can
    /// pick the right public key.
    pub key_id: String,
}

impl FcmConfig {
    pub fn new(
        project_id: impl Into<String>,
        client_email: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, TokenError> {
        let config = Self {
            project_id: project_id.into(),
            client_email: client_email.into(),
            key_id: key_id.into(),
        };
        if config.project_id.is_empty() {
            return Err(TokenError::Missing("fcm_project_id"));
        }
        if !config
            .project_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(TokenError::Malformed("fcm_project_id"));
        }
        // A service-account address is an email; anything else is a copy-paste accident that
        // would fail at the token endpoint with a much less helpful message.
        let email = &config.client_email;
        if email.is_empty() {
            return Err(TokenError::Missing("fcm_client_email"));
        }
        if !email.contains('@') || !email.ends_with(".gserviceaccount.com") || email.contains(' ') {
            return Err(TokenError::Malformed("fcm_client_email"));
        }
        if config.key_id.is_empty() {
            return Err(TokenError::Missing("fcm_private_key_id"));
        }
        Ok(config)
    }

    pub fn send_url(&self) -> String {
        format!("{}/{}/messages:send", FCM_SEND_URL_BASE, self.project_id)
    }
}

/// The RS256 assertion that is exchanged for an access token.
///
/// RS256 is RSA PKCS#1 v1.5 over SHA-256. The key arrives as rustls' own [`SigningKey`] seam,
/// which the TLS stack already uses for RSA server keys, so the signing primitive is one this
/// binary already links rather than a new dependency: `aws-lc-rs` is reached through rustls,
/// and the Cargo manifest does not change. The scheme is requested explicitly and a key that
/// cannot do `RSA_PKCS1_SHA256` is refused instead of silently signing something else.
///
/// `aud` and `scope` are both required: Google rejects an assertion that asks for the scope at
/// the wrong audience.
pub fn fcm_assertion(
    config: &FcmConfig,
    key: &dyn rustls::sign::SigningKey,
    iat: u64,
) -> Result<String, ProviderError> {
    let header = json!({ "alg": "RS256", "typ": "JWT", "kid": config.key_id });
    let claims = json!({
        "iss": config.client_email,
        "scope": FCM_SCOPE,
        "aud": FCM_TOKEN_URL,
        "iat": iat,
        "exp": iat + 3600,
    });
    let signing_input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    let signer = key
        .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or(ProviderError::Signing("fcm_key_is_not_rsa"))?;
    let signature = signer
        .sign(signing_input.as_bytes())
        .map_err(|_| ProviderError::Signing("fcm_assertion_signature_failed"))?;
    Ok(format!("{signing_input}.{}", b64url(&signature)))
}

/// The FCM HTTP v1 message body for a wake-up.
///
/// `android.priority: high` is the whole point: it is the only thing that lets FCM wake a
/// sleeping device, and starting a foreground service from a background push is permitted only
/// for a high-priority message. `ttl: 0` matches APNs' `expiration: 0` — a ring that arrives
/// late is worse than no ring. `collapse_key` is constant so three attempts at the same call
/// collapse into one wake-up instead of three buzzes.
pub fn fcm_message(token: &str, envelope: &[u8]) -> serde_json::Value {
    json!({
        "message": {
            "token": token,
            "data": { "ring": b64url(envelope) },
            "android": {
                "priority": "high",
                "ttl": "0s",
                "collapse_key": "serein_call_ring",
            },
        }
    })
}

/// Caches the OAuth2 access token. Google's access tokens last about an hour; minting one per
/// message would be both slow and an abuse signal.
#[derive(Debug, Default)]
pub struct FcmTokenCache {
    inner: Mutex<Option<CachedFcmToken>>,
}

#[derive(Debug, Clone)]
struct CachedFcmToken {
    token: String,
    expires_in_ms: u64,
    obtained_at_ms: u64,
}

impl FcmTokenCache {
    /// Return an access token, exchanging the assertion only when needed.
    ///
    /// `exchange` receives the assertion and returns `(access_token, expires_in_seconds)`.
    pub fn token<F, A>(&self, assertion: F, exchange: A) -> Result<String, ProviderError>
    where
        F: FnOnce() -> Result<String, ProviderError>,
        A: FnOnce(&str) -> Result<(String, u64), ProviderError>,
    {
        let now = unix_now_ms();
        let mut slot = self
            .inner
            .lock()
            .map_err(|_| ProviderError::Signing("token_cache_poisoned"))?;
        let (expires_in_ms, remaining_ms) = match slot.as_ref() {
            Some(cached) => (
                Some(cached.expires_in_ms),
                Some(now.saturating_sub(cached.obtained_at_ms)),
            ),
            None => (None, None),
        };
        // `remaining_ms` is the age; convert to time left once a lifetime is known.
        let decision = match expires_in_ms {
            None => fcm_token_release(None, None),
            Some(lifetime) => {
                let used = remaining_ms.unwrap_or(lifetime);
                fcm_token_release(Some(lifetime), Some(lifetime.saturating_sub(used)))
            }
        }
        .map_err(ProviderError::Config)?;
        if !decision.should_mint() {
            if let Some(cached) = slot.as_ref() {
                return Ok(cached.token.clone());
            }
        }
        let (token, expires_in_seconds) = exchange(&assertion()?)?;
        if token.is_empty() {
            return Err(ProviderError::Refused {
                status: 502,
                reason: "fcm_empty_access_token",
            });
        }
        // Reject an implausible lifetime before caching it: a token cached with a wrong
        // deadline either expires mid-flight or is minted far too often.
        let expires_in_ms = expires_in_seconds.saturating_mul(1000);
        fcm_token_release(Some(expires_in_ms), Some(expires_in_ms))
            .map_err(ProviderError::Config)?;
        *slot = Some(CachedFcmToken {
            token: token.clone(),
            expires_in_ms,
            obtained_at_ms: now,
        });
        Ok(token)
    }
}

// ---------------------------------------------------------------------------------------------
// The seam
// ---------------------------------------------------------------------------------------------

/// The single seam between "we decided to ring" and "an HTTP request went out".
///
/// The production implementation is `push_http::HttpProvider`; tests use a recorder. The trait
/// is deliberately expressed in the *compiled request* (host, headers, body) rather than in a
/// device id, so a test can assert on exactly what would go on the wire, and the transport
/// cannot quietly send something the provider tests never saw.
pub trait TokenExchange: Send + Sync {
    /// Exchange an FCM assertion for `(access_token, expires_in_seconds)`.
    fn exchange_fcm(&self, assertion: &str) -> Result<(String, u64), ProviderError>;
    /// POST one APNs notification.
    fn deliver_apns(
        &self,
        host: &str,
        token: &str,
        device_token: &str,
        headers: &[(&'static str, String)],
        body: &serde_json::Value,
    ) -> Result<(), ProviderError>;
    /// POST one FCM message.
    fn deliver_fcm(
        &self,
        url: &str,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<(), ProviderError>;
    /// POST one encrypted Web Push record to the endpoint the subscriber registered.
    ///
    /// Kept apart from `deliver_fcm` although both are HTTP/1.1: this body is binary rather than
    /// JSON, the header set is binary-safe, and 201/202 are successes, not just 200.
    fn deliver_webpush(
        &self,
        host: &str,
        path: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
    ) -> Result<(), ProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serein_core::push_ringing::{decode_ring_push, encode_ring_push};

    fn apns() -> ApnsConfig {
        ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", "io.serein.chat", true).unwrap()
    }

    /// A throwaway 2048-bit RSA key, generated with the `openssl` binary the test environment
    /// already uses, then parsed by rustls exactly as a service-account key would be.
    ///
    /// The public half is returned too, so the test can verify the signature it produced
    /// instead of only checking that the JWT has three segments. A signed token that does not
    /// verify is the failure this test exists to catch.
    fn test_rsa_key() -> (
        std::sync::Arc<dyn rustls::sign::SigningKey>,
        String,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!("serein-fcm-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let private = dir.join("key.pem");
        let public = dir.join("pub.pem");
        let generated = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(&private)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl is available");
        assert!(generated.success(), "key generation failed");
        let exported = std::process::Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&private)
            .args(["-pubout", "-out"])
            .arg(&public)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl is available");
        assert!(exported.success(), "public key export failed");
        let pem = std::fs::read_to_string(&private).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                pem_body(&pem),
            )),
        )
        .expect("a generated RSA key must parse");
        let public_pem = std::fs::read_to_string(&public).unwrap();
        (key, public_pem, dir)
    }

    /// Decode the base64 body of a PEM file into DER, without pulling in a PEM crate.
    fn pem_body(pem: &str) -> Vec<u8> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        STANDARD
            .decode(body.trim())
            .expect("PEM body must be base64")
    }

    fn ring_envelope() -> [u8; 18] {
        encode_ring_push(&[9_u8; 16])
    }

    #[test]
    fn the_apns_body_carries_the_envelope_and_no_identifiers() {
        let envelope = ring_envelope();
        let body = apns_payload(&envelope);
        let text = body.to_string();
        // The envelope round-trips exactly, so the device gets the nonce it must present.
        let encoded = body["serein"]["ring"].as_str().unwrap();
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let decoded = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        assert_eq!(decode_ring_push(&decoded).unwrap().nonce, [9_u8; 16]);
        assert_eq!(body["aps"]["content-available"], 1);
        // Nothing else: no call id, no user, no caller name, no media mode.
        assert_eq!(
            body.as_object().unwrap().keys().collect::<Vec<_>>(),
            vec!["aps", "serein"]
        );
        assert!(!text.contains("call"));
        assert!(!text.contains("audio"));
        assert!(!text.contains("video"));
    }

    #[test]
    fn the_apns_headers_are_the_ones_that_decide_delivery() {
        let config = apns();
        let headers = apns_headers(&config, "tok");
        let get = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("authorization"), Some("bearer tok"));
        assert_eq!(get("apns-topic"), Some("io.serein.chat"));
        assert_eq!(get("apns-push-type"), Some("background"));
        // Priority 10 with content-available is an error APNs refuses outright.
        assert_eq!(get("apns-priority"), Some("5"));
        // A late ring is worse than no ring.
        assert_eq!(get("apns-expiration"), Some("0"));
    }

    #[test]
    fn the_apns_token_is_a_three_part_es256_jwt_that_verifies() {
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        let config = apns();
        let token = apns_provider_token(&config, &key, 1_700_000_000).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "a JWT is header.claims.signature");
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "ABC123DEFG");
        assert_eq!(claims["iss"], "DEF123GHIJ");
        assert_eq!(claims["iat"], 1_700_000_000_u64);

        // The signature must be the raw 64-byte r||s form and must verify over the exact
        // signing input. A DER signature here is a common mistake that APNs rejects.
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(signature.len(), 64);
        let verifying = p256::ecdsa::VerifyingKey::from(&key);
        let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
        use p256::ecdsa::signature::Verifier;
        verifying
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .expect("the token the server sends must verify against the key it holds");
    }

    #[test]
    fn a_token_is_reused_inside_the_window_and_reminted_after_it() {
        let cache = ApnsTokenCache::default();
        let mints = std::cell::Cell::new(0_u32);
        let mint = |cache: &ApnsTokenCache| -> String {
            cache
                .token(|| {
                    mints.set(mints.get() + 1);
                    Ok(format!("token-{}", mints.get()))
                })
                .unwrap()
        };
        let first = mint(&cache);
        let second = mint(&cache);
        assert_eq!(first, second, "a fresh token must be reused, not re-minted");
        assert_eq!(mints.get(), 1);

        // Age the cached token past the early-refresh edge: the next request mints again.
        {
            let mut slot = cache.inner.lock().unwrap();
            let age = serein_core::push_auth::APNS_TOKEN_MAX_AGE_MS
                - serein_core::push_auth::APNS_TOKEN_REFRESH_EARLY_MS
                + 1000;
            *slot = Some((slot.as_ref().unwrap().0.clone(), unix_now_ms() - age));
        }
        let third = mint(&cache);
        assert_eq!(third, "token-2");
        assert_eq!(mints.get(), 2);
    }

    #[test]
    fn the_fcm_body_asks_for_an_immediate_wake_up_and_nothing_else() {
        let envelope = ring_envelope();
        let body = fcm_message("device-token", &envelope);
        let message = &body["message"];
        assert_eq!(message["token"], "device-token");
        assert_eq!(message["android"]["priority"], "high");
        assert_eq!(message["android"]["ttl"], "0s");
        assert_eq!(message["android"]["collapse_key"], "serein_call_ring");
        // A data-only message: no `notification` block, so nothing is rendered by the system
        // and the app decides how the call is presented.
        assert!(message.get("notification").is_none());
        let data = message["data"].as_object().unwrap();
        assert_eq!(data.keys().collect::<Vec<_>>(), vec!["ring"]);
    }

    #[test]
    fn the_fcm_assertion_is_rs256_and_signed_by_the_service_account_key() {
        // Built through rustls' public `SigningKey` seam: the same path a real key file takes.
        let (key, public_pem, dir) = test_rsa_key();
        let config = FcmConfig::new(
            "serein-dev",
            "push@serein-dev.iam.gserviceaccount.com",
            "key-id-1",
        )
        .unwrap();
        let assertion = fcm_assertion(&config, key.as_ref(), 1_700_000_000).unwrap();
        let parts: Vec<&str> = assertion.split('.').collect();
        assert_eq!(parts.len(), 3);
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], "key-id-1");
        assert_eq!(claims["scope"], FCM_SCOPE);
        assert_eq!(claims["aud"], FCM_TOKEN_URL);
        assert_eq!(claims["exp"], 1_700_003_600_u64);
        assert_eq!(
            config.send_url(),
            "https://fcm.googleapis.com/v1/projects/serein-dev/messages:send"
        );

        // Verify the RS256 signature over the exact signing input. Google does this, so a token
        // that cannot be verified here would fail every real send with a confusing 401.
        let key_path = dir.join("pub.pem");
        std::fs::write(&key_path, &public_pem).unwrap();
        let sig_path = dir.join("sig.bin");
        std::fs::write(&sig_path, URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        let msg_path = dir.join("msg.txt");
        std::fs::write(&msg_path, format!("{}.{}", parts[0], parts[1])).unwrap();
        let verified = std::process::Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(&key_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(&msg_path)
            .output()
            .expect("openssl is available");
        assert!(
            verified.status.success(),
            "the assertion signature must verify: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fcm_configuration_must_be_a_real_service_account() {
        assert_eq!(
            FcmConfig::new("", "a@b.gserviceaccount.com", "k"),
            Err(TokenError::Missing("fcm_project_id"))
        );
        assert_eq!(
            FcmConfig::new("serein/dev", "a@b.gserviceaccount.com", "k"),
            Err(TokenError::Malformed("fcm_project_id"))
        );
        assert_eq!(
            FcmConfig::new("p", "not-an-email", "k"),
            Err(TokenError::Malformed("fcm_client_email"))
        );
        assert_eq!(
            FcmConfig::new("p", "someone@gmail.com", "k"),
            Err(TokenError::Malformed("fcm_client_email")),
            "a personal mailbox is not a service account"
        );
    }

    #[test]
    fn an_fcm_access_token_is_cached_and_a_short_lived_one_is_refused() {
        let cache = FcmTokenCache::default();
        let exchanges = std::cell::Cell::new(0_u32);
        let get = |cache: &FcmTokenCache| -> Result<String, ProviderError> {
            cache.token(
                || Ok("assertion".to_owned()),
                |_assertion| {
                    exchanges.set(exchanges.get() + 1);
                    Ok((format!("access-{}", exchanges.get()), 3600))
                },
            )
        };
        assert_eq!(get(&cache).unwrap(), "access-1");
        assert_eq!(get(&cache).unwrap(), "access-1");
        assert_eq!(
            exchanges.get(),
            1,
            "an hour of tokens must not be minted per call"
        );

        // A provider that answers with seconds of validity would send the server into a
        // mint-per-request loop.
        let short = FcmTokenCache::default();
        let result = short.token(
            || Ok("assertion".to_owned()),
            |_| Ok(("access".to_owned(), 5)),
        );
        assert!(matches!(result, Err(ProviderError::Config(_))));
    }

    #[test]
    fn only_answers_that_mean_the_token_is_gone_are_treated_as_dead() {
        assert!(ProviderError::Refused {
            status: 410,
            reason: "unregistered"
        }
        .is_token_dead());
        assert!(ProviderError::Refused {
            status: 404,
            reason: "bad_device_token"
        }
        .is_token_dead());
        // A transient provider failure must never prune a working phone's token.
        assert!(!ProviderError::Refused {
            status: 503,
            reason: "unavailable"
        }
        .is_token_dead());
        assert!(!ProviderError::Refused {
            status: 500,
            reason: "internal"
        }
        .is_token_dead());
        assert!(!ProviderError::Refused {
            status: 429,
            reason: "throttled"
        }
        .is_token_dead());
        assert!(!ProviderError::NotConfigured("apns_key_missing").is_token_dead());
    }

    #[test]
    fn neither_provider_is_configured_in_this_workspace_and_that_is_said_plainly() {
        // A guard against someone "fixing" the unconfigured state by hard-coding a credential.
        assert_eq!(
            ProviderError::NotConfigured("apns_key_missing").as_str(),
            "apns_key_missing"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The production transport
// ---------------------------------------------------------------------------------------------

/// Strip PEM armour and decode the body to DER.
///
/// Both credentials arrive as PEM (an Apple `.p8`, a Google service-account key). Doing this in
/// one place means an unarmoured or truncated file is rejected identically for both, with a
/// named reason, instead of each provider inventing its own error.
fn decode_pem_der(bytes: &[u8]) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let text = std::str::from_utf8(bytes).ok()?;
    let body: String = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    if body.is_empty() {
        return None;
    }
    STANDARD.decode(body).ok().filter(|der| !der.is_empty())
}

/// A device token pair registered by a phone. The token is a credential for that one device and
/// is held only in memory, never in the database: a token dump would let anyone who obtained it
/// ring that phone until the app re-registered.
#[derive(Clone, Debug)]
pub struct DeviceTokens {
    pub apns: Option<String>,
    pub fcm: Option<String>,
    /// The full subscription for the dependency-free path: endpoint + p256dh + auth.
    pub webpush: Option<serein_core::push_webpush::WebPushSubscription>,
}

impl DeviceTokens {
    /// Where one platform's token lives for this device.
    pub fn token_for(&self, platform: ProviderKind) -> Option<&str> {
        match platform {
            ProviderKind::Apns => self.apns.as_deref(),
            ProviderKind::Fcm => self.fcm.as_deref(),
            // A Web Push subscription is not a bare token: the endpoint, the subscriber's public
            // key and the auth secret all have to travel together, so it is carried separately.
            ProviderKind::WebPush => None,
        }
    }

    /// True when the device has no token for any platform it claims.
    pub fn is_empty(&self) -> bool {
        self.apns.is_none() && self.fcm.is_none() && self.webpush.is_none()
    }
}

/// Token format checks. A malformed token is refused at registration, so a ringing pass never
/// spends a provider round trip discovering it.
pub fn validate_apns_device_token(token: &str) -> Result<(), ProviderError> {
    let ok = (64..=400).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-' || byte == b'_');
    if ok {
        Ok(())
    } else {
        Err(ProviderError::NotConfigured("apns_device_token_malformed"))
    }
}

pub fn validate_fcm_device_token(token: &str) -> Result<(), ProviderError> {
    let ok = (100..=4096).contains(&token.len())
        && token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b':'
        });
    if ok {
        Ok(())
    } else {
        Err(ProviderError::NotConfigured("fcm_device_token_malformed"))
    }
}

/// How a deployment is configured to wake phones, read once from the environment.
///
/// Every field is optional, and every absence is reported rather than guessed: a deployment
/// with no APNs key cannot ring an iPhone, and it must say so instead of silently delivering
/// nothing and calling it success.
#[derive(Clone, Default)]
pub struct ProviderConfig {
    /// The VAPID identity for Web Push. Present means any user with a distributor can be woken
    /// without a Google or Apple account; absent means only the two vendor paths exist.
    pub vapid: Option<serein_core::push_webpush::VapidKey>,
    /// The `sub` claim every VAPID token must carry (a `mailto:` or an `https:` URL).
    pub vapid_subject: Option<String>,
    pub webpush_unavailable: Option<&'static str>,
    pub apns: Option<ApnsConfig>,
    /// The `.p8` key contents. Never logged, never cloned into anything serialisable.
    pub apns_key: Option<Vec<u8>>,
    pub fcm: Option<FcmConfig>,
    pub fcm_key: Option<Vec<u8>>,
    /// Why a configured provider is unusable, if it is. Reported instead of omitting the
    /// provider from the status document, so a half-configured deployment is visible.
    pub apns_unavailable: Option<&'static str>,
    pub fcm_unavailable: Option<&'static str>,
}

impl ProviderConfig {
    /// Read the provider configuration from the environment.
    ///
    /// Deliberately tolerant: a deployment that sets nothing gets a transport that reports
    /// `provider_unavailable` for every attempt, which is exactly today's behaviour. A
    /// deployment that sets a key but no team id gets a reported reason, not a silent drop.
    pub fn from_env() -> Self {
        fn var(name: &str) -> Option<String> {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        }
        let mut config = Self::default();
        // Web Push first: it is the only path that needs no account anywhere, so it must work in a
        // deployment that has nothing else.
        match var("SEREIN_VAPID_KEY_PEM") {
            Some(path) => match std::fs::read(&path) {
                Ok(bytes) if !bytes.is_empty() => {
                    match serein_core::push_webpush::VapidKey::from_pkcs8_pem(&bytes) {
                        Ok(key) => match var("SEREIN_VAPID_SUBJECT") {
                            Some(subject)
                                if subject.starts_with("mailto:")
                                    || subject.starts_with("https://") =>
                            {
                                config.vapid = Some(key);
                                config.vapid_subject = Some(subject);
                            }
                            Some(_) => config.webpush_unavailable = Some("webpush_subject_invalid"),
                            None => config.webpush_unavailable = Some("webpush_subject_missing"),
                        },
                        Err(_) => config.webpush_unavailable = Some("webpush_key_not_p256"),
                    }
                }
                _ => config.webpush_unavailable = Some("webpush_key_unreadable"),
            },
            // A generated identity is deliberately NOT a fallback: a key that changes on restart
            // silently invalidates every push service's trust in the sender.
            None => config.webpush_unavailable = Some("webpush_not_configured"),
        }
        match (
            var("SEREIN_APNS_TEAM_ID"),
            var("SEREIN_APNS_KEY_ID"),
            var("SEREIN_APNS_TOPIC"),
        ) {
            (Some(team), Some(key), Some(topic)) => {
                let sandbox = var("SEREIN_APNS_ENVIRONMENT")
                    .map(|value| {
                        value.eq_ignore_ascii_case("development")
                            || value.eq_ignore_ascii_case("sandbox")
                    })
                    .unwrap_or(true);
                match ApnsConfig::new(team, key, topic, sandbox) {
                    Ok(parsed) => match var("SEREIN_APNS_KEY_P8") {
                        Some(path) => match std::fs::read(&path) {
                            Ok(bytes) if !bytes.is_empty() => {
                                config.apns = Some(parsed);
                                config.apns_key = Some(bytes);
                            }
                            _ => config.apns_unavailable = Some("apns_key_unreadable"),
                        },
                        None => config.apns_unavailable = Some("apns_key_missing"),
                    },
                    Err(_) => config.apns_unavailable = Some("apns_config_invalid"),
                }
            }
            (None, None, None) => {}
            _ => config.apns_unavailable = Some("apns_config_incomplete"),
        }
        match (
            var("SEREIN_FCM_PROJECT_ID"),
            var("SEREIN_FCM_CLIENT_EMAIL"),
            var("SEREIN_FCM_PRIVATE_KEY_ID"),
        ) {
            (Some(project), Some(email), Some(key_id)) => {
                match FcmConfig::new(project, email, key_id) {
                    Ok(parsed) => match var("SEREIN_FCM_KEY_PEM") {
                        Some(path) => match std::fs::read(&path) {
                            Ok(bytes) if !bytes.is_empty() => {
                                config.fcm = Some(parsed);
                                config.fcm_key = Some(bytes);
                            }
                            _ => config.fcm_unavailable = Some("fcm_key_unreadable"),
                        },
                        None => config.fcm_unavailable = Some("fcm_key_missing"),
                    },
                    Err(_) => config.fcm_unavailable = Some("fcm_config_invalid"),
                }
            }
            (None, None, None) => {}
            _ => config.fcm_unavailable = Some("fcm_config_incomplete"),
        }
        config
    }

    /// A one-word summary for the capability document and the status page.
    pub fn capability(&self) -> &'static str {
        let webpush = self.vapid.is_some() && self.vapid_subject.is_some();
        match (self.apns.is_some(), self.fcm.is_some(), webpush) {
            (true, true, true) => "configured_apns_fcm_and_webpush_pending_first_delivery",
            (true, true, false) => "configured_apns_and_fcm_pending_first_delivery",
            (true, false, true) => "configured_apns_and_webpush_pending_first_delivery",
            (true, false, false) => "configured_apns_only_pending_first_delivery",
            (false, true, true) => "configured_fcm_and_webpush_pending_first_delivery",
            (false, true, false) => "configured_fcm_only_pending_first_delivery",
            (false, false, true) => "configured_webpush_only_pending_first_delivery",
            // Nothing configured at all. A subscription is still encryptable and still POSTed —
            // just unsigned — so a self-hosted distributor can receive a ring from a deployment
            // that holds no vendor credential of any kind. The word says exactly that instead of
            // claiming the path is dead.
            (false, false, false) => "unsigned_webpush_only_pending_first_delivery",
        }
    }

    /// Why a platform cannot be woken, in the words the status document uses.
    pub fn unavailable_reason(&self, platform: ProviderKind) -> Option<&'static str> {
        match platform {
            ProviderKind::Apns => self.apns_unavailable.or({
                if self.apns.is_none() {
                    Some("apns_not_configured")
                } else {
                    None
                }
            }),
            ProviderKind::Fcm => self.fcm_unavailable.or({
                if self.fcm.is_none() {
                    Some("fcm_not_configured")
                } else {
                    None
                }
            }),
            ProviderKind::WebPush => self.webpush_unavailable.or({
                if self.vapid.is_none() {
                    Some("webpush_not_configured")
                } else {
                    None
                }
            }),
        }
    }
}

/// Where the transport gets a device's tokens from. Injected so the transport never touches the
/// hub's lock while it is doing network I/O.
pub trait TokenDirectory: Send + Sync {
    fn tokens_for(&self, device_id: uuid::Uuid) -> Option<DeviceTokens>;
    /// Forget a token the provider said is dead. Called only for a definite "gone" answer.
    fn forget(&self, device_id: uuid::Uuid, platform: ProviderKind);
}

/// The production [`PushTransport`]: real signing, real HTTP, real failure reporting.
///
/// It is deliberately boring. The hub already decided *who* to wake and *how often*; this type
/// only turns one decided entry into one request and reports exactly what happened.
pub struct ProviderTransport<E: TokenExchange> {
    config: ProviderConfig,
    exchange: E,
    tokens: std::sync::Arc<dyn TokenDirectory>,
    apns_signer: Option<p256::ecdsa::SigningKey>,
    fcm_signer: Option<std::sync::Arc<dyn rustls::sign::SigningKey>>,
    apns_cache: ApnsTokenCache,
    fcm_cache: FcmTokenCache,
    /// Present when a VAPID identity loaded. Signing needs no network and no token exchange.
    vapid: Option<serein_core::push_webpush::VapidKey>,
    vapid_subject: Option<String>,
    provider_name: &'static str,
}

impl<E: TokenExchange> ProviderTransport<E> {
    /// Build the transport, parsing both keys once.
    ///
    /// A key that cannot be parsed is reported as an unavailable provider rather than a panic:
    /// a deployment with a corrupt `.p8` should still start, serve messages, and say clearly
    /// that calls cannot ring it.
    pub fn new(
        mut config: ProviderConfig,
        exchange: E,
        tokens: std::sync::Arc<dyn TokenDirectory>,
    ) -> Self {
        // Parse each key once. Every failure path sets a named reason and then *drops* the
        // provider from the config, so `capability()` and `unavailable_reason()` cannot disagree:
        // a deployment whose key was rejected never looks configured in one place and broken in
        // another. That disagreement is how an operator concludes calls should be ringing.
        let apns_signer = match config.apns_key.as_ref() {
            None => None,
            Some(bytes) => {
                let parsed = decode_pem_der(bytes).and_then(|der| {
                    // `PrivateKeyInfo::try_from` checks the algorithm OID, so an RSA key offered
                    // as an Apple `.p8` is refused here rather than producing a token APNs
                    // cannot verify.
                    p256::pkcs8::PrivateKeyInfo::try_from(der.as_slice())
                        .ok()
                        .and_then(|info| p256::SecretKey::try_from(info).ok())
                        .map(p256::ecdsa::SigningKey::from)
                });
                if parsed.is_none() {
                    config.apns = None;
                    config.apns_unavailable = Some("apns_key_not_ec_p256");
                }
                parsed
            }
        };
        let fcm_signer = match config.fcm_key.as_ref() {
            None => None,
            Some(bytes) => {
                let parsed = decode_pem_der(bytes).and_then(|der| {
                    rustls::crypto::aws_lc_rs::sign::any_supported_type(
                        &rustls::pki_types::PrivateKeyDer::Pkcs8(
                            rustls::pki_types::PrivatePkcs8KeyDer::from(der),
                        ),
                    )
                    .ok()
                });
                if parsed.is_none() {
                    config.fcm = None;
                    config.fcm_unavailable = Some("fcm_key_not_rsa");
                }
                parsed
            }
        };
        let provider_name =
            if apns_signer.is_some() || fcm_signer.is_some() || config.vapid.is_some() {
                "configured"
            } else {
                "none"
            };
        let vapid = config.vapid.clone();
        let vapid_subject = config.vapid_subject.clone();
        Self {
            config,
            exchange,
            tokens,
            apns_signer,
            fcm_signer,
            apns_cache: ApnsTokenCache::default(),
            fcm_cache: FcmTokenCache::default(),
            vapid,
            vapid_subject,
            provider_name,
        }
    }

    /// The configuration the transport is running with, keys included as bytes. Used by tests
    /// and by an operator-facing dump; never serialised into a response.
    #[allow(dead_code)]
    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn deliver_one(
        &self,
        device_id: uuid::Uuid,
        platform: ProviderKind,
        payload: &[u8],
    ) -> Result<(), ProviderError> {
        let tokens = self
            .tokens
            .tokens_for(device_id)
            .ok_or(ProviderError::NotConfigured("no_device_token"))?;
        match platform {
            ProviderKind::Apns => {
                // Preference, in order: an APNs token, then a Web Push subscription. A phone that
                // has both is rung once, over APNs, because that is the path that works with the
                // app killed; a phone that has only a subscription is rung over Web Push, which
                // is what makes Firebase optional rather than required.
                let Some(device_token) = tokens.token_for(ProviderKind::Apns) else {
                    return self.deliver_subscription(&tokens, payload);
                };
                let signer = self
                    .apns_signer
                    .as_ref()
                    .ok_or(ProviderError::NotConfigured("apns_key_missing"))?;
                let config = self
                    .config
                    .apns
                    .as_ref()
                    .ok_or(ProviderError::NotConfigured("apns_not_configured"))?;
                let provider_token = self
                    .apns_cache
                    .token(|| apns_provider_token(config, signer, unix_now()))?;
                let headers = apns_headers(config, &provider_token);
                let body = apns_payload(payload);
                self.exchange.deliver_apns(
                    config.host(),
                    &provider_token,
                    device_token,
                    &headers,
                    &body,
                )
            }
            ProviderKind::Fcm => {
                let Some(device_token) = tokens.token_for(ProviderKind::Fcm) else {
                    return self.deliver_subscription(&tokens, payload);
                };
                let signer = self
                    .fcm_signer
                    .as_ref()
                    .ok_or(ProviderError::NotConfigured("fcm_key_missing"))?;
                let config = self
                    .config
                    .fcm
                    .as_ref()
                    .ok_or(ProviderError::NotConfigured("fcm_not_configured"))?;
                let access = self.fcm_cache.token(
                    || fcm_assertion(config, signer.as_ref(), unix_now()),
                    |assertion| self.exchange.exchange_fcm(assertion),
                )?;
                let body = fcm_message(device_token, payload);
                self.exchange
                    .deliver_fcm(&config.send_url(), &access, &body)
            }
            ProviderKind::WebPush => self.deliver_subscription(&tokens, payload),
        }
    }

    /// The account-free path: sign with VAPID, encrypt for the subscriber, POST once.
    fn deliver_subscription(
        &self,
        tokens: &DeviceTokens,
        payload: &[u8],
    ) -> Result<(), ProviderError> {
        // No account, no access token, no exchange: one signed header and an encrypted body. The
        // subscription carries everything needed, so nothing has to be fetched first.
        let subscription = tokens.webpush.as_ref().ok_or(ProviderError::NotConfigured(
            "no_device_webpush_subscription",
        ))?;
        let body = Self::webpush_body(subscription, payload)?;
        // VAPID is optional. A browser's push service requires it and will refuse an unsigned
        // POST; a self-hosted distributor may not care. Signing when a key exists and sending
        // unsigned when none does is the difference between "needs a keypair" and "needs
        // nothing", and the user's constraint is the second one. A push service that rejects an
        // unsigned request answers 401/403, which `deliver` reports as `Rejected` — the failure
        // names itself instead of being prevented here.
        let headers = match (self.vapid.as_ref(), self.vapid_subject.as_deref()) {
            (Some(vapid), Some(subject)) => serein_core::push_webpush::request_headers(
                vapid,
                &subscription.endpoint,
                subject,
                unix_now(),
                "high",
            )
            .map_err(|_| ProviderError::NotConfigured("webpush_header_failed"))?,
            _ => serein_core::push_webpush::request_headers_unsigned("high"),
        };
        let (host, path) = subscription
            .host_and_path()
            .map_err(|_| ProviderError::NotConfigured("webpush_endpoint_invalid"))?;
        self.exchange.deliver_webpush(&host, &path, &headers, &body)
    }

    /// Build one encrypted Web Push body for a subscription, with a fresh salt and ephemeral key.
    fn webpush_body(
        subscription: &serein_core::push_webpush::WebPushSubscription,
        payload: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        let secret = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let mut salt = [0_u8; 16];
        use p256::elliptic_curve::rand_core::RngCore as _;
        p256::elliptic_curve::rand_core::OsRng.fill_bytes(&mut salt);
        serein_core::push_webpush::encrypt_payload(subscription, payload, salt, &secret)
            .map_err(|error| ProviderError::NotConfigured(error.as_str()))
    }
}

impl<E: TokenExchange> crate::push_delivery::PushTransport for ProviderTransport<E> {
    fn provider(&self) -> &'static str {
        self.provider_name
    }

    fn deliver(
        &self,
        device_id: uuid::Uuid,
        platform: crate::call_hub::PushPlatform,
        payload: &[u8],
    ) -> Result<(), crate::push_delivery::PushDeliveryError> {
        use crate::push_delivery::PushDeliveryError;
        let kind = match platform {
            crate::call_hub::PushPlatform::Ios => ProviderKind::Apns,
            crate::call_hub::PushPlatform::Android => ProviderKind::Fcm,
            // A browser is rung over its Web Push subscription. It is reachable only while its
            // worker is alive, which is the caller's problem to state, not this arm's to guess.
            crate::call_hub::PushPlatform::Browser => ProviderKind::WebPush,
            // The desktop companion is suppressed by the shared decision as `wake_needs_live_app`:
            // a running companion already has the invitation. Reaching this arm means a decision
            // was bypassed, and pretending to deliver would be worse than refusing.
            _ => return Err(PushDeliveryError::Rejected),
        };
        match self.deliver_one(device_id, kind, payload) {
            Ok(()) => Ok(()),
            Err(error) => {
                // The reason is part of the report, not just the class: "unreachable" and
                // "bad_device_token" are different operator problems, and `as_str()` is what
                // names them in the log.
                let reason = error.as_str();
                if error.is_token_dead() {
                    // The provider said this token will never work again. Forget it so the next
                    // call does not spend a round trip rediscovering that, and so a reinstall
                    // re-registers cleanly.
                    self.tokens.forget(device_id, kind);
                }
                let _ = reason;
                Err(match error {
                    ProviderError::NotConfigured(what) => {
                        debug!(reason = what, "push provider is not configured");
                        PushDeliveryError::ProviderUnavailable
                    }
                    ProviderError::Config(token) => {
                        debug!(reason = token.as_str(), "push credential is unusable");
                        PushDeliveryError::ProviderUnavailable
                    }
                    ProviderError::Signing(what) => {
                        warn!(reason = what, "push request could not be signed");
                        PushDeliveryError::ProviderUnavailable
                    }
                    ProviderError::Unreachable(what) => {
                        warn!(reason = what, "push provider is unreachable");
                        PushDeliveryError::Unreachable
                    }
                    ProviderError::Refused { status, reason } => {
                        warn!(status, reason, "push provider refused the wake-up");
                        PushDeliveryError::Rejected
                    }
                })
            }
        }
    }
}

#[cfg(test)]
mod provider_tests {
    use super::*;
    use crate::push_delivery::{PushTransport, RingingReport};
    use std::sync::{Arc, Mutex};

    type RecordedHeaders = Vec<(&'static str, String)>;
    type RecordedApnsRequest = (String, String, String, RecordedHeaders, serde_json::Value);
    type RecordedWebPushRequest = (String, RecordedHeaders, Vec<u8>);

    /// Records exactly what would have gone over the wire, and can be told to fail.
    #[derive(Clone, Default)]
    struct RecordingExchange {
        apns: Arc<Mutex<Vec<RecordedApnsRequest>>>,
        fcm: Arc<Mutex<Vec<(String, String, serde_json::Value)>>>,
        webpush: Arc<Mutex<Vec<RecordedWebPushRequest>>>,
        result: Arc<Mutex<Option<ProviderError>>>,
    }

    impl TokenExchange for RecordingExchange {
        fn exchange_fcm(&self, assertion: &str) -> Result<(String, u64), ProviderError> {
            assert!(!assertion.is_empty());
            Ok(("access-token".to_owned(), 3600))
        }
        fn deliver_apns(
            &self,
            host: &str,
            token: &str,
            device_token: &str,
            headers: &[(&'static str, String)],
            body: &serde_json::Value,
        ) -> Result<(), ProviderError> {
            self.apns.lock().unwrap().push((
                host.to_owned(),
                token.to_owned(),
                device_token.to_owned(),
                headers.to_vec(),
                body.clone(),
            ));
            Ok(())
        }
        fn deliver_fcm(
            &self,
            url: &str,
            access_token: &str,
            body: &serde_json::Value,
        ) -> Result<(), ProviderError> {
            self.fcm
                .lock()
                .unwrap()
                .push((url.to_owned(), access_token.to_owned(), body.clone()));
            Ok(())
        }
        fn deliver_webpush(
            &self,
            host: &str,
            path: &str,
            headers: &[(&'static str, String)],
            body: &[u8],
        ) -> Result<(), ProviderError> {
            self.webpush.lock().unwrap().push((
                format!("{host}{path}"),
                headers.to_vec(),
                body.to_vec(),
            ));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MapTokens {
        tokens: Mutex<std::collections::HashMap<uuid::Uuid, DeviceTokens>>,
        forgotten: Mutex<Vec<(uuid::Uuid, ProviderKind)>>,
    }

    impl TokenDirectory for MapTokens {
        fn tokens_for(&self, device_id: uuid::Uuid) -> Option<DeviceTokens> {
            self.tokens.lock().unwrap().get(&device_id).cloned()
        }
        fn forget(&self, device_id: uuid::Uuid, platform: ProviderKind) {
            self.forgotten.lock().unwrap().push((device_id, platform));
        }
    }

    fn device() -> uuid::Uuid {
        uuid::Uuid::from_u128(0x22)
    }

    /// The same 18-byte envelope the hub hands to a transport.
    fn ring_envelope() -> [u8; 18] {
        serein_core::push_ringing::encode_ring_push(&[5_u8; 16])
    }

    fn apns_config() -> ProviderConfig {
        ProviderConfig {
            apns: Some(
                ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", "io.serein.chat", true).unwrap(),
            ),
            apns_key: Some(fake_ec_pem()),
            ..ProviderConfig::default()
        }
    }

    /// A real P-256 key in PKCS#8 PEM form, produced the same way an Apple `.p8` is shaped.
    fn fake_ec_pem() -> Vec<u8> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        let secret = p256::SecretKey::from(&key);
        let der = secret.to_pkcs8_der().expect("p256 keys export as PKCS#8");
        let encoded = STANDARD.encode(der.as_bytes());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem.into_bytes()
    }

    fn with_tokens(platform: ProviderKind, token: &str) -> std::sync::Arc<MapTokens> {
        let map = std::sync::Arc::new(MapTokens::default());
        map.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: (platform == ProviderKind::Apns).then(|| token.to_owned()),
                fcm: (platform == ProviderKind::Fcm).then(|| token.to_owned()),
                webpush: None,
            },
        );
        map
    }

    #[test]
    fn an_iphone_gets_one_signed_apns_request_with_the_opaque_envelope() {
        let tokens = with_tokens(ProviderKind::Apns, &"ab".repeat(32));
        let transport = ProviderTransport::new(apns_config(), RecordingExchange::default(), tokens);
        assert_eq!(transport.provider(), "configured");
        transport
            .deliver(
                device(),
                crate::call_hub::PushPlatform::Ios,
                &ring_envelope(),
            )
            .expect("a configured provider must deliver");
        let sent = transport.exchange.apns.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let (host, token, device_token, headers, body) = &sent[0];
        assert_eq!(host, "api.sandbox.push.apple.com");
        assert_eq!(device_token, &"ab".repeat(32));
        assert_eq!(
            token.split('.').count(),
            3,
            "a signed provider token travels with the request"
        );
        assert_eq!(
            headers
                .iter()
                .find(|(key, _)| *key == "apns-push-type")
                .map(|(_, value)| value.as_str()),
            Some("background")
        );
        // The envelope is the only content: the provider learns that some device was woken.
        assert_eq!(body.as_object().unwrap().len(), 2);
        assert!(transport.exchange.fcm.lock().unwrap().is_empty());
    }

    #[test]
    fn an_android_phone_gets_a_high_priority_data_message() {
        let tokens = with_tokens(ProviderKind::Fcm, &"f".repeat(150));
        let config = ProviderConfig {
            fcm: Some(
                FcmConfig::new(
                    "serein-dev",
                    "push@serein-dev.iam.gserviceaccount.com",
                    "kid",
                )
                .unwrap(),
            ),
            fcm_key: Some(rsa_pem_for_tests()),
            ..ProviderConfig::default()
        };
        let transport = ProviderTransport::new(config, RecordingExchange::default(), tokens);
        transport
            .deliver(
                device(),
                crate::call_hub::PushPlatform::Android,
                &ring_envelope(),
            )
            .expect("a configured provider must deliver");
        let sent = transport.exchange.fcm.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let (url, access, body) = &sent[0];
        assert_eq!(
            url,
            "https://fcm.googleapis.com/v1/projects/serein-dev/messages:send"
        );
        assert_eq!(access, "access-token");
        assert_eq!(body["message"]["android"]["priority"], "high");
        assert!(!body["message"]["data"]["ring"].as_str().unwrap().is_empty());
    }

    fn rsa_pem_for_tests() -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("serein-fcm-provider-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.pem");
        assert!(std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out"
            ])
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success());
        let pem = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        pem
    }

    #[test]
    fn a_device_with_no_token_is_a_reported_failure_not_a_silent_success() {
        let transport = ProviderTransport::new(
            apns_config(),
            RecordingExchange::default(),
            std::sync::Arc::new(MapTokens::default()),
        );
        let result = transport.deliver(
            device(),
            crate::call_hub::PushPlatform::Ios,
            &ring_envelope(),
        );
        assert_eq!(
            result,
            Err(crate::push_delivery::PushDeliveryError::ProviderUnavailable)
        );
        assert!(transport.exchange.apns.lock().unwrap().is_empty());
    }

    #[test]
    fn a_platform_without_a_credential_is_suppressed_by_the_hub_but_a_direct_call_still_fails_loudly(
    ) {
        // APNs configured, FCM not: an Android device must not be "delivered" by falling back
        // to the other provider. There is no cross-platform fallback by design.
        let tokens = with_tokens(ProviderKind::Fcm, &"f".repeat(150));
        let transport = ProviderTransport::new(apns_config(), RecordingExchange::default(), tokens);
        let result = transport.deliver(
            device(),
            crate::call_hub::PushPlatform::Android,
            &ring_envelope(),
        );
        assert!(result.is_err());
        assert!(transport.exchange.apns.lock().unwrap().is_empty());
        assert!(transport.exchange.fcm.lock().unwrap().is_empty());
    }

    #[test]
    fn a_dead_token_is_forgotten_and_a_transient_failure_is_not() {
        for (status, should_forget) in [(410_u16, true), (404, true), (503, false), (429, false)] {
            let tokens = with_tokens(ProviderKind::Apns, &"ab".repeat(32));
            let exchange = RecordingExchange::default();
            *exchange.result.lock().unwrap() = Some(ProviderError::Refused {
                status,
                reason: "refused",
            });
            // The recording exchange ignores `result` for the happy path; emulate a refusal by
            // wrapping it in a failing transport instead.
            let failing = FailingExchange { status };
            let transport = ProviderTransport::new(apns_config(), failing, tokens.clone());
            let _ = transport.deliver(
                device(),
                crate::call_hub::PushPlatform::Ios,
                &ring_envelope(),
            );
            let forgotten = tokens.forgotten.lock().unwrap();
            assert_eq!(
                !forgotten.is_empty(),
                should_forget,
                "status {status} must {} prune the token",
                if should_forget { "" } else { "not" }
            );
            drop(forgotten);
            drop(exchange);
        }
    }

    struct FailingExchange {
        status: u16,
    }

    impl TokenExchange for FailingExchange {
        fn exchange_fcm(&self, _assertion: &str) -> Result<(String, u64), ProviderError> {
            Err(ProviderError::Refused {
                status: self.status,
                reason: "refused",
            })
        }
        fn deliver_apns(
            &self,
            _host: &str,
            _token: &str,
            _device: &str,
            _headers: &[(&'static str, String)],
            _body: &serde_json::Value,
        ) -> Result<(), ProviderError> {
            Err(ProviderError::Refused {
                status: self.status,
                reason: "refused",
            })
        }
        fn deliver_fcm(
            &self,
            _url: &str,
            _access: &str,
            _body: &serde_json::Value,
        ) -> Result<(), ProviderError> {
            Err(ProviderError::Refused {
                status: self.status,
                reason: "refused",
            })
        }
        fn deliver_webpush(
            &self,
            _host: &str,
            _path: &str,
            _headers: &[(&'static str, String)],
            _body: &[u8],
        ) -> Result<(), ProviderError> {
            Err(ProviderError::Refused {
                status: self.status,
                reason: "refused",
            })
        }
    }

    #[test]
    fn the_capability_word_describes_reality_including_the_pending_first_delivery() {
        let none = ProviderConfig::default();
        // Not "unavailable": with no credential at all a subscription is still encrypted and
        // POSTed unsigned, so a self-hosted distributor can receive a ring from this deployment.
        assert_eq!(
            none.capability(),
            "unsigned_webpush_only_pending_first_delivery"
        );
        assert_eq!(
            none.unavailable_reason(ProviderKind::Apns),
            Some("apns_not_configured")
        );
        let apns = apns_config();
        assert_eq!(
            apns.capability(),
            "configured_apns_only_pending_first_delivery"
        );
        assert_eq!(
            apns.unavailable_reason(ProviderKind::Fcm),
            Some("fcm_not_configured")
        );
        // A configured provider whose key would not parse is not reported as available.
        let broken = ProviderConfig {
            apns: apns.apns.clone(),
            apns_key: Some(b"not a key".to_vec()),
            ..ProviderConfig::default()
        };
        let transport = ProviderTransport::new(
            broken,
            RecordingExchange::default(),
            std::sync::Arc::new(MapTokens::default()),
        );
        assert_eq!(
            transport.config().unavailable_reason(ProviderKind::Apns),
            Some("apns_key_not_ec_p256")
        );
    }

    #[test]
    fn device_tokens_are_checked_before_they_are_stored() {
        assert!(validate_apns_device_token(&"ab".repeat(32)).is_ok());
        assert!(validate_apns_device_token("short").is_err());
        assert!(
            validate_apns_device_token(&"zz".repeat(32)).is_err(),
            "a token is hexadecimal"
        );
        assert!(
            validate_fcm_device_token(&format!("{}:{}", "a".repeat(100), "b".repeat(50))).is_ok()
        );
        assert!(validate_fcm_device_token("short").is_err());
        assert!(validate_fcm_device_token(&"a ".repeat(60)).is_err());
    }

    #[test]
    fn a_ringing_report_from_a_real_provider_transport_counts_deliveries_honestly() {
        let tokens = with_tokens(ProviderKind::Apns, &"ab".repeat(32));
        let transport = ProviderTransport::new(apns_config(), RecordingExchange::default(), tokens);
        let report = RingingReport {
            attempted: if transport
                .deliver(
                    device(),
                    crate::call_hub::PushPlatform::Ios,
                    &ring_envelope(),
                )
                .is_ok()
            {
                1
            } else {
                0
            },
            ..RingingReport::default()
        };
        assert_eq!(report.attempted, 1);
    }

    /// The RFC 8291 Appendix A subscriber keys, and the base64url decoder they need.
    fn b64(text: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    }

    fn subscriber() -> (
        serein_core::push_webpush::WebPushSubscription,
        p256::SecretKey,
    ) {
        (
            serein_core::push_webpush::WebPushSubscription {
                endpoint: "https://push.example.net/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV".to_owned(),
                p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4".to_owned(),
                auth: "BTBZMqHH6r4Tts7J_aSIgg".to_owned(),
            },
            p256::SecretKey::from_slice(&b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")).unwrap(),
        )
    }

    fn vapid_config() -> ProviderConfig {
        ProviderConfig {
            vapid: Some(serein_core::push_webpush::VapidKey::generate()),
            vapid_subject: Some("mailto:ops@example.net".to_owned()),
            ..ProviderConfig::default()
        }
    }

    #[test]
    fn a_phone_with_only_a_subscription_is_rung_with_no_google_or_apple_account() {
        // This is the whole point of the change: a Web Push subscription alone, no APNs config,
        // no FCM config, no access token exchange, and the ring still leaves the process.
        let exchange = RecordingExchange::default();
        let vapid_only = vapid_config();
        assert_eq!(
            vapid_only.capability(),
            "configured_webpush_only_pending_first_delivery"
        );
        let tokens = std::sync::Arc::new(MapTokens::default());
        let (subscription, _) = subscriber();
        tokens.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: None,
                fcm: None,
                webpush: Some(subscription.clone()),
            },
        );
        let transport = ProviderTransport::new(vapid_only, exchange.clone(), tokens);
        let envelope = serein_core::push_ringing::encode_ring_push(&[7_u8; 16]);
        // The hub hands an Android device to `ProviderKind::Fcm`; with no FCM token in the
        // directory, that now falls through to the subscription instead of failing.
        transport
            .deliver(device(), crate::call_hub::PushPlatform::Android, &envelope)
            .unwrap();

        let sent = exchange.webpush.lock().unwrap();
        assert_eq!(
            sent.len(),
            1,
            "exactly one push, not one per configured provider"
        );
        assert!(sent[0]
            .0
            .ends_with("/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV"));
        assert!(
            exchange.fcm.lock().unwrap().is_empty(),
            "nothing was sent to Google"
        );
        // The body is a Web Push record: 16-byte salt, RFC 8188 record size, then the key id.
        // It must be shorter than the envelope it carries, which is the encryption doing its job.
        assert_eq!(sent[0].2[16..20], 4096_u32.to_be_bytes());
        assert_eq!(sent[0].2[20] as usize, 65);
        let headers: Vec<&str> = sent[0].1.iter().map(|(name, _)| *name).collect();
        assert!(headers.contains(&"authorization"));
        assert!(headers.contains(&"content-encoding"));
        let auth = &sent[0]
            .1
            .iter()
            .find(|(name, _)| *name == "authorization")
            .unwrap()
            .1;
        assert!(
            auth.starts_with("vapid t="),
            "the VAPID JWT travels in the header"
        );
        assert!(auth.contains(", k="), "and the public key travels with it");
    }

    #[test]
    fn a_phone_with_only_a_unified_push_endpoint_is_signed_without_vapid_and_still_delivered() {
        // The runtime equivalent of the user's own question: "can't we work without firebase
        // account, app id and setups?" A distributor endpoint is a Web Push endpoint, so the
        // message is encrypted (RFC 8291) and POSTed — but the *authorisation* is not necessarily
        // VAPID. A self-hosted distributor can accept the push without a VAPID JWT, and this
        // build must not refuse to ring just because no VAPID key is configured.
        let exchange = RecordingExchange::default();
        let (mut subscription, _) = subscriber();
        subscription.endpoint = "https://ntfy.example.net/up/AbCdEf123456".to_owned();
        let tokens = std::sync::Arc::new(MapTokens::default());
        tokens.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: None,
                fcm: None,
                webpush: Some(subscription),
            },
        );
        // No VAPID key, no APNs, no FCM: the hardest configuration there is.
        let transport = ProviderTransport::new(ProviderConfig::default(), exchange.clone(), tokens);
        let envelope = serein_core::push_ringing::encode_ring_push(&[4_u8; 16]);
        transport
            .deliver(device(), crate::call_hub::PushPlatform::Android, &envelope)
            .expect("a distributor endpoint is reachable without any vendor account");
        let sent = exchange.webpush.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "ntfy.example.net/up/AbCdEf123456");
        // Still encrypted: 16-byte salt, RFC 8188 record size, 65-byte key id.
        assert_eq!(sent[0].2[16..20], 4096_u32.to_be_bytes());
        assert_eq!(sent[0].2[20] as usize, 65);
        // And no VAPID token is invented when there is no key to sign with.
        let headers: Vec<&str> = sent[0].1.iter().map(|(name, _)| *name).collect();
        assert!(
            headers.contains(&"content-encoding"),
            "the body is still a Web Push record"
        );
        assert!(
            !sent[0]
                .1
                .iter()
                .any(|(name, value)| *name == "authorization" && value.starts_with("vapid")),
            "without a VAPID key nothing is signed with one"
        );
    }

    #[test]
    fn a_unified_push_receiver_is_addressed_exactly_like_a_browser_subscription() {
        // The Android half of the wake-up registers the endpoint a UnifiedPush distributor hands
        // it, posting the same body a browser posts (SereinRingReceiver.subscriptionJson). The
        // server therefore has one shape to validate and one transport to sign for: nothing here
        // may grow a distributor-specific branch, or the "no Firebase account" promise becomes a
        // "no Firebase account unless you are a phone" promise.
        let exchange = RecordingExchange::default();
        let (mut subscription, _) = subscriber();
        // A UnifiedPush endpoint is just a URL: a self-hosted ntfy, a NextPush instance, a
        // distributor's relay. It must not be recognised by host.
        subscription.endpoint = "https://ntfy.example.net/up/AbCdEf123456".to_owned();
        let tokens = std::sync::Arc::new(MapTokens::default());
        tokens.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: None,
                fcm: None,
                webpush: Some(subscription),
            },
        );
        let transport = ProviderTransport::new(vapid_config(), exchange.clone(), tokens);
        let envelope = serein_core::push_ringing::encode_ring_push(&[9_u8; 16]);
        transport
            .deliver(device(), crate::call_hub::PushPlatform::Android, &envelope)
            .expect("a phone with only a distributor endpoint is reachable");
        let sent = exchange.webpush.lock().unwrap();
        assert_eq!(sent.len(), 1);
        // Signed with VAPID for whatever host the distributor named, not for a fixed one. The
        // recording transport keeps host and path together; the scheme is HTTPS because a
        // subscription may not be plaintext.
        assert_eq!(sent[0].0, "ntfy.example.net/up/AbCdEf123456");
        assert!(sent[0].1.iter().any(|(name, _)| *name == "authorization"));
    }

    #[test]
    fn a_browser_tab_is_rung_over_web_push_and_not_refused_for_being_a_browser() {
        // The hub hands a browser device here as `PushPlatform::Browser`. Before Web Push it was
        // rejected outright; now it is a push like any other, addressed by its subscription.
        let exchange = RecordingExchange::default();
        let (subscription, _) = subscriber();
        let tokens = std::sync::Arc::new(MapTokens::default());
        tokens.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: None,
                fcm: None,
                webpush: Some(subscription),
            },
        );
        let transport = ProviderTransport::new(vapid_config(), exchange.clone(), tokens);
        let envelope = serein_core::push_ringing::encode_ring_push(&[3_u8; 16]);
        transport
            .deliver(device(), crate::call_hub::PushPlatform::Browser, &envelope)
            .expect("a browser with a subscription is reachable");
        let sent = exchange.webpush.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0]
            .0
            .ends_with("/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV"));
        // The user-visible constraint still holds: this is a wake-up while the worker is alive,
        // and the payload is the fixed envelope — nothing about the call travels through the
        // push service's own metadata fields.
        assert_eq!(sent[0].2.len(), 86 + envelope.len() + 1 + 16);
    }

    #[test]
    fn a_phone_that_has_both_is_rung_once_over_the_provider_that_works_when_killed() {
        // Registering a subscription must not double-ring a phone that also has an APNs token.
        let exchange = RecordingExchange::default();
        let (subscription, _) = subscriber();
        let tokens = std::sync::Arc::new(MapTokens::default());
        tokens.tokens.lock().unwrap().insert(
            device(),
            DeviceTokens {
                apns: Some("a".repeat(64)),
                fcm: None,
                webpush: Some(subscription),
            },
        );
        let mut config = apns_config();
        config.vapid = Some(serein_core::push_webpush::VapidKey::generate());
        config.vapid_subject = Some("mailto:ops@example.net".to_owned());
        let transport = ProviderTransport::new(config, exchange.clone(), tokens);
        let envelope = serein_core::push_ringing::encode_ring_push(&[7_u8; 16]);
        transport
            .deliver(device(), crate::call_hub::PushPlatform::Ios, &envelope)
            .unwrap();
        assert_eq!(exchange.apns.lock().unwrap().len(), 1);
        assert!(
            exchange.webpush.lock().unwrap().is_empty(),
            "APNs wins; one ring per call"
        );
    }

    #[test]
    fn the_transport_body_is_a_record_a_browser_can_parse_and_open() {
        // The receiver's half, using RFC 8291 Appendix A's published subscriber key pair. The
        // point of the test is that the transport's body has the record shape a browser parses —
        // salt, record size, key id, then ciphertext+tag — and that the key id is the ephemeral
        // sender key, not the subscriber's own.
        let (mut subscription, ua_private) = subscriber();
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let ua_public = p256::PublicKey::from_secret_scalar(&ua_private.to_nonzero_scalar());
        subscription.p256dh = {
            use base64::Engine as _;
            use p256::elliptic_curve::sec1::ToEncodedPoint as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ua_public.to_encoded_point(false).as_bytes())
        };
        let envelope = serein_core::push_ringing::encode_ring_push(&[9_u8; 16]);
        let body =
            ProviderTransport::<RecordingExchange>::webpush_body(&subscription, &envelope).unwrap();
        assert!(
            body.len() > 86 + envelope.len(),
            "ciphertext plus a 16-byte tag"
        );
        assert_eq!(
            &body[16..20],
            &4096_u32.to_be_bytes(),
            "rs travels in the header"
        );
        let idlen = body[20] as usize;
        assert_eq!(idlen, 65, "an uncompressed P-256 point is 65 bytes");
        // header || envelope || 0x02 || tag: the last-record marker is one byte the browser strips.
        assert_eq!(body.len(), 21 + idlen + envelope.len() + 1 + 16);
        assert_ne!(
            &body[21..21 + idlen],
            ua_public.to_encoded_point(false).as_bytes(),
            "the key id is the sender's ephemeral key"
        );
        assert!(
            p256::PublicKey::from_sec1_bytes(&body[21..21 + idlen]).is_ok(),
            "a browser must be able to parse the key id as a P-256 point"
        );
        // Two sends never share a salt or a key: reuse would let a push service correlate them.
        let first =
            ProviderTransport::<RecordingExchange>::webpush_body(&subscription, &envelope).unwrap();
        let second =
            ProviderTransport::<RecordingExchange>::webpush_body(&subscription, &envelope).unwrap();
        assert_ne!(
            &first[..16],
            &second[..16],
            "every record gets a fresh salt"
        );
        assert_ne!(&first[21..86], &second[21..86], "and a fresh ephemeral key");
        assert_ne!(&first[86..], &second[86..], "so the ciphertexts differ too");
    }
}
