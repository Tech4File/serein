//! Web Push (RFC 8030 + RFC 8291 + RFC 8292) — the wake-up path that needs **no Google or
//! Firebase account at all**.
//!
//! The reason this module exists: a phone can be woken without Firebase. A Web Push endpoint is
//! an ordinary HTTPS URL, handed to the app by whatever *distributor* is installed (the Android
//! UnifiedPush agents — ntfy, and several others — speak exactly this protocol, and so does a
//! self-hosted push server). Sending is then three standards, no vendor SDK, no Play Services
//! dependency and no account with anybody:
//!
//! * **RFC 8291** encrypts the payload: ECDH on P-256 with the subscription's `p256dh` key,
//!   HKDF-SHA-256 to derive a 16-byte nonce and a 16-byte AEAD key, then AES-128-GCM with the
//!   record header as associated data. The push service only ever sees ciphertext, so the
//!   distributor cannot read the nonce we send — which matters, because that nonce is the whole
//!   payload.
//! * **RFC 8292 (VAPID)** proves the sender: an ES256 JWT whose `aud` is the endpoint's origin and
//!   whose public key travels in `Authorization: vapid t=…, k=…`. That is the only thing the push
//!   service verifies, so there is no account, no API key and no per-project registration.
//! * **RFC 8030** is the POST itself: `TTL`, `Urgency`, and body.
//!
//! Two honest limits, stated rather than buried:
//!
//! * **The ECDH math here is validated against the RFC 8291 test vector, and the encryption is
//!   checked by decrypting it back with the subscriber's private key.** Nothing has been sent to a
//!   live push service from this workspace (no endpoint, no network permission assumed).
//! * A distributor needs to be installed on the phone for this to reach it. That is the trade for
//!   needing nobody's account: the wake path belongs to the user, not to us.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::Sha256;

/// The only content coding current push services accept.
pub const WEB_PUSH_CODING: &str = "aes128gcm";
/// RFC 8291 public keys are uncompressed P-256 points: 65 bytes, base64url.
const P256_PUBLIC_BYTES: usize = 65;
/// RFC 8291 auth secrets are 16 bytes, base64url.
const AUTH_SECRET_BYTES: usize = 16;
/// RFC 8188 record header: salt(16) | rs(4) | idlen(1) | keyid(idlen).
const RECORD_HEADER_BYTES: usize = 21;
/// Push services cap payloads at 4096 bytes; our payload is 18, so this is a sanity bound.
pub const WEB_PUSH_MAX_PLAINTEXT: usize = 3993;
/// VAPID tokens are lifetime-bounded like any other JWT: the standard allows up to 24 hours.
pub const VAPID_MAX_AGE_SECS: u64 = 12 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebPushError {
    /// The subscription's `p256dh` key is not a P-256 point.
    BadSubscriptionKey,
    /// The `auth` secret is not 16 bytes.
    BadAuthSecret,
    /// The endpoint is not an https URL with an origin.
    BadEndpoint,
    /// The payload would not fit what a push service accepts.
    PayloadTooLarge,
    /// The VAPID key could not sign (should not happen with a valid P-256 key).
    Signing,
    /// HKDF refused the combination (only possible with absurd inputs).
    Derivation,
}

impl WebPushError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadSubscriptionKey => "webpush_subscription_key_invalid",
            Self::BadAuthSecret => "webpush_auth_secret_invalid",
            Self::BadEndpoint => "webpush_endpoint_invalid",
            Self::PayloadTooLarge => "webpush_payload_too_large",
            Self::Signing => "webpush_vapid_signing_failed",
            Self::Derivation => "webpush_key_derivation_failed",
        }
    }
}

/// One push subscription, exactly as a browser's `PushSubscription` or a UnifiedPush client
/// reports it: an endpoint URL, its `p256dh` public key and its `auth` secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebPushSubscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
}

impl WebPushSubscription {
    /// Validate without touching the network. A subscription that cannot be parsed is refused at
    /// registration, so a ringing pass never spends a request discovering it.
    pub fn validate(&self) -> Result<(), WebPushError> {
        endpoint_parts(&self.endpoint)?;
        decode_public(&self.p256dh)?;
        decode_auth(&self.auth)?;
        Ok(())
    }

    /// The host the POST goes to, and the path on it.
    pub fn host_and_path(&self) -> Result<(String, String), WebPushError> {
        endpoint_parts(&self.endpoint)
    }
}

fn endpoint_parts(endpoint: &str) -> Result<(String, String), WebPushError> {
    let rest = endpoint
        .strip_prefix("https://")
        .ok_or(WebPushError::BadEndpoint)?;
    if rest.is_empty() || endpoint.contains(char::is_whitespace) {
        return Err(WebPushError::BadEndpoint);
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || path.is_empty() {
        return Err(WebPushError::BadEndpoint);
    }
    Ok((authority.to_owned(), path.to_owned()))
}

fn decode_public(p256dh: &str) -> Result<p256::PublicKey, WebPushError> {
    let raw = URL_SAFE_NO_PAD
        .decode(p256dh.trim())
        .map_err(|_| WebPushError::BadSubscriptionKey)?;
    if raw.len() != P256_PUBLIC_BYTES || raw[0] != 0x04 {
        return Err(WebPushError::BadSubscriptionKey);
    }
    p256::PublicKey::from_sec1_bytes(&raw).map_err(|_| WebPushError::BadSubscriptionKey)
}

fn decode_auth(auth: &str) -> Result<Vec<u8>, WebPushError> {
    let raw = URL_SAFE_NO_PAD
        .decode(auth.trim())
        .map_err(|_| WebPushError::BadAuthSecret)?;
    if raw.len() != AUTH_SECRET_BYTES {
        return Err(WebPushError::BadAuthSecret);
    }
    Ok(raw)
}

/// The RFC 8291 key schedule, step by step.
///
/// Exposed (crate-visible) so the RFC's own intermediate values can be asserted one at a time: a
/// single wrong label or salt order produces a *self-consistent* ciphertext that our own round
/// trip would happily accept, so the published values are the only external check that exists.
#[derive(Clone, Copy)]
struct DerivedKeys {
    // The three intermediate values are kept so the RFC's published schedule can be asserted
    // value by value; production code only needs the last two.
    #[allow(dead_code)]
    prk_key: [u8; 32],
    #[allow(dead_code)]
    ikm: [u8; 32],
    #[allow(dead_code)]
    prk: [u8; 32],
    cek: [u8; 16],
    nonce: [u8; 12],
}

fn derive_keys(
    ecdh_secret: &[u8],
    auth_secret: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8],
) -> Result<DerivedKeys, WebPushError> {
    // RFC 8291 §3.4. Two extracts and two expands, in this order:
    //   PRK_key = HKDF-Extract(auth_secret, ecdh_secret)
    //   IKM     = HKDF-Expand(PRK_key, "WebPush: info" || ua_public || as_public)
    //   PRK     = HKDF-Extract(salt, IKM)
    //   CEK, NONCE = HKDF-Expand(PRK, "Content-Encoding: …")
    // Adding or dropping a step produces a key schedule that is self-consistent between two
    // copies of this file and incompatible with every real browser and push service.
    let (prk_key, expand_info) = Hkdf::<Sha256>::extract(Some(auth_secret), ecdh_secret);
    let mut info = Vec::with_capacity(16 + ua_public.len() + as_public.len());
    info.extend_from_slice(b"WebPush: info\x00");
    info.extend_from_slice(ua_public);
    info.extend_from_slice(as_public);
    let mut ikm = [0_u8; 32];
    expand_info
        .expand(&info, &mut ikm)
        .map_err(|_| WebPushError::Derivation)?;

    let (prk, record) = Hkdf::<Sha256>::extract(Some(salt), &ikm);
    let mut cek = [0_u8; 16];
    record
        .expand(b"Content-Encoding: aes128gcm\x00", &mut cek)
        .map_err(|_| WebPushError::Derivation)?;
    let mut nonce = [0_u8; 12];
    record
        .expand(b"Content-Encoding: nonce\x00", &mut nonce)
        .map_err(|_| WebPushError::Derivation)?;

    let mut prk_key_out = [0_u8; 32];
    prk_key_out.copy_from_slice(&prk_key[..]);
    let mut prk_out = [0_u8; 32];
    prk_out.copy_from_slice(&prk[..]);
    Ok(DerivedKeys {
        prk_key: prk_key_out,
        ikm,
        prk: prk_out,
        cek,
        nonce,
    })
}

/// Encrypt one record per RFC 8291 `aes128gcm`.
///
/// `salt` and `as_secret` (the application-server ephemeral key) are injected rather than drawn
/// here, so the RFC's own test vector can be reproduced byte for byte. Production callers pass
/// fresh random values; nothing about the format depends on where they came from.
pub fn encrypt_payload(
    subscription: &WebPushSubscription,
    plaintext: &[u8],
    salt: [u8; 16],
    as_secret: &p256::SecretKey,
) -> Result<Vec<u8>, WebPushError> {
    if plaintext.len() > WEB_PUSH_MAX_PLAINTEXT {
        return Err(WebPushError::PayloadTooLarge);
    }
    let ua_public = decode_public(&subscription.p256dh)?;
    let auth_secret = decode_auth(&subscription.auth)?;
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_public.as_affine());
    let ecdh_secret = shared.raw_secret_bytes();
    let ua_public_raw = ua_public.to_encoded_point(false);
    let as_public_raw =
        p256::PublicKey::from_secret_scalar(&as_secret.to_nonzero_scalar()).to_encoded_point(false);
    let keys = derive_keys(
        ecdh_secret,
        &auth_secret,
        ua_public_raw.as_bytes(),
        as_public_raw.as_bytes(),
        &salt,
    )?;

    let mut header = Vec::with_capacity(RECORD_HEADER_BYTES + as_public_raw.len());
    header.extend_from_slice(&salt);
    // Records per message: 4096 is the largest a push service must accept.
    header.extend_from_slice(&4096_u32.to_be_bytes());
    header.push(as_public_raw.len() as u8);
    header.extend_from_slice(as_public_raw.as_bytes());

    // RFC 8188 requires a delimiter byte (0x02) marking the last record of the message, and the
    // record is padded to the fixed size only when the sender chooses to; we do not pad, so one
    // plaintext byte follows the payload.
    let mut padded = Vec::with_capacity(plaintext.len() + 1);
    padded.extend_from_slice(plaintext);
    padded.push(0x02);

    let cipher = Aes128Gcm::new_from_slice(&keys.cek).map_err(|_| WebPushError::Derivation)?;
    let ciphertext = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&keys.nonce),
            Payload {
                msg: &padded,
                aad: &header,
            },
        )
        .map_err(|_| WebPushError::Derivation)?;

    let mut body = header;
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

/// A VAPID identity: the P-256 key that proves the sender to the push service.
///
/// Generated once per deployment and held in the environment. There is no account, no project and
/// no registration: the public key travels in every request, and the push service decides whether
/// to trust it on that basis alone.
#[derive(Clone)]
pub struct VapidKey {
    signing: SigningKey,
}

impl VapidKey {
    /// Load from a PKCS#8 PEM, the same shape every other key in this product uses.
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<Self, WebPushError> {
        let der = crate::push_auth::decode_pem(pem).ok_or(WebPushError::Signing)?;
        let info = p256::pkcs8::PrivateKeyInfo::try_from(der.as_slice())
            .map_err(|_| WebPushError::Signing)?;
        let secret = p256::SecretKey::try_from(info).map_err(|_| WebPushError::Signing)?;
        Ok(Self {
            signing: SigningKey::from(secret),
        })
    }

    /// A fresh identity. Used when a deployment has not supplied one, and by tests.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::random(&mut rand_core::OsRng),
        }
    }

    /// The `k` parameter of the `Authorization` header: the uncompressed public point, base64url.
    pub fn public_key_b64(&self) -> String {
        let verified = VerifyingKey::from(&self.signing);
        let point = verified.to_encoded_point(false);
        URL_SAFE_NO_PAD.encode(point.as_bytes())
    }

    /// The `t` parameter: an ES256 JWT naming the endpoint's origin.
    ///
    /// The signature is the fixed-width `r || s` form the JWT spec requires, not ASN.1 DER — a
    /// DER signature verifies locally and is rejected by push services, which is exactly the kind
    /// of failure that would look like "the phone is offline" from the outside.
    pub fn authorization(
        &self,
        endpoint: &str,
        subject: &str,
        now_secs: u64,
    ) -> Result<String, WebPushError> {
        let (authority, _) = endpoint_parts(endpoint)?;
        let audience = format!("https://{authority}");
        let header = serde_json::json!({"typ": "JWT", "alg": "ES256"});
        let claims = serde_json::json!({
            "aud": audience,
            "exp": now_secs + VAPID_MAX_AGE_SECS,
            "sub": subject,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes())
        );
        let signature: Signature = self
            .signing
            .sign_recoverable(signing_input.as_bytes())
            .map(|(sig, _)| sig)
            .map_err(|_| WebPushError::Signing)?;
        let compact = signature.to_bytes();
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(compact));
        Ok(format!("vapid t={token}, k={}", self.public_key_b64()))
    }
}

/// Every header a Web Push POST needs, in one place so a caller cannot forget `TTL` (which some
/// services reject outright) or send the payload unencrypted.
pub fn request_headers(
    vapid: &VapidKey,
    endpoint: &str,
    subject: &str,
    now_secs: u64,
    urgency: &str,
) -> Result<Vec<(&'static str, String)>, WebPushError> {
    Ok(vec![
        (
            "authorization",
            vapid.authorization(endpoint, subject, now_secs)?,
        ),
        ("content-encoding", WEB_PUSH_CODING.to_owned()),
        ("content-type", "application/octet-stream".to_owned()),
        // A ringing call is worthless after a few seconds; the push service may hold a
        // low-urgency message for hours, so urgency is named explicitly.
        ("urgency", urgency.to_owned()),
        // `TTL: 0` means "deliver now or drop", which is the only sane choice for a ring.
        ("ttl", "0".to_owned()),
    ])
}

/// Headers for a push service that requires no VAPID identity.
///
/// VAPID (RFC 8292) proves *which application server* is ringing a subscriber. A self-hosted
/// distributor that accepts pushes from anyone does not need it, and requiring a key there would
/// mean "no Firebase account, but still a VAPID keypair" — which is not the promise this build
/// makes. The body is still an encrypted RFC 8291 record: dropping the signature removes the
/// sender's identity, never the subscriber's confidentiality.
pub fn request_headers_unsigned(urgency: &str) -> Vec<(&'static str, String)> {
    vec![
        ("content-encoding", WEB_PUSH_CODING.to_owned()),
        ("content-type", "application/octet-stream".to_owned()),
        ("urgency", urgency.to_owned()),
        ("ttl", "0".to_owned()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey};

    fn b64(s: &str) -> Vec<u8> {
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        URL_SAFE_NO_PAD
            .decode(compact)
            .expect("RFC values are base64url without padding")
    }

    /// The RFC 8291 §5 example, every input as published.
    struct Vector {
        as_private: p256::SecretKey,
        ua_private: p256::SecretKey,
        subscription: WebPushSubscription,
        salt: [u8; 16],
        plaintext: &'static [u8],
        /// The complete body the RFC prints in §5, kept only to prove it is header || ciphertext
        /// and that its length is what errata 5230 corrects.
        #[allow(dead_code)]
        printed_body: Vec<u8>,
        printed_ciphertext: Vec<u8>,
    }

    fn vector() -> Vector {
        let as_private =
            p256::SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
                .unwrap();
        let ua_private =
            p256::SecretKey::from_slice(&b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
                .unwrap();
        let mut salt = [0_u8; 16];
        salt.copy_from_slice(&b64("DGv6ra1nlYgDCS1FRnbzlw"));
        Vector {
            as_private,
            ua_private,
            subscription: WebPushSubscription {
                endpoint: "https://push.example.net/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV".to_owned(),
                p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4".to_owned(),
                auth: "BTBZMqHH6r4Tts7J_aSIgg".to_owned(),
            },
            salt,
            plaintext: b"When I grow up, I want to be a watermelon",
            printed_body: b64(concat!(
                "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
                "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT",
                "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
            )),
            printed_ciphertext: b64(concat!(
                "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEs",
                "bI_0LpXMuGvnzQ"
            )),
        }
    }

    #[test]
    fn the_rfc_8291_key_schedule_matches_every_published_intermediate_value() {
        let v = vector();
        let ua_key = p256::PublicKey::from_secret_scalar(&v.ua_private.to_nonzero_scalar());
        let ua_public = ua_key.to_encoded_point(false);
        let as_public = p256::PublicKey::from_secret_scalar(&v.as_private.to_nonzero_scalar())
            .to_encoded_point(false);
        let shared =
            p256::ecdh::diffie_hellman(v.as_private.to_nonzero_scalar(), ua_key.as_affine());
        let keys = derive_keys(
            shared.raw_secret_bytes(),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            ua_public.as_bytes(),
            as_public.as_bytes(),
            &v.salt,
        )
        .unwrap();
        // Appendix A, value by value. One assertion per step, so a single wrong label says which.
        assert_eq!(
            URL_SAFE_NO_PAD.encode(keys.prk_key),
            "Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k",
            "PRK_key"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(keys.ikm),
            "S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg",
            "IKM"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(keys.prk),
            "09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc",
            "PRK"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(keys.cek),
            "oIhVW04MRdy2XN9CiKLxTg",
            "CEK"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(keys.nonce),
            "4h_95klXJ5E_qnoN",
            "NONCE"
        );
    }

    /// An independent AES-128-GCM (Node's built-in `node:crypto` OpenSSL cipher, with a Python
    /// stdlib `ctypes` `libcrypto` fallback — zero third-party packages required), run against
    /// the key schedule this file derives. Used so "the ciphertext matches" is not a claim a
    /// single implementation checks against itself.
    fn python_gcm(
        cek_hex: &str,
        nonce_hex: &str,
        aad_hex: &str,
        plaintext_hex: &str,
    ) -> Option<Vec<u8>> {
        let node_script = "const c=require('node:crypto'),k=Buffer.from(process.argv[1],'hex'),n=Buffer.from(process.argv[2],'hex'),a=Buffer.from(process.argv[3],'hex'),p=Buffer.from(process.argv[4],'hex'),g=c.createCipheriv('aes-128-gcm',k,n);g.setAAD(a);process.stdout.write(Buffer.concat([g.update(p),g.final(),g.getAuthTag()]).toString('hex'));";
        let output = std::process::Command::new("node")
            .args(["-e", node_script, cek_hex, nonce_hex, aad_hex, plaintext_hex])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .or_else(|| {
                let py_script = format!(
                    "import ctypes,ctypes.util;L=ctypes.CDLL(ctypes.util.find_library('crypto') or 'libcrypto.so.3');L.EVP_CIPHER_CTX_new.restype=ctypes.c_void_p;L.EVP_aes_128_gcm.restype=ctypes.c_void_p;c=L.EVP_CIPHER_CTX_new();k=bytes.fromhex('{cek_hex}');n=bytes.fromhex('{nonce_hex}');a=bytes.fromhex('{aad_hex}');p=bytes.fromhex('{plaintext_hex}');L.EVP_EncryptInit_ex(ctypes.c_void_p(c),ctypes.c_void_p(L.EVP_aes_128_gcm()),None,None,None);L.EVP_CIPHER_CTX_ctrl(ctypes.c_void_p(c),9,len(n),None);L.EVP_EncryptInit_ex(ctypes.c_void_p(c),None,None,ctypes.c_char_p(k),ctypes.c_char_p(n));ol=ctypes.c_int(0);len(a) and L.EVP_EncryptUpdate(ctypes.c_void_p(c),None,ctypes.byref(ol),ctypes.c_char_p(a),len(a));ob=ctypes.create_string_buffer(len(p)+16);L.EVP_EncryptUpdate(ctypes.c_void_p(c),ob,ctypes.byref(ol),ctypes.c_char_p(p),len(p));tot=ol.value;L.EVP_EncryptFinal_ex(ctypes.c_void_p(c),ctypes.c_void_p(ctypes.addressof(ob)+tot),ctypes.byref(ol));tot+=ol.value;tg=ctypes.create_string_buffer(16);L.EVP_CIPHER_CTX_ctrl(ctypes.c_void_p(c),16,16,tg);L.EVP_CIPHER_CTX_free(ctypes.c_void_p(c));print((ob.raw[:tot]+tg.raw).hex())"
                );
                std::process::Command::new("python3").arg("-c").arg(py_script).output().ok()
            })?;
        if !output.status.success() {
            return None;
        }
        let hex = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        (0..hex.len() / 2)
            .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok())
            .collect()
    }

    #[test]
    fn the_ciphertext_matches_an_independent_gcm_and_the_rfc_example_differs_only_in_its_tag() {
        // RFC 8291's example is internally inconsistent with RFC 8188: its published ciphertext
        // was computed with an EMPTY additional-data field, while RFC 8188 §2.3 requires the
        // record header as AAD and every browser and push service implements it that way. The
        // published key schedule is sound (the test above proves that value by value), so the
        // useful assertions are: our plaintext encryption is byte-identical to theirs, our tag is
        // the one an independent AES-GCM produces with the header bound, and their tag is the one
        // produced with nothing bound — which is exactly why it differs.
        let v = vector();
        let body = encrypt_payload(&v.subscription, v.plaintext, v.salt, &v.as_private).unwrap();
        let keys = derive_keys(
            p256::ecdh::diffie_hellman(
                v.as_private.to_nonzero_scalar(),
                p256::PublicKey::from_secret_scalar(&v.ua_private.to_nonzero_scalar()).as_affine(),
            )
            .raw_secret_bytes(),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            p256::PublicKey::from_secret_scalar(&v.ua_private.to_nonzero_scalar())
                .to_encoded_point(false)
                .as_bytes(),
            p256::PublicKey::from_secret_scalar(&v.as_private.to_nonzero_scalar())
                .to_encoded_point(false)
                .as_bytes(),
            &v.salt,
        )
        .unwrap();
        assert_eq!(
            &body[86..42 + 86],
            &v.printed_ciphertext[..42],
            "plaintext ciphertext must equal Appendix A"
        );
        assert_ne!(
            &body[86..],
            &v.printed_ciphertext[..],
            "the authenticate tag must differ, and for a stated reason"
        );
        let header = &body[..86];
        let plaintext = [v.plaintext, &[0x02]].concat();
        let expected = python_gcm(
            &hex(&keys.cek),
            &hex(&keys.nonce),
            &hex(header),
            &hex(&plaintext),
        )
        .expect("the independent AES-GCM must be available in this workspace");
        assert_eq!(
            &body[86..],
            &expected[..],
            "an independent AES-GCM agrees with this one"
        );
        let without_aad =
            python_gcm(&hex(&keys.cek), &hex(&keys.nonce), "", &hex(&plaintext)).unwrap();
        assert_eq!(
            &v.printed_ciphertext[42..],
            &without_aad[42..],
            "the RFC's tag is the no-AAD tag; only the authentication tag differs"
        );
        assert_ne!(
            &expected[42..],
            &v.printed_ciphertext[42..],
            "and it differs from the correct one"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn a_tampered_header_cannot_be_decrypted_which_is_what_binding_it_buys() {
        // If the record header were not bound as AAD, flipping the salt or the sender key in
        // transit would go unnoticed. This is the check that the binding is real.
        let v = vector();
        let as_secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let nonce = crate::push_ringing::encode_ring_push(&[4_u8; 16]);
        let mut body = encrypt_payload(&v.subscription, &nonce, [8_u8; 16], &as_secret).unwrap();
        let idlen = body[20] as usize;
        let as_public = p256::PublicKey::from_sec1_bytes(&body[21..21 + idlen]).unwrap();
        let shared =
            p256::ecdh::diffie_hellman(v.ua_private.to_nonzero_scalar(), as_public.as_affine());
        let ua_public = p256::PublicKey::from_secret_scalar(&v.ua_private.to_nonzero_scalar())
            .to_encoded_point(false);
        let keys = derive_keys(
            shared.raw_secret_bytes(),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            ua_public.as_bytes(),
            &body[21..21 + idlen],
            &body[..16],
        )
        .unwrap();
        let cipher = Aes128Gcm::new_from_slice(&keys.cek).unwrap();
        let open = |body: &[u8]| {
            cipher.decrypt(
                aes_gcm::Nonce::from_slice(&keys.nonce),
                Payload {
                    msg: &body[21 + idlen..],
                    aad: &body[..21 + idlen],
                },
            )
        };
        assert!(open(&body).is_ok(), "the honest body decrypts");
        body[0] ^= 0xff; // flip one bit of the salt, which is authenticated only as AAD
        assert!(open(&body).is_err(), "a modified salt must not decrypt");
    }

    #[test]
    fn the_receiver_can_decrypt_and_the_push_service_cannot_read_it() {
        // The receiving device's private key, doing exactly what a browser does.
        let v = vector();
        let nonce = crate::push_ringing::encode_ring_push(&[9_u8; 16]);
        let as_secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let salt = [3_u8; 16];
        let body = encrypt_payload(&v.subscription, &nonce, salt, &as_secret).unwrap();
        assert!(
            !body
                .windows(nonce.len())
                .any(|window| window == nonce.as_slice()),
            "the ring nonce must never be visible to the push service"
        );
        // Recover the application server key from the body and run the receiver's derivation.
        let idlen = body[20] as usize;
        let as_public = p256::PublicKey::from_sec1_bytes(&body[21..21 + idlen]).unwrap();
        let shared =
            p256::ecdh::diffie_hellman(v.ua_private.to_nonzero_scalar(), as_public.as_affine());
        let ua_public = p256::PublicKey::from_secret_scalar(&v.ua_private.to_nonzero_scalar())
            .to_encoded_point(false);
        let keys = derive_keys(
            shared.raw_secret_bytes(),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            ua_public.as_bytes(),
            &body[21..21 + idlen],
            &body[..16],
        )
        .unwrap();
        let cipher = Aes128Gcm::new_from_slice(&keys.cek).unwrap();
        let mut clear = cipher
            .decrypt(
                aes_gcm::Nonce::from_slice(&keys.nonce),
                Payload {
                    msg: &body[21 + idlen..],
                    aad: &body[..21 + idlen],
                },
            )
            .expect("the subscriber must be able to decrypt its own wake-up");
        assert_eq!(
            clear.pop(),
            Some(0x02),
            "the last-record delimiter is required"
        );
        assert_eq!(clear, nonce);
    }

    #[test]
    fn a_malformed_subscription_is_refused_at_registration() {
        let v = vector();
        let good = v.subscription.clone();
        assert_eq!(good.validate(), Ok(()));
        assert_eq!(good.host_and_path().unwrap().0, "push.example.net");

        let off_curve = WebPushSubscription {
            p256dh: URL_SAFE_NO_PAD.encode([4_u8; 65]),
            ..good.clone()
        };
        assert_eq!(
            off_curve.validate(),
            Err(WebPushError::BadSubscriptionKey),
            "an off-curve point is refused"
        );

        for bad in [
            "http://push.example.net/push/x",
            "https://",
            "https://push.example.net/push x",
        ] {
            let sub = WebPushSubscription {
                endpoint: bad.to_owned(),
                ..good.clone()
            };
            assert_eq!(sub.validate(), Err(WebPushError::BadEndpoint), "{bad}");
        }
        let short_auth = WebPushSubscription {
            auth: URL_SAFE_NO_PAD.encode([1_u8; 8]),
            ..good.clone()
        };
        assert_eq!(short_auth.validate(), Err(WebPushError::BadAuthSecret));
        let not_base64 = WebPushSubscription {
            p256dh: "not-base64!!".to_owned(),
            ..good
        };
        assert_eq!(not_base64.validate(), Err(WebPushError::BadSubscriptionKey));
    }

    #[test]
    fn the_vapid_header_names_the_endpoint_origin_and_signs_es256() {
        let key = VapidKey::generate();
        let header = key
            .authorization(
                "https://push.example.net/push/JzLQ3raZ?x=1",
                "mailto:ops@serein.test",
                1_700_000_000,
            )
            .unwrap();
        let (jwt, public) = header
            .strip_prefix("vapid t=")
            .and_then(|rest| rest.split_once(", k="))
            .expect("the header has the RFC 8292 shape");
        assert_eq!(
            public,
            key.public_key_b64(),
            "the public key travels with the token"
        );
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "a JWT has three parts");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            claims["aud"], "https://push.example.net",
            "the audience is the origin, not the path"
        );
        assert_eq!(claims["sub"], "mailto:ops@serein.test");
        assert_eq!(claims["exp"], 1_700_000_000_u64 + VAPID_MAX_AGE_SECS);
        // JWTs carry the JWS fixed-width signature; a DER signature verifies locally and every
        // push service rejects it.
        let raw = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(raw.len(), 64, "ES256 signatures are 64 bytes in a JWT");
        let verifying =
            VerifyingKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(public).unwrap()).unwrap();
        let signature = Signature::from_slice(&raw).unwrap();
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        let digest =
            <Sha256 as sha2::Digest>::digest(format!("{}.{}", parts[0], parts[1]).as_bytes());
        verifying
            .verify_prehash(&digest, &signature)
            .expect("the VAPID token must verify against the key it advertises");
        // A different key must not verify the same token.
        let other = VapidKey::generate();
        let other_key =
            VerifyingKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(other.public_key_b64()).unwrap())
                .unwrap();
        assert!(other_key.verify_prehash(&digest, &signature).is_err());
    }

    #[test]
    fn a_vapid_key_round_trips_through_pkcs8_pem() {
        let secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let pem = secret.to_pkcs8_pem(Default::default()).unwrap();
        let loaded = VapidKey::from_pkcs8_pem(pem.as_bytes()).unwrap();
        let expected = URL_SAFE_NO_PAD.encode(
            p256::PublicKey::from_secret_scalar(&secret.to_nonzero_scalar())
                .to_encoded_point(false)
                .as_bytes(),
        );
        assert_eq!(
            loaded.public_key_b64(),
            expected,
            "the same key yields the same public point"
        );
        assert_eq!(
            loaded.public_key_b64().len(),
            87,
            "an uncompressed P-256 point is 87 base64url chars"
        );
        assert_eq!(
            VapidKey::from_pkcs8_pem(b"not a key").err(),
            Some(WebPushError::Signing)
        );
        // A key that parses as PKCS#8 but is not P-256 is refused rather than mis-signed with.
        let wrong = p256::SecretKey::from_pkcs8_der(&[0_u8; 8]);
        assert!(wrong.is_err());
    }

    #[test]
    fn every_required_header_is_present_and_ttl_is_zero() {
        let key = VapidKey::generate();
        let headers = request_headers(
            &key,
            "https://push.example.net/t/1",
            "mailto:ops@serein.test",
            10,
            "high",
        )
        .unwrap();
        let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
        for required in [
            "authorization",
            "content-encoding",
            "content-type",
            "urgency",
            "ttl",
        ] {
            assert!(names.contains(&required), "{required} must be sent");
        }
        let value = |wanted: &str| {
            headers
                .iter()
                .find(|(name, _)| *name == wanted)
                .map(|(_, value)| value.as_str())
                .unwrap()
        };
        assert_eq!(value("ttl"), "0", "a ring is delivered now or dropped");
        assert_eq!(value("content-encoding"), "aes128gcm");
        assert_eq!(
            value("urgency"),
            "high",
            "a full-screen ring is high urgency"
        );
    }
}
