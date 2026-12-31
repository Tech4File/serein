//! Push provider authentication: the parts that can be decided and tested without a network.
//!
//! Waking a phone means talking to Apple or Google, and both make the *server* prove who it
//! is before they will carry anything. That proof is a short-lived signed token, and getting
//! it wrong has a specific failure shape: the provider returns 401/403, the wake-up never
//! happens, and the phone stays silent while the server's own logs say "delivered". So the
//! token rules live here, in the shared core, where they can be tested exhaustively:
//!
//! * **APNs** uses a JWT (`{"alg":"ES256","kid":…}`, `{"iss":…,"iat":…}`) signed with an
//!   Apple-issued P-256 key. Tokens must be refreshed no more often than every 20 minutes
//!   and no less often than every 60; a token older than an hour is rejected, and minting one
//!   too frequently draws `429 TooManyProviderTokenUpdates`. Both edges are errors, so the
//!   refresh window is bounded on both sides here rather than left to a timer someone writes
//!   later.
//!
//! * **FCM** (HTTP v1) uses an OAuth2 access token derived from a service-account key. Google
//!   issues that as an RS256 JWT assertion exchanged at Google's token endpoint for a bearer
//!   token with a stated lifetime. The refresh rule is the same shape: reuse until shortly
//!   before expiry, then mint exactly one new token.
//!
//! Nothing in this module performs I/O, reads a clock, or knows a credential. It takes facts
//! and returns a decision, so the "when do we mint" question has one answer in one place and
//! can be tested without pretending to be Apple.
//!
//! The private keys themselves never live here: [`TokenRelease`] only says whether the caller
//! may sign, and the caller holds the key. That keeps a copy of a provider credential out of
//! any struct that gets logged, cloned or serialised.

/// APNs will not accept a token whose `iat` is older than this. Apple documents the validity
/// window as one hour; the constant is the upper bound the client must respect.
pub const APNS_TOKEN_MAX_AGE_MS: u64 = 60 * 60 * 1000;

/// Minting a new APNs token more often than this draws `429 TooManyProviderTokenUpdates`.
pub const APNS_TOKEN_MIN_REFRESH_INTERVAL_MS: u64 = 20 * 60 * 1000;

/// Refresh this long before the one-hour edge. A token that expires mid-flight fails a real
/// call, so the client retires it while it still works.
pub const APNS_TOKEN_REFRESH_EARLY_MS: u64 = 5 * 60 * 1000;

/// FCM access tokens are documented as valid for about an hour. The exact lifetime comes back
/// in the token response, but a bare `expires_in` that is implausibly long must not be trusted
/// as "keep using this forever".
pub const FCM_MAX_TOKEN_LIFETIME_MS: u64 = 60 * 60 * 1000;

/// Retire an FCM access token this long before it expires.
pub const FCM_REFRESH_EARLY_MS: u64 = 5 * 60 * 1000;

/// The narrowest lifetime we will accept from FCM. A provider that answers with a token valid
/// for seconds would otherwise put the server into a mint-per-request loop that looks, from
/// the outside, exactly like abuse.
pub const FCM_MIN_TOKEN_LIFETIME_MS: u64 = 60 * 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenError {
    /// A required configuration value is missing or empty.
    Missing(&'static str),
    /// A configuration value is present but cannot be what it claims to be.
    Malformed(&'static str),
    /// The provider stated a lifetime that is not usable.
    ImplausibleLifetime,
    /// Asked to mint a token that would be refused for being too fresh or too old.
    RefreshWindowViolated,
}

impl TokenError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing(field) => field,
            Self::Malformed(field) => field,
            Self::ImplausibleLifetime => "implausible_token_lifetime",
            Self::RefreshWindowViolated => "refresh_window_violated",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Missing(_) => "push provider configuration is incomplete",
            Self::Malformed(_) => "push provider configuration is malformed",
            Self::ImplausibleLifetime => "push provider stated an unusable token lifetime",
            Self::RefreshWindowViolated => "push provider token would be refused by the provider",
        }
    }
}

/// Whether the caller may sign a fresh token right now, given the age of the one in hand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenRelease {
    /// No token in hand: mint one.
    Mint,
    /// The token in hand is still inside its window: reuse it.
    Reuse,
    /// The token in hand is too old to be accepted: mint a replacement.
    MintExpired,
    /// The token in hand is still valid, but a new one was minted so recently that the
    /// provider would treat this as abuse. Reuse what is in hand.
    ReuseTooFresh,
}

impl TokenRelease {
    /// True when the caller must sign a new token.
    pub fn should_mint(self) -> bool {
        matches!(self, Self::Mint | Self::MintExpired)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Reuse => "reuse",
            Self::MintExpired => "mint_expired",
            Self::ReuseTooFresh => "reuse_too_fresh",
        }
    }
}

/// Decide whether an APNs provider token may be minted, reused, or must be replaced.
///
/// `age_ms` is how long ago the token in hand was minted; `None` means there is no token.
///
/// The two edges are deliberately different answers. Past the one-hour limit the token is
/// useless and *must* be replaced. Inside the 20-minute floor a replacement would be refused by
/// APNs, so the older token is kept even though it is nearing the end of its life — unless it
/// is already past the hard limit, in which case there is nothing left to keep and the caller is
/// told plainly that its refresh schedule is broken rather than being handed a token that will
/// fail.
pub fn apns_token_release(age_ms: Option<u64>) -> Result<TokenRelease, TokenError> {
    let Some(age) = age_ms else {
        return Ok(TokenRelease::Mint);
    };
    if age >= APNS_TOKEN_MAX_AGE_MS {
        // Both rules apply at once and they disagree; that is a bug in the refresh schedule,
        // not something to paper over.
        if age < APNS_TOKEN_MIN_REFRESH_INTERVAL_MS {
            return Err(TokenError::RefreshWindowViolated);
        }
        return Ok(TokenRelease::MintExpired);
    }
    if age < APNS_TOKEN_MIN_REFRESH_INTERVAL_MS {
        return Ok(TokenRelease::ReuseTooFresh);
    }
    if age + APNS_TOKEN_REFRESH_EARLY_MS >= APNS_TOKEN_MAX_AGE_MS {
        return Ok(TokenRelease::MintExpired);
    }
    Ok(TokenRelease::Reuse)
}

/// Decide whether an FCM access token may be minted, reused, or must be replaced.
///
/// `expires_in_ms` is what the token endpoint said. A missing token means mint. A stated
/// lifetime outside `[FCM_MIN_TOKEN_LIFETIME_MS, FCM_MAX_TOKEN_LIFETIME_MS]` is refused rather
/// than clamped: a value that far out is either a provider change or a misread response, and
/// silently believing it would produce an hour of 401s.
pub fn fcm_token_release(
    expires_in_ms: Option<u64>,
    remaining_ms: Option<u64>,
) -> Result<TokenRelease, TokenError> {
    let Some(lifetime) = expires_in_ms else {
        return Ok(TokenRelease::Mint);
    };
    if !(FCM_MIN_TOKEN_LIFETIME_MS..=FCM_MAX_TOKEN_LIFETIME_MS).contains(&lifetime) {
        return Err(TokenError::ImplausibleLifetime);
    }
    let remaining = remaining_ms.ok_or(TokenError::RefreshWindowViolated)?;
    if remaining > lifetime {
        // Time appears to move backwards: the cached deadline is not for this token.
        return Err(TokenError::RefreshWindowViolated);
    }
    if remaining <= FCM_REFRESH_EARLY_MS {
        return Ok(TokenRelease::MintExpired);
    }
    Ok(TokenRelease::Reuse)
}

/// Which push provider a deployment is configured for. Each platform has exactly one route:
/// Apple devices can only be reached through APNs, Google-certified Android devices through
/// FCM. Offering a "choice" would invite a deployment that can wake nobody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderKind {
    Apns,
    /// Firebase Cloud Messaging (HTTP v1). Requires a Google/Firebase project.
    Fcm,
    /// Web Push (RFC 8030/8291/8292). No Google account: any push service that implements the
    /// standards works, including a self-hosted one, and the endpoint is handed to the app by
    /// whatever agent is installed on the phone. This is the dependency-free path.
    WebPush,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::Fcm => "fcm",
            Self::WebPush => "webpush",
        }
    }
}

/// Strip PEM armour and decode the body to DER, for the keys this module hands on.
///
/// Shared so an Apple `.p8`, a Google service-account key and a VAPID key are all read the same
/// way: one armour rule, one failure mode.
pub fn decode_pem(bytes: &[u8]) -> Option<Vec<u8>> {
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

/// APNs static configuration, read once from the environment.
///
/// The key *id* and team *id* are identifiers, not secrets, but they are still configuration:
/// they travel inside the JWT header/claims where anyone holding a captured token can read
/// them. Only the signing key is secret, and it is handled by the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApnsConfig {
    pub team_id: String,
    pub key_id: String,
    pub topic: String,
    /// `true` sends to `api.sandbox.push.apple.com`, which is what a development-signed app
    /// requires. A mismatch here is the classic "pushes work on my machine" bug.
    pub sandbox: bool,
}

impl ApnsConfig {
    pub fn new(
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        topic: impl Into<String>,
        sandbox: bool,
    ) -> Result<Self, TokenError> {
        let config = Self {
            team_id: team_id.into(),
            key_id: key_id.into(),
            topic: topic.into(),
            sandbox,
        };
        config.validate()?;
        Ok(config)
    }

    /// Apple's identifiers are exactly ten alphanumeric characters. Accepting anything else
    /// produces a token APNs rejects, long after the deployment thought it was configured.
    fn validate(&self) -> Result<(), TokenError> {
        for (field, value) in [
            ("apns_team_id", &self.team_id),
            ("apns_key_id", &self.key_id),
        ] {
            if value.is_empty() {
                return Err(TokenError::Missing(field));
            }
            if value.len() != 10 || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(TokenError::Malformed(field));
            }
        }
        // A bundle identifier, optionally with `.voip` for the PushKit topic. The suffix
        // matters: a VoIP push sent to the plain bundle topic is refused, and an alert push
        // sent to the `.voip` topic is refused too.
        if !valid_bundle_topic(&self.topic) {
            return Err(TokenError::Malformed("apns_topic"));
        }
        Ok(())
    }

    /// The host this configuration must talk to.
    pub fn host(&self) -> &'static str {
        if self.sandbox {
            "api.sandbox.push.apple.com"
        } else {
            "api.push.apple.com"
        }
    }

    /// The topic for a VoIP (PushKit) wake-up: the bundle id plus `.voip`.
    ///
    /// Only used when the deployment has configured a VoIP topic. Kept as a function so the
    /// suffix rule exists in exactly one place.
    pub fn voip_topic(&self) -> Result<String, TokenError> {
        if self.topic.ends_with(".voip") {
            return Err(TokenError::Malformed("apns_topic"));
        }
        Ok(format!("{}.voip", self.topic))
    }
}

/// A bundle identifier, optionally suffixed for a push type.
///
/// Deliberately strict: reverse-DNS shape, no spaces, no schemes, bounded length. A topic that
/// merely "looks fine" is how a deployment ends up sending to the wrong app's devices.
fn valid_bundle_topic(topic: &str) -> bool {
    let base = topic.strip_suffix(".voip").unwrap_or(topic);
    if base.is_empty() || base.len() > 255 {
        return false;
    }
    let mut parts = base.split('.');
    let mut count = 0;
    for part in parts.by_ref() {
        count += 1;
        if part.is_empty() || part.len() > 63 {
            return false;
        }
        // Apple's rule in practice: letters, digits, hyphen; no leading hyphen.
        if part.starts_with('-') || part.ends_with('-') {
            return false;
        }
        if !part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    // At least "a.b" so an accidental "serein" does not pass as a topic.
    count >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_apns_token_is_used_and_replaced_at_the_edges() {
        assert_eq!(apns_token_release(None), Ok(TokenRelease::Mint));
        assert_eq!(apns_token_release(Some(0)), Ok(TokenRelease::ReuseTooFresh));
        assert_eq!(
            apns_token_release(Some(APNS_TOKEN_MIN_REFRESH_INTERVAL_MS - 1)),
            Ok(TokenRelease::ReuseTooFresh),
            "minting inside Apple's twenty-minute floor draws a 429"
        );
        assert_eq!(
            apns_token_release(Some(APNS_TOKEN_MIN_REFRESH_INTERVAL_MS)),
            Ok(TokenRelease::Reuse)
        );
        // A token that would expire during a call is retired early, not kept.
        assert_eq!(
            apns_token_release(Some(APNS_TOKEN_MAX_AGE_MS - APNS_TOKEN_REFRESH_EARLY_MS)),
            Ok(TokenRelease::MintExpired)
        );
        assert_eq!(
            apns_token_release(Some(APNS_TOKEN_MAX_AGE_MS)),
            Ok(TokenRelease::MintExpired)
        );
        assert!(TokenRelease::MintExpired.should_mint());
        assert!(!TokenRelease::ReuseTooFresh.should_mint());
    }

    #[test]
    fn an_apns_schedule_that_cannot_satisfy_both_rules_is_an_error_not_a_guess() {
        // If the hard limit were ever configured below the refresh floor, the two rules would
        // contradict each other. Fail loudly rather than emit a token APNs will refuse.
        let age = APNS_TOKEN_MIN_REFRESH_INTERVAL_MS - 1;
        assert_eq!(
            apns_token_release(Some(age + APNS_TOKEN_MAX_AGE_MS)),
            Ok(TokenRelease::MintExpired)
        );
        // The contradictory case only exists if the constants are misordered.
        if APNS_TOKEN_MIN_REFRESH_INTERVAL_MS > APNS_TOKEN_MAX_AGE_MS {
            assert_eq!(
                apns_token_release(Some(APNS_TOKEN_MAX_AGE_MS)),
                Err(TokenError::RefreshWindowViolated)
            );
        }
    }

    #[test]
    fn an_fcm_token_is_reused_until_it_nears_expiry() {
        let hour = 60 * 60 * 1000_u64;
        assert_eq!(fcm_token_release(None, None), Ok(TokenRelease::Mint));
        assert_eq!(
            fcm_token_release(Some(hour), Some(hour)),
            Ok(TokenRelease::Reuse)
        );
        assert_eq!(
            fcm_token_release(Some(hour), Some(FCM_REFRESH_EARLY_MS + 1)),
            Ok(TokenRelease::Reuse)
        );
        assert_eq!(
            fcm_token_release(Some(hour), Some(FCM_REFRESH_EARLY_MS)),
            Ok(TokenRelease::MintExpired)
        );
        assert_eq!(
            fcm_token_release(Some(hour), Some(0)),
            Ok(TokenRelease::MintExpired)
        );
    }

    #[test]
    fn implausible_fcm_lifetimes_and_backwards_clocks_are_refused() {
        assert_eq!(
            fcm_token_release(Some(FCM_MIN_TOKEN_LIFETIME_MS - 1), Some(1000)),
            Err(TokenError::ImplausibleLifetime)
        );
        assert_eq!(
            fcm_token_release(Some(FCM_MAX_TOKEN_LIFETIME_MS + 1), Some(1000)),
            Err(TokenError::ImplausibleLifetime)
        );
        // Remaining longer than the token was ever valid: the cached deadline is not for it.
        assert_eq!(
            fcm_token_release(Some(10 * 60 * 1000), Some(20 * 60 * 1000)),
            Err(TokenError::RefreshWindowViolated)
        );
        // No deadline for a token we claim to hold is also a bug.
        assert_eq!(
            fcm_token_release(Some(10 * 60 * 1000), None),
            Err(TokenError::RefreshWindowViolated)
        );
    }

    #[test]
    fn apns_configuration_must_look_like_apple_identifiers() {
        let ok = ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", "io.serein.chat", true).unwrap();
        assert_eq!(ok.host(), "api.sandbox.push.apple.com");
        assert_eq!(ok.voip_topic().unwrap(), "io.serein.chat.voip");
        assert_eq!(
            ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", "io.serein.chat", false)
                .unwrap()
                .host(),
            "api.push.apple.com"
        );

        assert_eq!(
            ApnsConfig::new("", "ABC123DEFG", "io.serein.chat", true),
            Err(TokenError::Missing("apns_team_id"))
        );
        for bad in ["short", "TOOLONG12345", "DEF123GHI-"] {
            assert_eq!(
                ApnsConfig::new(bad, "ABC123DEFG", "io.serein.chat", true),
                Err(TokenError::Malformed("apns_team_id")),
                "{bad:?} is not a ten-character key"
            );
        }
        for bad in [
            "",
            "serein",
            "io..chat",
            "io.serein.chat ",
            "https://io.serein.chat",
            "io.sere-in.chat-",
            "-io.serein",
        ] {
            assert!(
                matches!(
                    ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", bad, true),
                    Err(TokenError::Malformed("apns_topic"))
                ),
                "{bad:?} must not pass as a bundle topic"
            );
        }
        // The VoIP suffix is accepted on the topic itself, but asking for the VoIP topic of a
        // VoIP topic is a mistake: the caller has mixed up which one it wants.
        let voip =
            ApnsConfig::new("DEF123GHIJ", "ABC123DEFG", "io.serein.chat.voip", true).unwrap();
        assert_eq!(voip.voip_topic(), Err(TokenError::Malformed("apns_topic")));
    }

    #[test]
    fn a_provider_error_never_reads_like_a_success() {
        // The strings are what a log line or a status document shows. They must say what went
        // wrong, because "push failed" with no reason is how a silent phone goes unexplained.
        assert_eq!(TokenError::Missing("apns_key_id").as_str(), "apns_key_id");
        assert_eq!(TokenError::Malformed("apns_topic").as_str(), "apns_topic");
        assert_eq!(
            TokenError::ImplausibleLifetime.message(),
            "push provider stated an unusable token lifetime"
        );
        assert_eq!(ProviderKind::Apns.as_str(), "apns");
        assert_eq!(ProviderKind::Fcm.as_str(), "fcm");
    }
}
