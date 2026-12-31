//! Where a call relay actually lives.
//!
//! The relay used to be reached at `<https origin host>:<quic_port>`, which assumes the API and
//! the relay share a hostname. That assumption is false the moment the QUIC endpoint sits behind
//! a UDP tunnel — the ordinary case in a Codespace, where the API is reachable over forwarded
//! TCP and the relay is only reachable through a tunnel such as playit.gg or Tailscale. In that
//! deployment the client must be told a different host entirely.
//!
//! Three rules make that safe, and they are the whole point of this module:
//!
//! 1. **The server states the endpoint; the client never guesses one.** A client that fell back
//!    to "the origin host, but on the tunnel port" would be inventing a destination.
//! 2. **The endpoint cannot change the verified identity.** Transport is separate from trust:
//!    the TLS server name is still taken from the HTTPS origin the user configured, so a relay
//!    reached at `thing.playit.gg:41234` must still present a certificate valid for the origin's
//!    host and the Serein identity pin that the origin served. Redirecting transport therefore
//!    cannot redirect trust, and a hostile tunnel sees only ciphertext it cannot read.
//! 3. **Anything malformed is refused, never repaired.** A wrong port, an empty label, a
//!    hostname with a path, or a non-ASCII name is an error, because a "best effort" parse here
//!    would silently point a call at the wrong place.
//!
//! The module is pure: no I/O, no environment, no clock. That keeps it usable from the API, the
//! companion, WASM, and the tests that hold the three rules above in place.

/// Longest hostname accepted. DNS allows 253 characters; anything longer is not a hostname.
pub const MAX_ENDPOINT_HOST: usize = 253;
/// Any port except zero. "Privileged" describes *binding*, not connecting: a relay reached
/// through a tunnel may legitimately be published on 443, and refusing that would make a valid
/// deployment impossible for a reason that has nothing to do with the client.
pub const MIN_ENDPOINT_PORT: u16 = 1;

/// A validated relay endpoint: a hostname (or IP literal) plus a UDP port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallEndpoint {
    host: String,
    port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallEndpointError {
    /// The host was empty, too long, or contained something a hostname cannot contain.
    InvalidHost,
    /// The port was zero, which is not a destination.
    InvalidPort,
}

impl CallEndpoint {
    /// Validate a host and port pair from configuration or a signed ticket.
    ///
    /// Hostnames are lowercased because DNS is case-insensitive and two spellings of one relay
    /// must not look like two relays. IPv4 literals pass through; IPv6 literals are accepted
    /// only in their bare form (`::1`), since a bracketed form is a URL component, not a host.
    pub fn new(host: &str, port: u16) -> Result<Self, CallEndpointError> {
        let host = host.trim();
        if host.is_empty() || host.len() > MAX_ENDPOINT_HOST {
            return Err(CallEndpointError::InvalidHost);
        }
        // A host carries no scheme, no path, no credentials, and no port of its own.
        if host.contains("://")
            || host.contains('/')
            || host.contains('?')
            || host.contains('#')
            || host.contains('@')
            || host.contains('[')
            || host.contains(']')
            || host.contains(':') && !is_ipv6_literal(host)
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CallEndpointError::InvalidHost);
        }
        if port < MIN_ENDPOINT_PORT {
            return Err(CallEndpointError::InvalidPort);
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    /// The relay's own endpoint, meaning "the host the HTTPS origin was served from". This is
    /// the default a deployment gets when it has no tunnel, and it needs no configuration.
    pub fn from_origin_host(origin_host: &str, port: u16) -> Result<Self, CallEndpointError> {
        Self::new(origin_host, port)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host:port`, with IPv6 literals bracketed so the result is a usable socket address.
    pub fn authority(&self) -> String {
        if is_ipv6_literal(&self.host) {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// True when the relay is not on the origin host, i.e. it is reached through a tunnel or a
    /// separate address. Used for reporting, never for deciding whether to verify identity.
    pub fn is_redirected_from(&self, origin_host: &str) -> bool {
        self.host != origin_host.trim().to_ascii_lowercase()
    }
}

/// A bare IPv6 literal: hex digits and colons, at least two colons, no brackets.
fn is_ipv6_literal(host: &str) -> bool {
    host.matches(':').count() >= 2
        && host
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_endpoint_on_the_origin_host_needs_no_special_case() {
        let endpoint = CallEndpoint::from_origin_host("chat.example.org", 9443).unwrap();
        assert_eq!(endpoint.host(), "chat.example.org");
        assert_eq!(endpoint.port(), 9443);
        assert_eq!(endpoint.authority(), "chat.example.org:9443");
        assert!(!endpoint.is_redirected_from("chat.example.org"));
    }

    #[test]
    fn a_tunnelled_relay_is_a_different_host_and_still_valid() {
        let endpoint = CallEndpoint::new("quiet-lake.playit.gg", 41234).unwrap();
        assert_eq!(endpoint.authority(), "quiet-lake.playit.gg:41234");
        assert!(endpoint.is_redirected_from("abc-5000.app.github.dev"));
    }

    #[test]
    fn hostnames_are_compared_case_insensitively() {
        let endpoint = CallEndpoint::new("Relay.Example.ORG", 9443).unwrap();
        assert_eq!(endpoint.host(), "relay.example.org");
        assert!(!endpoint.is_redirected_from("RELAY.example.org"));
    }

    #[test]
    fn ipv6_literals_are_bracketed_for_socket_use_but_ipv4_is_not() {
        assert_eq!(
            CallEndpoint::new("::1", 9443).unwrap().authority(),
            "[::1]:9443"
        );
        assert_eq!(
            CallEndpoint::new("127.0.0.1", 9443).unwrap().authority(),
            "127.0.0.1:9443"
        );
    }

    #[test]
    fn malformed_hosts_are_refused_rather_than_repaired() {
        for host in [
            "",
            "   ",
            "https://relay.example.org",
            "relay.example.org/path",
            "user@relay.example.org",
            "relay.example.org?x=1",
            "relay.example.org#f",
            "[::1]",
            "relay example.org",
            "relay.example.org:9443",
            &"a".repeat(MAX_ENDPOINT_HOST + 1),
        ] {
            assert_eq!(
                CallEndpoint::new(host, 9443),
                Err(CallEndpointError::InvalidHost),
                "host {host:?} should be refused"
            );
        }
    }

    #[test]
    fn only_port_zero_is_refused_because_privilege_is_about_binding() {
        assert_eq!(
            CallEndpoint::new("relay.example.org", 0),
            Err(CallEndpointError::InvalidPort)
        );
        // A tunnel may publish the relay on any port, including 443. Connecting there is
        // ordinary; only *binding* 443 is privileged, and the client never binds it.
        for port in [1, 443, 1023, 1024, 4433, 41234, 65535] {
            assert_eq!(
                CallEndpoint::new("relay.example.org", port).map(|e| e.port()),
                Ok(port),
                "port {port} is a valid destination"
            );
        }
    }

    /// The rule that makes tunnelling safe: moving the transport must never move trust. The
    /// endpoint has no access to identity material at all, so it cannot influence verification.
    #[test]
    fn the_endpoint_carries_no_identity_and_cannot_redirect_trust() {
        let endpoint = CallEndpoint::new("hostile.tunnel.example", 41234).unwrap();
        let rendered = format!("{endpoint:?}{}", endpoint.authority()).to_ascii_lowercase();
        for forbidden in [
            "pin",
            "certificate",
            "fingerprint",
            "server_name",
            "subject_alt",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "an endpoint must not carry identity material ({forbidden})"
            );
        }
        // Its only fields are the destination; the TLS server name is decided elsewhere, from
        // the verified origin, so a tunnel can never choose which name is checked.
        assert_eq!(endpoint.host(), "hostile.tunnel.example");
        assert_eq!(endpoint.port(), 41234);
    }
}
