//! Relay URL validation. Registered relays are URLs this service will
//! open outbound WebSockets to, which makes the register endpoint a
//! server-side request forgery surface: without these checks a client
//! could point the watcher at link-local metadata services, the
//! compose-internal network, or arbitrary ports on localhost.
//!
//! Policy: `wss` only, DNS-name hosts only (no IP literals), port 443
//! only, no userinfo — and every address the name resolves to must be
//! globally routable. Resolution is re-checked at every connect, not
//! just at registration, so a DNS rebind after registration doesn't
//! reach the internal network either.

use std::net::IpAddr;

use url::Url;

/// Syntactic validation only. Returns the normalized URL string used
/// as the store's relay key. Callers that are about to connect (or
/// register) must also pass the result through [`resolves_publicly`].
pub fn normalize_relay_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("{raw:?}: {e}"))?;
    if parsed.scheme() != "wss" {
        return Err(format!("{raw:?}: scheme must be wss"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{raw:?}: userinfo is not allowed"));
    }
    if parsed.fragment().is_some() || parsed.query().is_some() {
        return Err(format!("{raw:?}: query and fragment are not allowed"));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(_) => return Err(format!("{raw:?}: IP-literal hosts are not allowed")),
        None => return Err(format!("{raw:?}: missing host")),
    };
    // A single label ("localhost", a bare container name on the compose
    // network) is exactly what the resolve check exists to refuse, but
    // rejecting it here gives an honest error instead of a resolver one.
    if !host.contains('.') {
        return Err(format!("{raw:?}: host must be a fully qualified domain name"));
    }
    // A trailing dot would technically anchor the name, but accepting
    // both spellings would store the same relay under two keys, and a
    // name that is NOT anchored must never be — search-domain expansion
    // on the resolver could quietly turn it into an internal name.
    if host.ends_with('.') {
        return Err(format!("{raw:?}: host must not end with a dot"));
    }
    if parsed.port().is_some() && parsed.port() != Some(443) {
        return Err(format!("{raw:?}: port must be 443"));
    }
    let path = match parsed.path() {
        "" | "/" => "",
        other => other,
    };
    Ok(format!("wss://{host}{path}"))
}

/// The host of a URL [`normalize_relay_url`] produced. Two of the
/// capacity caps are host-keyed and group URLs through this: the
/// per-device cap counts distinct hosts a device may name, and the
/// per-host cap bounds how many distinct URLs any one host may
/// accumulate — `wss://a.com/1` through `wss://a.com/50` are fifty
/// sockets against the URL-denominated global cap, but this grouping
/// is what stops one host minting paths to amplify itself across the
/// whole global budget.
pub fn relay_host(normalized: &str) -> &str {
    let rest = normalized.strip_prefix("wss://").unwrap_or(normalized);
    rest.split('/').next().unwrap_or(rest)
}

/// Test seam for the resolver: tests must not depend on the network,
/// and the caps/ordering tests need to observe WHICH names were
/// looked up (and how often) without a real lookup happening. The
/// stub replaces ONLY the lookup — it returns addresses, and the
/// caller's `is_global` filter still judges them, so the load-bearing
/// refusal ("resolves to a private address") stays on the tested path
/// even under the stub. Hosts not installed fail as unresolvable.
/// Thread-local because `#[tokio::test]` runs on a current-thread
/// runtime.
#[cfg(test)]
pub(crate) mod stub_resolver {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    /// Installed answers by host, plus the lookups seen since install.
    type StubState = (BTreeMap<String, Vec<IpAddr>>, Vec<String>);

    thread_local! {
        static STUB: RefCell<Option<StubState>> = const { RefCell::new(None) };
    }

    /// A stand-in globally routable address (example.com's).
    pub const PUBLIC_ADDR: IpAddr =
        IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));

    /// Install the stub with the set of hosts that should resolve to
    /// one public address. Clears any recorded lookups.
    pub fn install(public_hosts: &[&str]) {
        let entries: Vec<(&str, Vec<IpAddr>)> =
            public_hosts.iter().map(|h| (*h, vec![PUBLIC_ADDR])).collect();
        install_with(&entries);
    }

    /// Install the stub with explicit addresses per host — how a test
    /// makes a name resolve to a private address and proves the
    /// `is_global` filter refuses it. Clears any recorded lookups.
    pub fn install_with(entries: &[(&str, Vec<IpAddr>)]) {
        STUB.with(|stub| {
            *stub.borrow_mut() = Some((
                entries.iter().map(|(h, addrs)| (h.to_string(), addrs.clone())).collect(),
                Vec::new(),
            ));
        });
    }

    /// The hosts looked up since `install`, in order.
    pub fn lookups() -> Vec<String> {
        STUB.with(|stub| {
            stub.borrow().as_ref().map(|(_, seen)| seen.clone()).unwrap_or_default()
        })
    }

    /// The stubbed LOOKUP result alone — no verdict: the caller falls
    /// through to the same empty-answer and `is_global` checks the
    /// real resolver's answers face. `None` when no stub is installed
    /// (the real resolver runs).
    pub(super) fn resolve(host: &str) -> Option<Result<Vec<IpAddr>, String>> {
        STUB.with(|stub| {
            let mut stub = stub.borrow_mut();
            let (hosts, seen) = stub.as_mut()?;
            seen.push(host.to_string());
            Some(match hosts.get(host) {
                Some(addrs) => Ok(addrs.clone()),
                None => Err(format!("{host}: does not resolve")),
            })
        })
    }
}

/// Resolve the URL's host and require every answer to be globally
/// routable. Returns the resolved addresses so a connect path can dial
/// exactly what was vetted.
pub async fn resolves_publicly(normalized: &str) -> Result<Vec<IpAddr>, String> {
    let host = Url::parse(normalized)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .ok_or_else(|| format!("{normalized:?} is not a normalized relay URL"))?;
    let addrs = lookup_addrs(&host).await?;
    if addrs.is_empty() {
        return Err(format!("{host}: resolves to no addresses"));
    }
    for addr in &addrs {
        if !is_global(addr) {
            // The address itself stays out of the error: it names the
            // operator's internal topology to the caller.
            return Err(format!("{host}: resolves to a non-public address"));
        }
    }
    Ok(addrs)
}

/// The lookup alone — stub or real DNS — with no judgement attached:
/// [`resolves_publicly`] applies the empty-answer and `is_global`
/// checks to whatever this returns, so tests exercising the stub still
/// exercise the filter.
async fn lookup_addrs(host: &str) -> Result<Vec<IpAddr>, String> {
    #[cfg(test)]
    if let Some(stubbed) = stub_resolver::resolve(host) {
        return stubbed;
    }
    // A resolver that hangs must not hang the request handler with it:
    // an unbounded lookup times out as a failure after five seconds.
    let lookup = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, 443)),
    )
    .await
    .map_err(|_| format!("{host}: did not resolve within 5s"))?;
    Ok(lookup
        .map_err(|e| format!("{host}: does not resolve: {e}"))?
        .map(|sa| sa.ip())
        .collect())
}

/// Globally routable, by exclusion of everything an internal network
/// might answer on. Stable Rust has no `is_global`, so the ranges are
/// spelled out.
fn is_global(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // "This network" 0.0.0.0/8 — the whole block, not just
                // the all-zeros address is_unspecified covers.
                || octets[0] == 0
                || v4.is_broadcast()
                || v4.is_documentation()
                // Multicast 224.0.0.0/4
                || v4.is_multicast()
                // Reserved 240.0.0.0/4
                || octets[0] >= 240
                // IETF protocol assignments 192.0.0.0/24
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                // CGNAT 100.64.0.0/10
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
                // Benchmarking 198.18.0.0/15
                || (octets[0] == 198 && (octets[1] & 0xFE) == 18))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global(&IpAddr::V4(mapped));
            }
            let segments = v6.segments();
            // Transition mechanisms embed an IPv4 address; an internal
            // v4 wrapped in a global-looking v6 prefix must be judged
            // by the v4 it reaches, like to_ipv4_mapped above.
            let embedded = |hi: u16, lo: u16| {
                IpAddr::V4(std::net::Ipv4Addr::new(
                    (hi >> 8) as u8,
                    hi as u8,
                    (lo >> 8) as u8,
                    lo as u8,
                ))
            };
            // NAT64 64:ff9b::/96 — v4 in the last 32 bits.
            if segments[..6] == [0x0064, 0xFF9B, 0, 0, 0, 0] {
                return is_global(&embedded(segments[6], segments[7]));
            }
            // 6to4 2002::/16 — v4 in segments 1-2.
            if segments[0] == 0x2002 {
                return is_global(&embedded(segments[1], segments[2]));
            }
            // Teredo 2001::/32 — client v4 XORed with 0xFFFFFFFF in the
            // last 32 bits. segments[1] == 0 distinguishes Teredo from
            // the 2001:db8::/32 documentation range below, which shares
            // the leading 0x2001.
            if segments[0] == 0x2001 && segments[1] == 0x0000 {
                return is_global(&embedded(!segments[6], !segments[7]));
            }
            // Deprecated IPv4-compatible ::a.b.c.d — v4 in the last 32
            // bits under an all-zero prefix. `::` (unspecified) and
            // `::1` (loopback) share the prefix and are judged below,
            // not decomposed.
            if segments[..6] == [0, 0, 0, 0, 0, 0]
                && !(segments[6] == 0 && segments[7] <= 1)
            {
                return is_global(&embedded(segments[6], segments[7]));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                // Multicast ff00::/8
                || v6.is_multicast()
                // Unique-local fc00::/7
                || (segments[0] & 0xFE00) == 0xFC00
                // Link-local fe80::/10
                || (segments[0] & 0xFFC0) == 0xFE80
                // Site-local fec0::/10 — deprecated (RFC 3879), but
                // deprecation never stopped an internal network from
                // still answering on it.
                || (segments[0] & 0xFFC0) == 0xFEC0
                // Documentation 2001:db8::/32
                || (segments[0] == 0x2001 && segments[1] == 0x0DB8))
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_host_strips_scheme_and_path() {
        assert_eq!(relay_host("wss://relay.example.com"), "relay.example.com");
        assert_eq!(relay_host("wss://relay.example.com/sub/path"), "relay.example.com");
        assert_eq!(
            relay_host(&normalize_relay_url("wss://Relay.Example.com/inbox/").unwrap()),
            "relay.example.com"
        );
    }

    #[test]
    fn normalization_accepts_and_canonicalizes_sane_relays() {
        assert_eq!(
            normalize_relay_url("wss://Nostr.Onym.app").unwrap(),
            "wss://nostr.onym.app"
        );
        assert_eq!(
            normalize_relay_url("wss://relay.example.com/"),
            Ok("wss://relay.example.com".into())
        );
        assert_eq!(
            normalize_relay_url("wss://relay.example.com:443/inbox").unwrap(),
            "wss://relay.example.com/inbox"
        );
    }

    #[test]
    fn normalization_refuses_everything_the_watcher_must_not_dial() {
        for bad in [
            "ws://relay.example.com",          // cleartext
            "https://relay.example.com",       // not a websocket
            "wss://127.0.0.1",                 // IP literal
            "wss://[::1]",                     // IPv6 literal
            "wss://relay.example.com:8080",    // non-443 port
            "wss://user:pw@relay.example.com", // userinfo
            "wss://relay.example.com/x?y=1",   // query
            "wss://localhost",                 // single label
            "wss://push",                      // bare container name
            "wss://relay.example.com.",        // trailing dot
            "wss://",                          // no host
            "not a url",
        ] {
            assert!(normalize_relay_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn global_address_policy_rejects_internal_ranges() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "100.64.0.1",      // CGNAT
            "198.18.0.1",      // benchmarking
            "0.0.0.0",
            "0.0.0.1",       // "this network" 0.0.0.0/8, beyond all-zeros
            "0.255.255.255",
            "224.0.0.251",   // v4 multicast (mDNS)
            "239.255.255.250",
            "240.0.0.1",     // reserved
            "255.255.255.255",
            "192.0.0.8",     // IETF protocol assignments
            "::1",
            "fc00::1",   // ULA
            "fe80::1",   // link-local
            "fec0::1",   // site-local (deprecated, still answered)
            "ff02::1",   // v6 multicast
            "2001:db8::1",
            "::ffff:10.0.0.1", // v4-mapped private
        ] {
            let addr: IpAddr = private.parse().unwrap();
            assert!(!is_global(&addr), "{private}");
        }
        for public in ["1.1.1.1", "142.250.74.110", "2606:4700::1111"] {
            let addr: IpAddr = public.parse().unwrap();
            assert!(is_global(&addr), "{public}");
        }
    }

    /// Transition-mechanism addresses are judged by the IPv4 they
    /// embed: a private v4 wrapped in a global-looking v6 prefix must
    /// not slip past the check.
    #[test]
    fn embedded_ipv4_is_decomposed_and_judged() {
        // NAT64 64:ff9b::/96 — v4 in the last 32 bits.
        assert!(!is_global(&"64:ff9b::10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_global(&"64:ff9b::7f00:1".parse::<IpAddr>().unwrap())); // 127.0.0.1
        assert!(is_global(&"64:ff9b::1.1.1.1".parse::<IpAddr>().unwrap()));
        // 6to4 2002::/16 — v4 in segments 1-2. 10.0.0.1 = 0a00:0001.
        assert!(!is_global(&"2002:a00:1::".parse::<IpAddr>().unwrap()));
        assert!(is_global(&"2002:101:101::".parse::<IpAddr>().unwrap())); // 1.1.1.1
        // Teredo 2001::/32 — client v4 XORed with ffff:ffff in the
        // last 32 bits. 10.0.0.1 ^ ffffffff = f5ff:fffe.
        assert!(!is_global(&"2001:0:1234:5678::f5ff:fffe".parse::<IpAddr>().unwrap()));
        assert!(is_global(&"2001:0:1234:5678::fefe:fefe".parse::<IpAddr>().unwrap())); // 1.1.1.1
        // Teredo (2001:0000) is distinguished from the neighbouring
        // documentation range (2001:0db8), which stays non-global.
        assert!(!is_global(&"2001:db8::f5ff:fffe".parse::<IpAddr>().unwrap()));
        // Deprecated IPv4-compatible ::a.b.c.d — judged by the v4 it
        // embeds; `::` and `::1` are not decomposed.
        assert!(!is_global(&"::10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_global(&"::0.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_global(&"::127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_global(&"::1.1.1.1".parse::<IpAddr>().unwrap()));
    }
}
