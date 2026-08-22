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
    if parsed.port().is_some() && parsed.port() != Some(443) {
        return Err(format!("{raw:?}: port must be 443"));
    }
    let path = match parsed.path() {
        "" | "/" => "",
        other => other,
    };
    Ok(format!("wss://{host}{path}"))
}

/// Resolve the URL's host and require every answer to be globally
/// routable. Returns the resolved addresses so a connect path can dial
/// exactly what was vetted.
pub async fn resolves_publicly(normalized: &str) -> Result<Vec<IpAddr>, String> {
    let host = Url::parse(normalized)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .ok_or_else(|| format!("{normalized:?} is not a normalized relay URL"))?;
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), 443))
        .await
        .map_err(|e| format!("{host}: does not resolve: {e}"))?
        .map(|sa| sa.ip())
        .collect();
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
                || v4.is_unspecified()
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
            !(v6.is_loopback()
                || v6.is_unspecified()
                // Multicast ff00::/8
                || v6.is_multicast()
                // Unique-local fc00::/7
                || (segments[0] & 0xFE00) == 0xFC00
                // Link-local fe80::/10
                || (segments[0] & 0xFFC0) == 0xFE80
                // Documentation 2001:db8::/32
                || (segments[0] == 0x2001 && segments[1] == 0x0DB8))
        }
    }
}
