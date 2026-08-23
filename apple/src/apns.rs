//! APNs HTTP/2 client, ported from the stellar-mls pn-relay and
//! restyled. One deliberate difference: the payload here is fixed and
//! content-free — a generic alert, no custom keys — because the
//! client's own relay subscription replays everything on open, so the
//! push has nothing to carry except "look".

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::Config;
use crate::devicecheck::Environment;

/// Result of a push dispatch attempt.
pub enum PushResult {
    Success,
    /// Apple says the token is no longer valid; the registration must
    /// be deleted.
    Gone,
    /// A transient refusal (throttling, service unavailable): worth
    /// one short-delay retry, never a tight loop. Carries the server's
    /// Retry-After as a duration when it sent one in seconds form —
    /// the scheduler honors it as a lower bound on the retry delay.
    Retry(String, Option<std::time::Duration>),
    Error(String),
}

/// Floor between forced bearer re-mints. A 403 clears the cached JWT
/// so the retry mints a fresh one — but with a genuinely misconfigured
/// key, clearing on EVERY failing send would mint one JWT per push and
/// trip Apple's TooManyProviderTokenUpdates. Within this floor a 403
/// is answered without touching the cache.
const REMINT_FLOOR: Duration = Duration::from_secs(20 * 60);

pub struct ApnsClient {
    client: reqwest::Client,
    /// Cached ES256 bearer, re-minted when older than 50 minutes
    /// (Apple accepts up to 60).
    token: Mutex<(String, Instant)>,
    /// When a 403 last forced the cached bearer clear; the re-mint
    /// floor is measured from here.
    last_forced_remint: Mutex<Option<Instant>>,
    key_id: String,
    team_id: String,
    bundle_id: String,
    host: &'static str,
    signing_key: jsonwebtoken::EncodingKey,
}

impl ApnsClient {
    /// `Ok(None)` when APNs is not configured — the caller degrades to
    /// registering without delivering.
    pub fn new(config: &Config) -> Result<Option<Self>, String> {
        if !config.apns_configured() {
            return Ok(None);
        }
        let signing_key =
            jsonwebtoken::EncodingKey::from_ec_pem(config.apns_p8_pem.as_deref().unwrap())
                .map_err(|e| format!("APNs key is not a usable EC private key: {e}"))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        let host = match config.apns_environment {
            Environment::Production => "https://api.push.apple.com",
            Environment::Development => "https://api.development.push.apple.com",
        };
        Ok(Some(Self {
            client,
            token: Mutex::new((String::new(), Instant::now())),
            last_forced_remint: Mutex::new(None),
            key_id: config.apns_key_id.clone().unwrap(),
            team_id: config.apns_team_id.clone().unwrap(),
            bundle_id: config.apns_bundle_id.clone().unwrap(),
            host,
            signing_key,
        }))
    }

    fn bearer(&self) -> Result<String, String> {
        let mut cached = self.token.lock().unwrap();
        if !cached.0.is_empty() && cached.1 > Instant::now() {
            return Ok(cached.0.clone());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::ES256,
            kid: Some(self.key_id.clone()),
            ..Default::default()
        };
        let claims = json!({ "iss": self.team_id, "iat": now });
        let token = jsonwebtoken::encode(&header, &claims, &self.signing_key)
            .map_err(|e| format!("APNs JWT: {e}"))?;
        *cached = (token.clone(), Instant::now() + Duration::from_secs(50 * 60));
        Ok(token)
    }

    /// Send the fixed content-free alert. `device_token_hex` is the
    /// raw APNs token, hex-encoded; `collapse_id` coalesces undelivered
    /// pushes for one (device, tag) on Apple's side.
    pub async fn send_wake(&self, device_token_hex: &str, collapse_id: &str) -> PushResult {
        let jwt = match self.bearer() {
            Ok(t) => t,
            Err(e) => return PushResult::Error(e),
        };
        // Nothing else goes in this payload. Every additional key is
        // metadata handed to Apple.
        let payload = json!({
            "aps": {
                "alert": { "title": "Onym", "body": "New message" },
                "sound": "default"
            }
        });
        // A short expiration bounds the wake in time: an undelivered
        // push surfacing hours later — long after the jitter window it
        // was scheduled into — would contradict the timing story the
        // jitter and collapse exist to tell. Ten minutes is enough for
        // any transient APNs-side delay; after that the wake is stale
        // and Apple should drop it.
        let expiration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 600;
        let response = self
            .client
            .post(format!("{}/3/device/{device_token_hex}", self.host))
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &self.bundle_id)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", expiration.to_string())
            .header("apns-collapse-id", collapse_id)
            .json(&payload)
            .send()
            .await;
        let response = match response {
            Ok(r) => r,
            // without_url: reqwest's Display appends the request URL,
            // and this URL carries the device token in its path. The
            // error must never hand the token to the logs.
            Err(e) => {
                return PushResult::Error(format!("APNs unreachable: {}", e.without_url()))
            }
        };
        let status = response.status().as_u16();
        let retry_after = parse_retry_after(
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
        );
        if status_invalidates_bearer(status) {
            // ExpiredProviderToken / InvalidProviderToken: without
            // this, the bad cached JWT would be re-served for up to 50
            // minutes of total delivery failure. Clearing it makes the
            // retry mint a fresh one — but at most once per
            // REMINT_FLOOR: a genuinely bad key must not mint one JWT
            // per failing push. Inside the floor the 403 is reported
            // (Retry) without touching the cache.
            let mut last = self.last_forced_remint.lock().unwrap();
            if remint_permitted(*last, Instant::now()) {
                *last = Some(Instant::now());
                self.token.lock().unwrap().0.clear();
            }
        }
        match status {
            200 => PushResult::Success,
            410 => PushResult::Gone,
            403 => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Retry(
                    format!("APNs 403 (provider token rejected; cache cleared): {body}"),
                    retry_after,
                )
            }
            429 | 503 => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Retry(format!("APNs {status}: {body}"), retry_after)
            }
            _ => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Error(format!("APNs {status}: {body}"))
            }
        }
    }
}

/// Parse a Retry-After header in its delta-seconds form. The http-date
/// form — and any other unparseable value — is treated as absent
/// rather than guessed at: the retry then runs on the normal
/// floor-and-jitter schedule, which is always a safe answer. A free
/// function so the parsing is testable without a network.
pub fn parse_retry_after(value: Option<&str>) -> Option<std::time::Duration> {
    value?.trim().parse::<u64>().ok().map(std::time::Duration::from_secs)
}

/// Whether an APNs status means the cached provider JWT is bad and
/// must be discarded before the retry. 403 covers ExpiredProviderToken
/// and InvalidProviderToken; no other status implicates the bearer.
/// A free function so the mapping is testable without a network.
pub fn status_invalidates_bearer(status: u16) -> bool {
    status == 403
}

/// Whether a 403 may clear the cached bearer now, given when a 403
/// last did: the first is always permitted, then not again inside
/// REMINT_FLOOR. A free function so the floor is testable without a
/// network.
pub fn remint_permitted(last_forced: Option<Instant>, now: Instant) -> bool {
    match last_forced {
        None => true,
        Some(last) => now.duration_since(last) >= REMINT_FLOOR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full 403 path (clear cache, mint a fresh JWT, retry) needs
    /// a live APNs and stays untested; this pins the seam it hangs on.
    #[test]
    fn only_403_invalidates_the_cached_bearer() {
        assert!(status_invalidates_bearer(403));
        for status in [200u16, 400, 404, 410, 429, 500, 503] {
            assert!(!status_invalidates_bearer(status), "{status}");
        }
    }

    /// Two 403s inside the floor clear the bearer once: the first is
    /// permitted, the second (and every one after, until the floor
    /// passes) answers without touching the cache — a genuinely bad
    /// key must not mint one JWT per failing push.
    #[test]
    fn two_403s_inside_the_floor_clear_the_bearer_once() {
        let first = Instant::now();
        assert!(remint_permitted(None, first));
        // The first clear stamps `first`; a 403 a minute later — and
        // one just short of the floor — must not clear again.
        assert!(!remint_permitted(Some(first), first + Duration::from_secs(60)));
        assert!(!remint_permitted(Some(first), first + REMINT_FLOOR - Duration::from_secs(1)));
        // Once the floor has passed, the next 403 may clear again.
        assert!(remint_permitted(Some(first), first + REMINT_FLOOR));
    }

    /// Retry-After is honored only in its delta-seconds form; the
    /// http-date form and garbage are treated as absent — the normal
    /// floor-and-jitter schedule is always a safe answer.
    #[test]
    fn retry_after_parses_seconds_and_treats_the_rest_as_absent() {
        assert_eq!(parse_retry_after(Some("30")), Some(Duration::from_secs(30)));
        assert_eq!(parse_retry_after(Some(" 120 ")), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::from_secs(0)));
        assert_eq!(parse_retry_after(None), None);
        assert_eq!(parse_retry_after(Some("")), None);
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(parse_retry_after(Some("-5")), None);
        assert_eq!(parse_retry_after(Some("soon")), None);
        assert_eq!(parse_retry_after(Some("1.5")), None);
    }
}
