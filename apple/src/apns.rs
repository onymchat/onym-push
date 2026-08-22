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
    /// one short-delay retry, never a tight loop.
    Retry(String),
    Error(String),
}

pub struct ApnsClient {
    client: reqwest::Client,
    /// Cached ES256 bearer, re-minted when older than 50 minutes
    /// (Apple accepts up to 60).
    token: Mutex<(String, Instant)>,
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
            Err(e) => return PushResult::Error(format!("APNs unreachable: {e}")),
        };
        let status = response.status().as_u16();
        if status_invalidates_bearer(status) {
            // ExpiredProviderToken / InvalidProviderToken: without
            // this, the bad cached JWT would be re-served for up to 50
            // minutes of total delivery failure. Clearing it makes the
            // retry mint a fresh one.
            self.token.lock().unwrap().0.clear();
        }
        match status {
            200 => PushResult::Success,
            410 => PushResult::Gone,
            403 => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Retry(format!(
                    "APNs 403 (provider token rejected; cache cleared): {body}"
                ))
            }
            429 | 503 => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Retry(format!("APNs {status}: {body}"))
            }
            _ => {
                let body = response.text().await.unwrap_or_default();
                PushResult::Error(format!("APNs {status}: {body}"))
            }
        }
    }
}

/// Whether an APNs status means the cached provider JWT is bad and
/// must be discarded before the retry. 403 covers ExpiredProviderToken
/// and InvalidProviderToken; no other status implicates the bearer.
/// A free function so the mapping is testable without a network.
pub fn status_invalidates_bearer(status: u16) -> bool {
    status == 403
}
