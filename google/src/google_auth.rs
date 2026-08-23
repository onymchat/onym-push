//! Google service-account OAuth2 — the credential the FCM and Play
//! Integrity calls present.
//!
//! Ported from onym-moderation's Android backend. A service-account
//! JSON key (from the Cloud project linked to Firebase and the Play
//! Console) signs an RS256 JWT which is exchanged at Google's token
//! endpoint for a short-lived access token. One key, two scopes: the
//! FCM client constructs a `GoogleAuth` with `firebase.messaging`, the
//! Play Integrity client one with `playintegrity` — each caches its
//! own bearer and refreshes when it nears expiry, because minting one
//! costs a network round trip.

use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::Error;

pub const SCOPE_PLAY_INTEGRITY: &str = "https://www.googleapis.com/auth/playintegrity";
pub const SCOPE_FCM: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// Refresh when less than this much of the token's life remains.
const REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Floor between forced bearer invalidations. A 401/403 discards the
/// cached token so the retry mints a fresh one — but with a genuinely
/// misconfigured key, discarding on EVERY failing send would run one
/// token exchange per push against Google's endpoint (the Apple
/// crate's TooManyProviderTokenUpdates lesson, spoken in OAuth).
/// Within this floor an invalidation request is ignored and the send
/// is reported without touching the cache.
const INVALIDATE_FLOOR: Duration = Duration::from_secs(20 * 60);

/// The fields of a Google service-account key file this crate uses.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountKey {
    pub client_email: String,
    /// RSA private key, PKCS#8 PEM.
    pub private_key: String,
    /// `https://oauth2.googleapis.com/token` in real key files; tests
    /// point it at a local stand-in.
    pub token_uri: String,
}

impl ServiceAccountKey {
    pub fn from_json(raw: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(raw)
            .map_err(|e| format!("service-account key is not a usable JSON key file: {e}"))
    }
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    /// Seconds. Google answers 3600.
    expires_in: u64,
}

struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

pub struct GoogleAuth {
    client: reqwest::Client,
    key: ServiceAccountKey,
    scope: &'static str,
    encoding_key: EncodingKey,
    cached: Mutex<Option<CachedToken>>,
    /// When a 401/403 last forced the cached bearer out; the
    /// invalidation floor is measured from here.
    last_forced_invalidate: std::sync::Mutex<Option<Instant>>,
}

impl GoogleAuth {
    pub fn new(key: ServiceAccountKey, scope: &'static str) -> Result<Self, String> {
        let encoding_key = EncodingKey::from_rsa_pem(key.private_key.as_bytes())
            .map_err(|e| format!("service-account private key is not a usable RSA key: {e}"))?;
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|e| format!("http client: {e}"))?,
            key,
            scope,
            encoding_key,
            cached: Mutex::new(None),
            last_forced_invalidate: std::sync::Mutex::new(None),
        })
    }

    /// A currently valid access token, from cache or freshly exchanged.
    pub async fn access_token(&self) -> Result<String, Error> {
        let mut cached = self.cached.lock().await;
        if let Some(token) = cached.as_ref() {
            if token.expires_at.saturating_duration_since(Instant::now()) > REFRESH_MARGIN {
                return Ok(token.access_token.clone());
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let claims = Claims {
            iss: &self.key.client_email,
            scope: self.scope,
            aud: &self.key.token_uri,
            iat: now,
            exp: now + 3600,
        };
        let assertion =
            jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key)
                .map_err(|e| Error::Internal(format!("service-account JWT: {e}")))?;

        let response = self
            .client
            .post(&self.key.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            // without_url: reqwest's Display appends the request URL,
            // and the token_uri comes from the service-account key
            // file — it stays out of error strings and logs.
            .map_err(|e| {
                Error::Internal(format!("token endpoint unreachable: {}", e.without_url()))
            })?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(Error::Internal(format!("token exchange failed: {status} {text}")));
        }
        let parsed: TokenResponse = serde_json::from_str(&text)
            .map_err(|e| Error::Internal(format!("token endpoint answered unparseably: {e}")))?;

        let token = parsed.access_token.clone();
        *cached = Some(CachedToken {
            access_token: parsed.access_token,
            expires_at: Instant::now() + Duration::from_secs(parsed.expires_in),
        });
        Ok(token)
    }

    /// Discard the cached bearer. Called when Google answers 401/403 —
    /// without this, a revoked or clock-skewed token would be re-served
    /// for up to an hour of total delivery failure; discarding makes
    /// the retry mint a fresh one. At most once per INVALIDATE_FLOOR:
    /// a genuinely bad key must not run one token exchange per failing
    /// push. Inside the floor the call is a no-op and the caller's
    /// Retry/Error stands without touching the cache.
    pub async fn invalidate(&self) {
        {
            let mut last = self.last_forced_invalidate.lock().unwrap();
            if !invalidate_permitted(*last, Instant::now()) {
                return;
            }
            *last = Some(Instant::now());
        }
        *self.cached.lock().await = None;
    }
}

/// Whether a 401/403 may discard the cached bearer now, given when one
/// last did: the first is always permitted, then not again inside
/// INVALIDATE_FLOOR. A free function so the floor is testable without
/// a network.
pub fn invalidate_permitted(last_forced: Option<Instant>, now: Instant) -> bool {
    match last_forced {
        None => true,
        Some(last) => now.duration_since(last) >= INVALIDATE_FLOOR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A mock token endpoint: counts exchanges, answers a fixed token.
    async fn spawn_token_endpoint() -> (String, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        let app = axum::Router::new().route(
            "/token",
            axum::routing::post(move || {
                let counted = Arc::clone(&counted);
                async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!({
                        "access_token": "ya29.test-token",
                        "expires_in": 3600,
                        "token_type": "Bearer",
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("{base}/token"), count)
    }

    #[tokio::test]
    async fn exchanges_once_and_serves_from_cache() {
        let (token_uri, exchanges) = spawn_token_endpoint().await;
        let auth =
            GoogleAuth::new(crate::testutil::test_sa_key(token_uri), SCOPE_FCM).unwrap();

        assert_eq!(auth.access_token().await.unwrap(), "ya29.test-token");
        assert_eq!(auth.access_token().await.unwrap(), "ya29.test-token");
        // The second call must not have gone back to the endpoint: the
        // token has ~an hour left, far above the refresh margin.
        assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_nearly_expired_token_is_refreshed() {
        let (token_uri, exchanges) = spawn_token_endpoint().await;
        let auth = GoogleAuth::new(
            crate::testutil::test_sa_key(token_uri),
            SCOPE_PLAY_INTEGRITY,
        )
        .unwrap();
        let _ = auth.access_token().await.unwrap();

        // Age the cached token to inside the refresh margin.
        {
            let mut cached = auth.cached.lock().await;
            cached.as_mut().unwrap().expires_at = Instant::now() + Duration::from_secs(60);
        }
        let _ = auth.access_token().await.unwrap();
        assert_eq!(exchanges.load(Ordering::SeqCst), 2);
    }

    /// The 401/403 seam: invalidating forces the next call back to the
    /// exchange even though the cached token was nowhere near expiry.
    #[tokio::test]
    async fn invalidation_discards_the_cached_bearer() {
        let (token_uri, exchanges) = spawn_token_endpoint().await;
        let auth =
            GoogleAuth::new(crate::testutil::test_sa_key(token_uri), SCOPE_FCM).unwrap();
        let _ = auth.access_token().await.unwrap();
        auth.invalidate().await;
        let _ = auth.access_token().await.unwrap();
        assert_eq!(exchanges.load(Ordering::SeqCst), 2);
    }

    /// Two auth failures inside the floor discard the bearer once: a
    /// second invalidate inside the window is a no-op, so a genuinely
    /// bad key does not run one token exchange per failing push.
    #[tokio::test]
    async fn a_second_invalidation_inside_the_floor_is_a_no_op() {
        let (token_uri, exchanges) = spawn_token_endpoint().await;
        let auth =
            GoogleAuth::new(crate::testutil::test_sa_key(token_uri), SCOPE_FCM).unwrap();
        let _ = auth.access_token().await.unwrap();
        auth.invalidate().await;
        auth.invalidate().await;
        let _ = auth.access_token().await.unwrap();
        // One initial exchange, one after the (single effective)
        // invalidation — the second invalidate cleared nothing.
        assert_eq!(exchanges.load(Ordering::SeqCst), 2);

        // The pure helper pins the window's edges.
        let first = Instant::now();
        assert!(invalidate_permitted(None, first));
        assert!(!invalidate_permitted(Some(first), first + Duration::from_secs(60)));
        assert!(!invalidate_permitted(
            Some(first),
            first + INVALIDATE_FLOOR - Duration::from_secs(1)
        ));
        assert!(invalidate_permitted(Some(first), first + INVALIDATE_FLOOR));
    }
}
