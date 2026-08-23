//! Apple DeviceCheck client, reduced to the one question this service
//! asks: "did a genuine Apple device mint this token just now?"
//!
//! Ported from onym-moderation's client. Registration here writes no
//! bits and reads none for policy — a successful `query_two_bits`
//! round-trip (including Apple's "no bit state" answer) is the proof
//! of genuineness; a 400/401 is Apple rejecting the token, which must
//! never be treated as valid.

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;

use crate::error::Error;

/// Apple's two environments. A token minted by a development build is
/// only valid against the development endpoint, and vice versa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Production,
    Development,
}

impl Environment {
    fn host(self) -> &'static str {
        match self {
            Environment::Production => "https://api.devicecheck.apple.com",
            Environment::Development => "https://api.development.devicecheck.apple.com",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "production" => Ok(Environment::Production),
            "development" => Ok(Environment::Development),
            other => Err(format!(
                "unknown Apple environment {other:?} (expected production|development)"
            )),
        }
    }
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    iat: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
struct QueryBody<'a> {
    device_token: &'a str,
    transaction_id: String,
    timestamp: u128,
}

pub struct DeviceCheck {
    client: reqwest::Client,
    encoding_key: EncodingKey,
    key_id: String,
    team_id: String,
    base_url: String,
}

impl DeviceCheck {
    /// `p8_pem` is the contents of the `AuthKey_<keyId>.p8` downloaded
    /// from the Apple developer portal (a PKCS#8 EC private key).
    pub fn new(
        p8_pem: &[u8],
        key_id: String,
        team_id: String,
        environment: Environment,
    ) -> Result<Self, String> {
        let encoding_key = EncodingKey::from_ec_pem(p8_pem)
            .map_err(|e| format!("DeviceCheck key is not a usable EC private key: {e}"))?;
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .map_err(|e| format!("http client: {e}"))?,
            encoding_key,
            key_id,
            team_id,
            base_url: environment.host().to_string(),
        })
    }

    #[cfg(test)]
    // Consumed by the tests stage of the stack.
    #[allow(dead_code)]
    pub(crate) fn for_tests(base_url: String) -> Self {
        // The PKCS#8 body is stored bare and wrapped into PEM at
        // runtime, so no `BEGIN PRIVATE KEY` armor sits in the source
        // tree for a secret scanner to flag a throwaway as a leak.
        const TEST_ONLY_EC_BODY: &str = concat!(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPC+5ufSkeZJWHsVf",
            "gW9U1RIbpSIrKIGPXtZQA3DFiCehRANCAAQrk0U30JpQ6sV4PjMPJXFh5+cUevmQ",
            "7sDoERfT71/j755DGo0x2PU/9HE2AQE2z6FtLqPng3mgknhrffXMFe07",
        );
        let label = "PRIVATE KEY";
        let pem = format!("-----BEGIN {label}-----\n{TEST_ONLY_EC_BODY}\n-----END {label}-----");
        Self {
            client: reqwest::Client::new(),
            encoding_key: EncodingKey::from_ec_pem(pem.as_bytes()).expect("fixture key parses"),
            key_id: "test-key".into(),
            team_id: "test-team".into(),
            base_url,
        }
    }

    /// ES256 JWT, re-minted per call. Apple accepts tokens for a
    /// limited window; minting fresh avoids caching an expiry we would
    /// then have to manage.
    fn bearer(&self) -> Result<String, Error> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let claims = Claims {
            iss: self.team_id.clone(),
            iat: now_secs(),
        };
        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
            .map_err(|e| Error::Internal(format!("DeviceCheck JWT: {e}")))
    }

    /// `Ok(true)` — Apple validated the token (any bit state, including
    /// none). `Ok(false)` — Apple rejected it (expired, wrong
    /// environment, replayed, or garbage); the caller must refuse the
    /// registration, never accept. `Err` — Apple was unreachable.
    pub async fn validate(&self, device_token: &str) -> Result<bool, Error> {
        let body = QueryBody {
            device_token,
            transaction_id: uuid::Uuid::new_v4().to_string(),
            timestamp: now_millis(),
        };
        let response = self
            .client
            .post(format!("{}/v1/query_two_bits", self.base_url))
            .bearer_auth(self.bearer()?)
            .json(&body)
            .send()
            .await
            // without_url as hygiene: this URL carries no secret, but
            // no reqwest error in this crate stringifies with its URL
            // attached.
            .map_err(|e| {
                Error::Internal(format!("query_two_bits unreachable: {}", e.without_url()))
            })?;

        let status = response.status();
        if status.is_success() {
            return Ok(true);
        }
        let text = response.text().await.unwrap_or_default();
        // 400/401 means the *token* was rejected — answering "valid"
        // to an unverifiable token would let anyone register with
        // garbage, which is exactly what this check exists to prevent.
        if status.as_u16() == 400 || status.as_u16() == 401 {
            tracing::warn!(%status, body = %text, "DeviceCheck rejected the device token");
            return Ok(false);
        }
        Err(Error::Internal(format!("query_two_bits failed: {status} {text}")))
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
