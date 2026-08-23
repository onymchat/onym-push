//! Google Play Integrity client, reduced to the one question this
//! service asks: "did the genuine, Play-installed app on a real device
//! mint this token for exactly this request, just now?"
//!
//! Ported from onym-moderation's Android backend, minus everything
//! recall: registration here reads no device marks and writes none —
//! `decodeIntegrityToken` is the only endpoint this module can reach.
//! The verdict structs are all-`Option` and default-tolerant on
//! purpose: the classifier decides what a missing field means, not the
//! deserializer.

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::google_auth::GoogleAuth;

pub const PRODUCTION_BASE_URL: &str = "https://playintegrity.googleapis.com";

// ─── Decoded verdict (tokenPayloadExternal) ──────────────────────────

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestDetails {
    #[serde(default)]
    pub request_package_name: Option<String>,
    #[serde(default)]
    pub request_hash: Option<String>,
    /// Milliseconds since epoch. Google's JSON encodes int64 as a
    /// string; tolerate both spellings.
    #[serde(default, deserialize_with = "flexible_millis")]
    pub timestamp_millis: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppIntegrity {
    #[serde(default)]
    pub app_recognition_verdict: Option<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub certificate_sha256_digest: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDetails {
    #[serde(default)]
    pub app_licensing_verdict: Option<String>,
}

/// Only the sections the push classifier reads: request details, app
/// integrity, device integrity (the classifier requires
/// `MEETS_DEVICE_INTEGRITY` — the fifth prerequisite), and account
/// details. Everything deviceRecall arrives on the wire and is
/// deliberately not deserialized: this service reads no device marks
/// and writes none.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedVerdict {
    #[serde(default)]
    pub request_details: RequestDetails,
    #[serde(default)]
    pub app_integrity: AppIntegrity,
    #[serde(default)]
    pub device_integrity: DeviceIntegrity,
    #[serde(default)]
    pub account_details: AccountDetails,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIntegrity {
    /// Google's device verdict labels. The classifier requires
    /// `MEETS_DEVICE_INTEGRITY`; stronger labels may accompany it.
    #[serde(default)]
    pub device_recognition_verdict: Vec<String>,
}

fn flexible_millis<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Number(i64),
        Text(String),
    }
    Ok(match Option::<Raw>::deserialize(deserializer)? {
        None => None,
        Some(Raw::Number(n)) => Some(n),
        Some(Raw::Text(s)) => s.parse().ok(),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecodeResponse {
    #[serde(default)]
    token_payload_external: Option<DecodedVerdict>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecodeBody<'a> {
    integrity_token: &'a str,
}

pub struct PlayIntegrity {
    client: reqwest::Client,
    auth: GoogleAuth,
    base_url: String,
    package_name: String,
}

impl PlayIntegrity {
    pub fn new(auth: GoogleAuth, package_name: String) -> Result<Self, String> {
        Self::with_base_url(auth, package_name, PRODUCTION_BASE_URL.to_string())
    }

    /// A client aimed elsewhere — the test stand-in for Google's API.
    pub fn with_base_url(
        auth: GoogleAuth,
        package_name: String,
        base_url: String,
    ) -> Result<Self, String> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .map_err(|e| format!("http client: {e}"))?,
            auth,
            base_url,
            package_name,
        })
    }

    /// Decode an integrity token through Google. `Ok(None)` means
    /// Google rejected the *token* (malformed, expired, replayed) — the
    /// caller must treat that as "no trustworthy answer", never as
    /// valid. Answering "genuine" to an unverifiable token would let
    /// anyone register with garbage, which is exactly what this check
    /// exists to prevent.
    pub async fn decode(&self, integrity_token: &str) -> Result<Option<DecodedVerdict>, Error> {
        let bearer = self.auth.access_token().await?;
        let response = self
            .client
            .post(format!(
                "{}/v1/{}:decodeIntegrityToken",
                self.base_url, self.package_name
            ))
            .bearer_auth(bearer)
            .json(&DecodeBody { integrity_token })
            .send()
            .await
            // without_url as hygiene: this URL carries no secret, but
            // no reqwest error in this crate stringifies with its URL
            // attached.
            .map_err(|e| {
                Error::Internal(format!("decodeIntegrityToken unreachable: {}", e.without_url()))
            })?;

        let status = response.status();
        let text = response.text().await.unwrap_or_default();

        if status.is_success() {
            let parsed: DecodeResponse = serde_json::from_str(&text).map_err(|e| {
                Error::Internal(format!("decodeIntegrityToken: unparseable body: {e}"))
            })?;
            return Ok(Some(parsed.token_payload_external.unwrap_or_default()));
        }
        if status.is_client_error() {
            tracing::warn!(%status, body = %text, "Google rejected the integrity token");
            return Ok(None);
        }
        Err(Error::Internal(format!(
            "decodeIntegrityToken failed: {status} {text}"
        )))
    }
}
