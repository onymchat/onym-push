//! FCM HTTP v1 client, ported from the stellar-mls pn-relay and
//! restyled to the Apple crate's shape. One deliberate difference from
//! pn-relay: the message here is fixed, data-only, and content-free —
//! `{"wake":"1"}`, nothing else — because the client's own relay
//! subscription replays everything on open, so the push has nothing to
//! carry except "look". Every additional key is metadata handed to
//! Google.

use serde_json::{json, Value};

use crate::config::Config;
use crate::google_auth::{GoogleAuth, SCOPE_FCM};

/// Result of a push dispatch attempt.
pub enum PushResult {
    Success,
    /// Google says the token is no longer registered; the registration
    /// must be deleted.
    Gone,
    /// A transient refusal (throttling, service unavailable, a bearer
    /// Google no longer honors): worth one short-delay retry, never a
    /// tight loop. Carries the server's Retry-After as a duration when
    /// it sent one in seconds form — the scheduler honors it as a
    /// lower bound on the retry delay.
    Retry(String, Option<std::time::Duration>),
    Error(String),
}

pub struct FcmClient {
    client: reqwest::Client,
    /// OAuth2 bearer scoped to `firebase.messaging`, minted from the
    /// shared service-account key and cached inside.
    auth: GoogleAuth,
    endpoint: String,
}

impl FcmClient {
    /// `Ok(None)` when FCM is not configured — the caller degrades to
    /// registering without delivering.
    pub fn new(config: &Config) -> Result<Option<Self>, String> {
        if !config.fcm_configured() {
            return Ok(None);
        }
        let auth = GoogleAuth::new(config.google_sa_key.clone().unwrap(), SCOPE_FCM)?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Some(Self {
            client,
            auth,
            endpoint: format!(
                "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                config.fcm_project_id.as_deref().unwrap()
            ),
        }))
    }

    /// Send the fixed content-free wake. `fcm_token` is the FCM
    /// registration token string; `collapse_id` becomes the Android
    /// `collapse_key`, coalescing undelivered wakes for one (device,
    /// tag) on Google's side.
    pub async fn send_wake(&self, fcm_token: &str, collapse_id: &str) -> PushResult {
        let bearer = match self.auth.access_token().await {
            Ok(t) => t,
            Err(e) => return PushResult::Error(e.to_string()),
        };
        // Data-only and content-free: no notification block (the client
        // renders locally), and a short TTL bounds the wake in time —
        // an undelivered push surfacing hours later, long after the
        // jitter window it was scheduled into, would contradict the
        // timing story the jitter and collapse exist to tell.
        let payload = json!({
            "message": {
                "token": fcm_token,
                "android": {
                    "priority": "high",
                    "ttl": "600s",
                    "collapse_key": collapse_id,
                },
                "data": { "wake": "1" }
            }
        });
        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(bearer)
            .json(&payload)
            .send()
            .await;
        let response = match response {
            Ok(r) => r,
            // without_url as hygiene, mirroring the APNs client: the
            // FCM URL carries no token, but no reqwest error in this
            // crate stringifies with its URL attached.
            Err(e) => {
                return PushResult::Error(format!("FCM unreachable: {}", e.without_url()))
            }
        };
        let status = response.status().as_u16();
        if status == 200 {
            return PushResult::Success;
        }
        let retry_after = parse_retry_after(
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
        );
        let body = response.text().await.unwrap_or_default();
        if status_invalidates_bearer(status) {
            // 401/403: without this, the bad cached bearer would be
            // re-served for up to an hour of total delivery failure.
            // Discarding it makes the retry mint a fresh one — the
            // Apple crate's 403 lesson. GoogleAuth applies a 20-minute
            // floor between forced discards, so a genuinely bad key
            // does not run one token exchange per failing push.
            self.auth.invalidate().await;
        }
        classify_response(status, &body, retry_after)
    }
}

/// Parse a Retry-After header in its delta-seconds form. The http-date
/// form — and any other unparseable value — is treated as absent
/// rather than guessed at: the retry then runs on the normal
/// floor-and-jitter schedule, which is always a safe answer. A free
/// function so the parsing is testable without a network. FCM 429s
/// carry this header, and the scheduler honors it as a lower bound.
pub fn parse_retry_after(value: Option<&str>) -> Option<std::time::Duration> {
    value?.trim().parse::<u64>().ok().map(std::time::Duration::from_secs)
}

/// Whether an FCM status means the cached OAuth bearer is bad and must
/// be discarded before the retry. A free function so the mapping is
/// testable without a network.
pub fn status_invalidates_bearer(status: u16) -> bool {
    status == 401 || status == 403
}

/// Map a non-200 FCM answer to a dispatch result. Pure, so the whole
/// mapping is testable without a network. `Gone` is answered for 404,
/// for an error body whose details carry the FCM `errorCode`
/// `UNREGISTERED`, or whose status is `NOT_FOUND` — with a raw
/// substring fallback, on client-error statuses only, for bodies that
/// fail to parse as the documented shape.
pub fn classify_response(
    status: u16,
    body: &str,
    retry_after: Option<std::time::Duration>,
) -> PushResult {
    if status == 200 {
        return PushResult::Success;
    }
    if status == 404 || body_names_unregistered(status, body) {
        return PushResult::Gone;
    }
    if status_invalidates_bearer(status) {
        return PushResult::Retry(
            format!("FCM {status} (bearer rejected; cache discarded): {body}"),
            retry_after,
        );
    }
    if status == 429 || (500..=599).contains(&status) {
        return PushResult::Retry(format!("FCM {status}: {body}"), retry_after);
    }
    PushResult::Error(format!("FCM {status}: {body}"))
}

/// Whether an FCM error body says the token is dead. Parses the
/// documented `{"error":{"status":..,"details":[{"errorCode":..}]}}`
/// shape first; falls back to a substring check so a drifted or
/// truncated body still deletes a dead registration rather than
/// retrying it forever. The substring fallback runs on client-error
/// statuses ONLY: a 429 or 5xx body is often not FCM's own verdict —
/// a load-balancer error page, a wrapped upstream error — and
/// "NOT_FOUND" inside one must earn a retry, never delete a live
/// registration. The documented-shape parse keeps its full reach: a
/// body that actually carries FCM's `UNREGISTERED` errorCode is FCM
/// speaking, whatever status wrapped it.
fn body_names_unregistered(status: u16, body: &str) -> bool {
    if let Ok(parsed) = serde_json::from_str::<Value>(body) {
        if let Some(error) = parsed.get("error") {
            if error.get("status").and_then(Value::as_str) == Some("NOT_FOUND") {
                return true;
            }
            if let Some(details) = error.get("details").and_then(Value::as_array) {
                if details.iter().any(|d| {
                    d.get("errorCode").and_then(Value::as_str) == Some("UNREGISTERED")
                }) {
                    return true;
                }
            }
        }
    }
    // "Client error" here excludes the client errors classified as
    // transient — 429 and the bearer failures 401/403 — which must
    // reach the Retry branch whatever their body says.
    (400..=499).contains(&status)
        && !status_invalidates_bearer(status)
        && status != 429
        && (body.contains("UNREGISTERED") || body.contains("NOT_FOUND"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_gone(result: PushResult) -> bool {
        matches!(result, PushResult::Gone)
    }
    fn is_retry(result: PushResult) -> bool {
        matches!(result, PushResult::Retry(..))
    }
    fn is_error(result: PushResult) -> bool {
        matches!(result, PushResult::Error(_))
    }

    #[test]
    fn a_200_is_success_and_a_404_is_gone() {
        assert!(matches!(classify_response(200, "", None), PushResult::Success));
        assert!(is_gone(classify_response(404, "", None)));
    }

    /// The documented v1 error shape: `error.details[].errorCode ==
    /// "UNREGISTERED"` names a dead token whatever the status says.
    #[test]
    fn an_unregistered_error_code_is_gone() {
        let body = r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[
            {"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError",
             "errorCode":"UNREGISTERED"}]}}"#;
        assert!(is_gone(classify_response(400, body, None)));
    }

    #[test]
    fn a_not_found_status_is_gone() {
        let body = r#"{"error":{"code":404,"status":"NOT_FOUND","message":"Requested entity was not found."}}"#;
        assert!(is_gone(classify_response(400, body, None)));
    }

    /// A drifted or truncated body still deletes a dead registration
    /// rather than retrying it forever: the substring fallback.
    #[test]
    fn the_substring_fallback_catches_unparseable_bodies() {
        assert!(is_gone(classify_response(400, "…errorCode: UNREGISTERED (truncated", None)));
        assert!(is_gone(classify_response(400, "status NOT_FOUND, not json at all", None)));
        // But an unrelated 400 body is an error, not gone.
        assert!(is_error(classify_response(400, r#"{"error":{"status":"INVALID_ARGUMENT"}}"#, None)));
    }

    /// The substring fallback is scoped to client-error statuses: a
    /// 503 or 429 whose body happens to carry the words — a
    /// load-balancer error page, a wrapped upstream error — must earn
    /// a retry, never delete a live registration. Alongside, the two
    /// verdicts that DO delete: a 404, and FCM's own UNREGISTERED
    /// errorCode in the documented shape.
    #[test]
    fn transient_statuses_never_delete_on_body_text_alone() {
        assert!(is_retry(classify_response(503, "upstream NOT_FOUND: no healthy backend", None)));
        assert!(is_retry(classify_response(429, "quota shard UNREGISTERED, slow down", None)));
        assert!(is_retry(classify_response(500, "NOT_FOUND", None)));
        // The contrast: a real 404 and a real errorCode still delete.
        assert!(is_gone(classify_response(404, "", None)));
        let body = r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[
            {"errorCode":"UNREGISTERED"}]}}"#;
        assert!(is_gone(classify_response(400, body, None)));
    }

    #[test]
    fn throttling_and_server_errors_earn_a_retry() {
        for status in [429u16, 500, 502, 503] {
            assert!(is_retry(classify_response(status, "busy", None)), "{status}");
        }
    }

    /// 401/403 mean the cached OAuth bearer is bad: the send path
    /// discards it (this seam) and the answer is a retry, so the next
    /// attempt mints a fresh one — the Apple crate's 403 lesson.
    #[test]
    fn auth_failures_invalidate_the_bearer_and_retry() {
        assert!(status_invalidates_bearer(401));
        assert!(status_invalidates_bearer(403));
        for status in [200u16, 400, 404, 410, 429, 500, 503] {
            assert!(!status_invalidates_bearer(status), "{status}");
        }
        assert!(is_retry(classify_response(401, "unauthorized", None)));
        assert!(is_retry(classify_response(403, "forbidden", None)));
    }

    #[test]
    fn anything_else_is_a_final_error() {
        assert!(is_error(classify_response(400, "bad request", None)));
        assert!(is_error(classify_response(418, "teapot", None)));
    }

    /// Retry-After is honored only in its delta-seconds form; the
    /// http-date form and garbage are treated as absent — the normal
    /// floor-and-jitter schedule is always a safe answer.
    #[test]
    fn retry_after_parses_seconds_and_treats_the_rest_as_absent() {
        use std::time::Duration;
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
