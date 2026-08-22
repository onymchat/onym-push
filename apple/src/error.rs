//! Errors, and their mapping onto HTTP status codes. Same envelope the
//! moderation backend answers with, so the iOS clients share a decoder
//! shape: `{"error": <code>, "message": <text>}`.
//!
//! Logging discipline: a refused request's detail goes to the RESPONSE
//! BODY only — the client is told exactly what was wrong with its own
//! data, while the operator's log records nothing but the error code.
//! Refusal messages quote client-controlled strings (tags, relay URLs,
//! key references), so logging them would hand every client a lever
//! into the operator's logs and contradict the README's promise that
//! no tags land there at the default level. Internal errors invert the
//! split: full detail in the log (it names store paths and upstream
//! failures the operator needs), a fixed body for the caller.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bad request: {0}")]
    BadRequest(String),

    /// The presented identity signature does not verify over the
    /// reconstructed payload, is stale, or was already used.
    #[error("signature invalid: {0}")]
    SignatureInvalid(String),

    /// A relay URL failed validation — wrong scheme, private address,
    /// or otherwise unwatchable.
    #[error("relay_invalid: {0}")]
    RelayInvalid(String),

    /// A per-device or global cap would be exceeded. Retrying with
    /// fewer tags or relays can succeed.
    #[error("capacity: {0}")]
    Capacity(String),

    /// The process-wide request budget for an endpoint is spent for
    /// this window. Retrying shortly can succeed; the client changes
    /// nothing about its request.
    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::BadRequest(_) => "bad_request",
            Error::SignatureInvalid(_) => "signature_invalid",
            Error::RelayInvalid(_) => "relay_invalid",
            // Same code as Capacity: to the client both mean "the
            // service is full, retry later", and a new code would need
            // a client release to decode.
            Error::Capacity(_) | Error::RateLimited(_) => "capacity",
            Error::Internal(_) => "internal_error",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Error::BadRequest(_) | Error::RelayInvalid(_) => StatusCode::BAD_REQUEST,
            Error::SignatureInvalid(_) => StatusCode::UNAUTHORIZED,
            Error::Capacity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Error::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = self.status();
        // Internal detail stays in the log, not the response body: the
        // detail names store paths, crypto failures, and upstream
        // errors, none of which a caller should learn.
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "request failed");
            "internal error".to_string()
        } else {
            // Code only — the message quotes the client's own strings
            // (see the module comment), which must not reach the log.
            tracing::warn!(code = self.code(), "request refused");
            self.to_string()
        };
        let body = Json(json!({
            "error": self.code(),
            "message": message,
        }));
        (status, body).into_response()
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Internal(format!("store: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The body of an internal error is a fixed string: store paths,
    /// crypto failures, and upstream detail stay in the log.
    #[tokio::test]
    async fn internal_detail_never_reaches_the_body() {
        let response = Error::Internal("store: /var/data/push.sqlite: disk I/O".into())
            .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["error"], "internal_error");
        assert_eq!(value["message"], "internal error");
    }

    /// Refusals the caller can act on keep their detail.
    #[tokio::test]
    async fn actionable_refusals_keep_their_detail() {
        let response = Error::Capacity("at most 16 tags per device".into()).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["message"], "capacity: at most 16 tags per device");
    }
}
