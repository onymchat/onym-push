//! Errors, and their mapping onto HTTP status codes. Same envelope the
//! moderation backend answers with, so the Android client shares a
//! decoder shape: `{"error": <code>, "message": <text>}`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bad request: {0}")]
    BadRequest(String),

    /// The presented identity signature does not verify over the
    /// reconstructed payload, is stale, or was already used — or the
    /// session's challenge or integrity proof failed.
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

    /// The unauthenticated challenge endpoint is throttled. The pool
    /// refills on its own, so this is a capacity refusal answered 429:
    /// the same body shape, and retrying shortly succeeds.
    #[error("capacity: {0}")]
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
            // The wire pins five codes; a throttled challenge is a
            // capacity refusal whose status (429) carries the
            // retry-shortly hint.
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
            tracing::warn!(error = %self, "request refused");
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
