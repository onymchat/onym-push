//! Errors, and their mapping onto HTTP status codes. Same envelope the
//! moderation backend answers with, so the iOS clients share a decoder
//! shape: `{"error": <code>, "message": <text>}`.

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

    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::BadRequest(_) => "bad_request",
            Error::SignatureInvalid(_) => "signature_invalid",
            Error::RelayInvalid(_) => "relay_invalid",
            Error::Capacity(_) => "capacity",
            Error::Internal(_) => "internal_error",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Error::BadRequest(_) | Error::RelayInvalid(_) => StatusCode::BAD_REQUEST,
            Error::SignatureInvalid(_) => StatusCode::UNAUTHORIZED,
            Error::Capacity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = self.status();
        // Internal detail stays in the log, not the response body.
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "request failed");
        } else {
            tracing::warn!(error = %self, "request refused");
        }
        let body = Json(json!({
            "error": self.code(),
            "message": self.to_string(),
        }));
        (status, body).into_response()
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Internal(format!("store: {e}"))
    }
}
