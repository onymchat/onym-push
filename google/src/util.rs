//! Small shared helpers, in the moderation backend's shapes: RFC 3339
//! timestamps as the Android client writes them, `onym:key:`
//! references, base64, hashing.

use base64::Engine;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Parse a timestamp as the Android client writes it
/// (`DateTimeFormatter.ISO_INSTANT` truncated to seconds, which is
/// RFC 3339).
pub fn parse_timestamp(raw: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(raw, &Rfc3339).map_err(|e| format!("not an RFC 3339 timestamp: {e}"))
}

/// Format in the same shape the client emits (UTC, second precision).
pub fn format_timestamp(value: OffsetDateTime) -> String {
    let utc = value
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .unwrap_or(value);
    utc.format(&Rfc3339).unwrap_or_default()
}

pub const KEY_REFERENCE_PREFIX: &str = "onym:key:";

/// Raw key bytes from `onym:key:<hex>`. Parsed rather than
/// prefix-matched: the bare prefix names no key.
pub fn key_bytes_from_reference(reference: &str) -> Option<Vec<u8>> {
    let hex_part = reference.strip_prefix(KEY_REFERENCE_PREFIX)?;
    if hex_part.is_empty() || hex_part.len() % 2 != 0 {
        return None;
    }
    hex::decode(hex_part).ok()
}

pub fn base64_decode(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(value).ok()
}

pub fn base64_encode(value: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Run a blocking call (rusqlite) from async code without stalling
/// the runtime. rusqlite calls block the thread they run on; on an
/// async task that stalls every other arm of its select. Production
/// runs a multi-thread runtime, where `block_in_place` hands the
/// blocked slot to another worker; the current-thread runtime the
/// tests use forbids `block_in_place`, so there the call runs inline
/// (which is also harmless: the tests' in-memory store never waits).
/// Shared by the dispatcher and the watcher's reconcile — every store
/// touch from a pool task routes through here.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::current().runtime_flavor()
        == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}
