//! Construction of the byte strings the user's identity key signs and
//! Play Integrity's `requestHash` binds.
//!
//! **This module is the normative side of the Android wire contract.**
//! As with the moderation backend's Android profile, no Kotlin client
//! existed when this crate was written, so the fixtures in
//! `google/fixtures/payload-fixtures.json` are generated *here* (and
//! re-verified with an independent oracle); the Kotlin client must
//! reproduce them byte-for-byte. Regenerate them from this module —
//! never by hand — if the format ever changes, and version the context
//! strings when it does.
//!
//! Layout: for each field in order — context, challenge (raw 32
//! server-issued bytes, mandatory), user key, ISO 8601 timestamp, FCM
//! token (the token string's UTF-8 bytes), subscriptions digest (empty
//! for unregister) — a big-endian `u32` length followed by the raw
//! bytes. Length prefixes make the concatenation injective, and the
//! leading context string domain-separates register from unregister so
//! neither signature can be replayed as the other (or against the
//! Apple crate's contexts, which spell differently).
//!
//! The integrity token itself is **not** a field: it does not exist
//! until after the hash is computed. It binds to this payload through
//! `requestHash` — Google echoes the hash the app passed to
//! `setRequestHash`, and the backend recomputes it from the
//! transmitted fields — while the identity signature covers the same
//! bytes directly. Two bindings, one payload.
//!
//! The user key authenticates the session only. It is verified and
//! then discarded — never stored — so registrations stay unlinkable to
//! identities on this service's disk.

use base64::Engine;
use sha2::{Digest, Sha256};

pub const REGISTER_CONTEXT: &str = "onym-push-android-register-v1";
pub const UNREGISTER_CONTEXT: &str = "onym-push-android-unregister-v1";

fn append(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn bytes(
    context: &str,
    challenge: &[u8],
    user_key: &str,
    timestamp: &str,
    fcm_token: &[u8],
    subs_digest: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    append(&mut out, context.as_bytes());
    append(&mut out, challenge);
    append(&mut out, user_key.as_bytes());
    append(&mut out, timestamp.as_bytes());
    append(&mut out, fcm_token);
    append(&mut out, subs_digest);
    out
}

/// SHA-256 over the subscription list **exactly as transmitted**: each
/// entry in wire order, encoded as `len32(tag) || tag ||
/// be32(relays.count) || (len32(relay) || relay)*`. The relay count
/// binds the grouping — the same flat (tag, relay) sequence split into
/// different entries digests differently, so a re-grouped list can
/// never verify against the original signature. No sorting, no
/// deduplication, and no normalization on either side — the signature
/// covers the request's literal content, so the server's URL
/// normalization can never diverge from what the client signed. The
/// encoding binds an empty-relay entry (its tag and a zero count) if
/// one is present, but the server refuses such entries — the Kotlin
/// client must not send them. Length prefixes make the encoding
/// injective. Identical to the Apple crate's digest, deliberately: one
/// digest shape, two platforms.
pub fn subscriptions_digest(entries: &[(String, Vec<String>)]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for (tag, relays) in entries {
        append(&mut bytes, tag.as_bytes());
        bytes.extend_from_slice(&(relays.len() as u32).to_be_bytes());
        for relay in relays {
            append(&mut bytes, relay.as_bytes());
        }
    }
    Sha256::digest(&bytes).into()
}

/// Signed bytes for `POST /v1/register`.
pub fn register(
    challenge: &[u8],
    user_key: &str,
    timestamp: &str,
    fcm_token: &[u8],
    subs_digest: &[u8; 32],
) -> Vec<u8> {
    bytes(REGISTER_CONTEXT, challenge, user_key, timestamp, fcm_token, subs_digest)
}

/// Signed bytes for `POST /v1/unregister`. The trailing digest slot is
/// empty: there is no subscription list to bind, and the empty field
/// keeps the layout identical to register's so the Kotlin builder is
/// one function.
pub fn unregister(
    challenge: &[u8],
    user_key: &str,
    timestamp: &str,
    fcm_token: &[u8],
) -> Vec<u8> {
    bytes(UNREGISTER_CONTEXT, challenge, user_key, timestamp, fcm_token, &[])
}

/// The `requestHash` the app passes to Play Integrity for this payload:
/// base64url (no padding) of SHA-256 over the signed bytes. 43
/// characters — comfortably inside Google's 500-byte limit.
pub fn request_hash(payload: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(payload))
}
