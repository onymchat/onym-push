//! Reconstruction of the byte strings the user's identity key signs.
//!
//! These MUST match `PushRegistrationPayload` in the iOS client
//! (`Packages/OnymPush/.../PushRegistrationPayload.swift`)
//! byte-for-byte, or every signature check fails. The client builds
//! them from exactly the fields it transmits — the APNs token travels
//! encrypted in an envelope, but the signature covers the raw token
//! bytes, binding the envelope's content to the session.
//!
//! Layout: for each field in order — context, device token (empty when
//! absent), user key, ISO 8601 timestamp, APNs token, subscriptions
//! digest (empty for unregister) — a big-endian `u32` length followed
//! by the raw bytes. Length prefixes make the concatenation injective,
//! and the leading context string domain-separates register from
//! unregister so neither signature can be replayed as the other.
//!
//! The user key authenticates the session only. It is verified and
//! then discarded — never stored — so registrations stay unlinkable to
//! identities on this service's disk.

use sha2::{Digest, Sha256};

pub const REGISTER_CONTEXT: &str = "onym-push-register-v1";
pub const UNREGISTER_CONTEXT: &str = "onym-push-unregister-v1";

fn append(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn bytes(
    context: &str,
    device_token: Option<&[u8]>,
    user_key: &str,
    timestamp: &str,
    apns_token: &[u8],
    subs_digest: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    append(&mut out, context.as_bytes());
    append(&mut out, device_token.unwrap_or(&[]));
    append(&mut out, user_key.as_bytes());
    append(&mut out, timestamp.as_bytes());
    append(&mut out, apns_token);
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
/// one is present, but the server refuses such entries — the Swift
/// client must not send them. Length prefixes make the encoding
/// injective.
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
    device_token: Option<&[u8]>,
    user_key: &str,
    timestamp: &str,
    apns_token: &[u8],
    subs_digest: &[u8; 32],
) -> Vec<u8> {
    bytes(REGISTER_CONTEXT, device_token, user_key, timestamp, apns_token, subs_digest)
}

/// Signed bytes for `POST /v1/unregister`. The trailing digest slot is
/// empty: there is no subscription list to bind, and the empty field
/// keeps the layout identical to register's so the Swift builder is one
/// function.
pub fn unregister(
    device_token: Option<&[u8]>,
    user_key: &str,
    timestamp: &str,
    apns_token: &[u8],
) -> Vec<u8> {
    bytes(UNREGISTER_CONTEXT, device_token, user_key, timestamp, apns_token, &[])
}
