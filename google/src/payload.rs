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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_length_prefixed_big_endian() {
        let out = unregister(b"ch", "k", "2026-08-22T12:00:00Z", &[0x01]);
        // context + challenge(2) + userKey(1) + timestamp(20) +
        // fcmToken(1) + empty digest, each with a 4-byte prefix.
        assert_eq!(out.len(), 4 * 6 + UNREGISTER_CONTEXT.len() + 2 + 1 + 20 + 1);
        assert_eq!(&out[0..4], &(UNREGISTER_CONTEXT.len() as u32).to_be_bytes());
    }

    /// The property length-prefixing exists for: no two different field
    /// splits may produce the same bytes.
    #[test]
    fn field_boundaries_are_unambiguous() {
        assert_ne!(
            unregister(b"ab", "c", "t", &[]),
            unregister(b"a", "bc", "t", &[])
        );
    }

    #[test]
    fn register_and_unregister_are_domain_separated() {
        let digest = [0u8; 32];
        assert_ne!(
            register(b"c", "u", "ts", b"tok", &digest),
            unregister(b"c", "u", "ts", b"tok")
        );
    }

    /// The Android push contexts must never collide with the Apple
    /// crate's — a signature minted for one platform's service is
    /// inert against the other, whatever else matches.
    #[test]
    fn contexts_are_distinct_from_the_apple_service() {
        assert_ne!(REGISTER_CONTEXT, "onym-push-register-v1");
        assert_ne!(UNREGISTER_CONTEXT, "onym-push-unregister-v1");
    }

    /// The digest covers the wire order: the client signed exactly what
    /// it sent, so reordering is a different signature.
    #[test]
    fn digest_is_order_sensitive_and_injective() {
        let a = ("a1".to_string(), vec!["wss://r1.example".to_string()]);
        let b = ("b2".to_string(), vec!["wss://r2.example".to_string()]);
        assert_ne!(
            subscriptions_digest(&[a.clone(), b.clone()]),
            subscriptions_digest(&[b, a])
        );
        assert_ne!(
            subscriptions_digest(&[("ab".into(), vec!["c".into()])]),
            subscriptions_digest(&[("a".into(), vec!["bc".into()])])
        );
    }

    /// The relay count binds grouping: the same flat (tag, relay)
    /// sequence split into different entries is a different digest.
    #[test]
    fn digest_binds_grouping() {
        let grouped: [(String, Vec<String>); 1] =
            [("a1".into(), vec!["wss://r1.example".into(), "wss://r2.example".into()])];
        let split: [(String, Vec<String>); 2] = [
            ("a1".into(), vec!["wss://r1.example".into()]),
            ("a1".into(), vec!["wss://r2.example".into()]),
        ];
        assert_ne!(subscriptions_digest(&grouped), subscriptions_digest(&split));
    }

    /// An entry with an empty relay array still contributes its tag
    /// and a zero count — it is not invisible to the signature.
    #[test]
    fn empty_relay_entry_contributes_bytes() {
        let with_empty: [(String, Vec<String>); 1] = [("a1".into(), vec![])];
        assert_ne!(subscriptions_digest(&with_empty), subscriptions_digest(&[]));
    }

    // ─── Frozen cross-implementation fixtures ────────────────────────
    //
    // These hex strings are the normative Android wire contract,
    // generated by THIS module, re-verified with an independent Python
    // oracle, and mirrored in `google/fixtures/payload-fixtures.json`.
    // The Kotlin client's signed-payload builder must reproduce them
    // byte-for-byte; regenerate from here — never by hand — if the
    // format changes.
    //
    //   challenge = 32 bytes of 0x42, userKey "onym:key:aabb",
    //   timestamp "2026-08-22T12:00:00Z",
    //   fcmToken "fcm-registration-token-fixture",
    //   subscriptions [(a1b2c3d4e5f60718, [wss://nostr.onym.app,
    //   wss://relay.example.com]), (00ff00ff00ff00ff,
    //   [wss://nostr.onym.app])]

    const TS: &str = "2026-08-22T12:00:00Z";
    const USER_KEY: &str = "onym:key:aabb";
    const FCM_TOKEN: &[u8] = b"fcm-registration-token-fixture";
    const CHALLENGE: [u8; 32] = [0x42; 32];

    fn fixture_entries() -> Vec<(String, Vec<String>)> {
        vec![
            (
                "a1b2c3d4e5f60718".into(),
                vec!["wss://nostr.onym.app".into(), "wss://relay.example.com".into()],
            ),
            ("00ff00ff00ff00ff".into(), vec!["wss://nostr.onym.app".into()]),
        ]
    }

    #[test]
    fn subscriptions_digest_is_frozen() {
        assert_eq!(
            hex::encode(subscriptions_digest(&fixture_entries())),
            "058ea2fe4226d7fb35a804975feb9961e1800113e70fd39a7dd61647cbdd92b5"
        );
        // The digest shape is shared with the Apple crate: the same
        // subscription list digests identically on both platforms.
    }

    #[test]
    fn a_single_entry_without_relays_and_the_empty_list_are_frozen() {
        let single: [(String, Vec<String>); 1] = [("a1b2c3d4e5f60718".into(), vec![])];
        assert_eq!(
            hex::encode(subscriptions_digest(&single)),
            "03a2f27940d35cb25a941ba710b844a82cf4aabf50aa0c893785cf8726aab8b8"
        );
        assert_eq!(
            hex::encode(subscriptions_digest(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn register_fixture_is_frozen() {
        let expected = "0000001d6f6e796d2d707573682d616e64726f69642d72656769737465722d7631\
000000204242424242424242424242424242424242424242424242424242424242\
4242420000000d6f6e796d3a6b65793a6161626200000014323032362d30382d32\
325431323a30303a30305a0000001e66636d2d726567697374726174696f6e2d74\
6f6b656e2d6669787475726500000020058ea2fe4226d7fb35a804975feb9961e1\
800113e70fd39a7dd61647cbdd92b5";
        let digest = subscriptions_digest(&fixture_entries());
        let payload = register(&CHALLENGE, USER_KEY, TS, FCM_TOKEN, &digest);
        assert_eq!(hex::encode(&payload), expected.replace('\n', ""));
        assert_eq!(request_hash(&payload), "yT_lZpAo7F9EkQoUqA1VH1WzNsZghk0Yrt4RkhF9bKo");
    }

    #[test]
    fn unregister_fixture_is_frozen() {
        let expected = "0000001f6f6e796d2d707573682d616e64726f69642d756e72656769737465722d\
763100000020424242424242424242424242424242424242424242424242424242\
42424242420000000d6f6e796d3a6b65793a6161626200000014323032362d3038\
2d32325431323a30303a30305a0000001e66636d2d726567697374726174696f6e\
2d746f6b656e2d6669787475726500000000";
        let payload = unregister(&CHALLENGE, USER_KEY, TS, FCM_TOKEN);
        assert_eq!(hex::encode(&payload), expected.replace('\n', ""));
        assert_eq!(request_hash(&payload), "j3AjWzsTgKkqD6P7-PUKonDDW0z3ssdMMUyqmHZxWDw");
    }
}
