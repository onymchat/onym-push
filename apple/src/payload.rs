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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_length_prefixed_big_endian() {
        let out = unregister(Some(b"ab"), "k", "2026-08-22T12:00:00Z", &[0x01]);
        // context + token(2) + userKey(1) + timestamp(20) + apnsToken(1)
        // + empty digest, each with a 4-byte prefix.
        assert_eq!(out.len(), 4 * 6 + UNREGISTER_CONTEXT.len() + 2 + 1 + 20 + 1);
        assert_eq!(&out[0..4], &(UNREGISTER_CONTEXT.len() as u32).to_be_bytes());
    }

    /// The property length-prefixing exists for: no two different field
    /// splits may produce the same bytes.
    #[test]
    fn field_boundaries_are_unambiguous() {
        assert_ne!(
            unregister(Some(b"ab"), "c", "t", &[]),
            unregister(Some(b"a"), "bc", "t", &[])
        );
    }

    #[test]
    fn register_and_unregister_are_domain_separated() {
        let digest = [0u8; 32];
        assert_ne!(
            register(Some(b"t"), "u", "ts", b"tok", &digest),
            unregister(Some(b"t"), "u", "ts", b"tok")
        );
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

    /// An absent token and an empty one ARE deliberately
    /// interchangeable at the byte level — both encode as a zero-length
    /// field, matching the client, which never distinguishes them
    /// either.
    #[test]
    fn absent_and_empty_token_agree_with_the_client() {
        let digest = [0u8; 32];
        assert_eq!(
            register(None, "u", "ts", b"tok", &digest),
            register(Some(&[]), "u", "ts", b"tok", &digest)
        );
    }

    // ─── Cross-implementation fixtures ───────────────────────────────
    //
    // These hex strings were recomputed with an independent Python
    // oracle over the inputs below; the iOS client's own
    // `SignedPushSessionPayload` (Packages/OnymPush) pins the identical
    // values. They are the only thing standing between this
    // implementation, the Swift one, and a silent drift that would
    // reject every real signature — regenerate them from the oracle,
    // never by hand, if the payload format ever changes.
    //
    //   timestamp "2026-08-22T12:00:00Z", token "device-token",
    //   userKey "onym:key:aabb", apnsToken 0a0b0c0deeff,
    //   subscriptions [(a1b2c3d4e5f60718, [wss://nostr.onym.app,
    //   wss://relay.example.com]), (00ff00ff00ff00ff,
    //   [wss://nostr.onym.app])]

    const TS: &str = "2026-08-22T12:00:00Z";
    const USER_KEY: &str = "onym:key:aabb";
    const TOKEN: &[u8] = b"device-token";
    const APNS_TOKEN: &[u8] = &[0x0a, 0x0b, 0x0c, 0x0d, 0xee, 0xff];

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
    fn subscriptions_digest_matches_the_swift_client() {
        assert_eq!(
            hex::encode(subscriptions_digest(&fixture_entries())),
            "058ea2fe4226d7fb35a804975feb9961e1800113e70fd39a7dd61647cbdd92b5"
        );
    }

    #[test]
    fn register_matches_the_swift_client_byte_for_byte() {
        let expected = "000000156f6e796d2d707573682d72656769737465722d76310000000c646576696365\
2d746f6b656e0000000d6f6e796d3a6b65793a6161626200000014323032362d30382d\
32325431323a30303a30305a000000060a0b0c0deeff00000020058ea2fe4226d7fb35\
a804975feb9961e1800113e70fd39a7dd61647cbdd92b5";
        let digest = subscriptions_digest(&fixture_entries());
        assert_eq!(
            hex::encode(register(Some(TOKEN), USER_KEY, TS, APNS_TOKEN, &digest)),
            expected.replace('\n', "")
        );
    }

    /// The simulator / enterprise-build case: no device token at all.
    #[test]
    fn register_without_token_matches_the_swift_client() {
        let expected = "000000156f6e796d2d707573682d72656769737465722d7631000000000000000d6f6e\
796d3a6b65793a6161626200000014323032362d30382d32325431323a30303a30305a\
000000060a0b0c0deeff00000020058ea2fe4226d7fb35a804975feb9961e1800113e7\
0fd39a7dd61647cbdd92b5";
        let digest = subscriptions_digest(&fixture_entries());
        assert_eq!(
            hex::encode(register(None, USER_KEY, TS, APNS_TOKEN, &digest)),
            expected.replace('\n', "")
        );
    }

    #[test]
    fn unregister_matches_the_swift_client_byte_for_byte() {
        let expected = "000000176f6e796d2d707573682d756e72656769737465722d76310000000c64657669\
63652d746f6b656e0000000d6f6e796d3a6b65793a6161626200000014323032362d30\
382d32325431323a30303a30305a000000060a0b0c0deeff00000000";
        assert_eq!(
            hex::encode(unregister(Some(TOKEN), USER_KEY, TS, APNS_TOKEN)),
            expected.replace('\n', "")
        );
    }
}
