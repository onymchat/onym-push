//! HTTP surface: health, the envelope public key, and the two
//! registration endpoints.
//!
//! Everything here is authenticated the way the moderation backend
//! authenticates sessions: a signed, timestamped, single-use payload
//! (see `payload.rs`), plus a fresh DeviceCheck token when configured.
//! Nothing here logs an IP, a token, or a tag above debug level.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::config::Config;
use crate::crypto::{self, TokenEnvelope};
use crate::devicecheck::DeviceCheck;
use crate::error::Error;
use crate::store::Store;
use crate::{payload, ssrf, util};

pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub device_check: Option<DeviceCheck>,
    pub envelope_secret: x25519_dalek::StaticSecret,
    pub envelope_public: x25519_dalek::PublicKey,
    pub storage_key: [u8; 32],
    /// Pinged after any registration change; the relay pool reloads
    /// its filter sets when it fires.
    pub registrations_changed: tokio::sync::Notify,
    /// Fixed-window counter for the register/unregister endpoints:
    /// (window start, requests admitted so far). Process-wide and
    /// deliberately NOT per-IP — this service never reads or keeps a
    /// client address; per-source limiting belongs at the operator's
    /// edge. See `claim_register_slot`.
    pub register_window: std::sync::Mutex<(OffsetDateTime, u32)>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/registration-key", get(registration_key))
        .route("/v1/register", post(register))
        .route("/v1/unregister", post(unregister))
        .with_state(state)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// The static X25519 key clients encrypt their APNs token to. Public
/// by design; fetched before each register call so key rotation needs
/// no client release.
async fn registration_key(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({ "publicKey": util::base64_encode(state.envelope_public.as_bytes()) }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionEntry {
    tag: String,
    relays: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterRequest {
    user_key: String,
    timestamp: String,
    signature: String,
    device_token: Option<String>,
    token_envelope: TokenEnvelope,
    subscriptions: Vec<SubscriptionEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegisterResponse {
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnregisterRequest {
    user_key: String,
    timestamp: String,
    signature: String,
    device_token: Option<String>,
    token_envelope: TokenEnvelope,
}

/// One admission from the fixed per-minute window shared by register
/// and unregister. Before the session signature is even looked at,
/// each of these requests can cost an outbound DeviceCheck call and
/// DNS lookups — without a budget the endpoint is an unauthenticated
/// outbound amplifier. Split from the handlers so the window
/// arithmetic is testable with an injected `now`.
fn claim_register_slot(state: &AppState, now: OffsetDateTime) -> Result<(), Error> {
    let mut window = state.register_window.lock().unwrap_or_else(|p| p.into_inner());
    if now - window.0 >= time::Duration::minutes(1) {
        *window = (now, 0);
    }
    if window.1 >= state.config.register_rate_limit_per_min {
        return Err(Error::RateLimited(
            "registration is throttled; retry shortly".into(),
        ));
    }
    window.1 += 1;
    Ok(())
}

async fn register(
    State(state): State<Arc<AppState>>,
    Json(request): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, Error> {
    claim_register_slot(&state, OffsetDateTime::now_utc())?;
    // Cheap syntactic validation first, before any crypto or network.
    // Two views of the subscription list: the wire shape feeds the
    // signature digest (the client signed exactly what it sent — no
    // sorting, no dedup, no normalization), the normalized set is what
    // gets stored and watched.
    let mut wire_entries: Vec<(String, Vec<String>)> = Vec::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut distinct_tags = std::collections::BTreeSet::new();
    for (index, entry) in request.subscriptions.iter().enumerate() {
        validate_tag(&entry.tag)?;
        distinct_tags.insert(entry.tag.as_str());
        if entry.relays.is_empty() {
            // The index, not the tag: the index is what the client
            // needs to find the broken entry, and error bodies should
            // not echo valid inbox tags back where a proxy or client
            // log might keep them.
            return Err(Error::BadRequest(format!(
                "subscription entry {index} names no relays"
            )));
        }
        wire_entries.push((entry.tag.clone(), entry.relays.clone()));
        for relay in &entry.relays {
            let normalized = ssrf::normalize_relay_url(relay).map_err(Error::RelayInvalid)?;
            pairs.push((entry.tag.clone(), normalized));
        }
    }
    // The cap counts what the device would actually watch: distinct
    // tags, not raw entries, so a duplicated tag counts once.
    if distinct_tags.len() > state.config.max_tags_per_device {
        return Err(Error::Capacity(format!(
            "at most {} tags per device",
            state.config.max_tags_per_device
        )));
    }
    pairs.sort();
    pairs.dedup();
    // The per-tag relay cap counts what would actually be watched:
    // distinct relays per distinct tag over the whole request, after
    // normalization and dedup. Counting per entry instead would let the
    // same tag split across entries multiply its relay budget.
    {
        let mut relays_per_tag: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for (tag, _) in &pairs {
            let count = relays_per_tag.entry(tag.as_str()).or_insert(0);
            *count += 1;
            if *count > state.config.max_relays_per_tag {
                return Err(Error::Capacity(format!(
                    "at most {} relays per tag",
                    state.config.max_relays_per_tag
                )));
            }
        }
    }
    // The remaining per-device caps are just as deterministic from the
    // request alone, so they too run before any crypto or network —
    // an anonymous caller's refusal must cost no outbound call. The
    // authoritative GLOBAL pool check stays inside the store
    // transaction, which is the only place it cannot race.
    let device_urls: BTreeSet<&str> = pairs
        .iter()
        .map(|(_, relay_url)| relay_url.as_str())
        .filter(|relay_url| *relay_url != state.config.default_relay)
        .collect();
    // Distinct third-party hosts this device would hold. Bounds what
    // one registration can add to the shared pool — and bounds the
    // DNS lookups below to at most this many names.
    let device_hosts: BTreeSet<&str> =
        device_urls.iter().map(|relay_url| ssrf::relay_host(relay_url)).collect();
    if device_hosts.len() > state.config.max_relays_per_device {
        return Err(Error::Capacity(format!(
            "at most {} distinct third-party relay hosts per device",
            state.config.max_relays_per_device
        )));
    }
    // Distinct URLs per host, counted over THIS DEVICE's set only.
    // Paths are genuinely different endpoints, but a device must not
    // mint paths to multiply its own footprint. Deliberately not a
    // pool-wide count: that would let a handful of fabricated
    // registrations block every other device from a popular host.
    // Cross-device amplification stays bounded by the global URL cap.
    {
        let mut urls_per_host: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for relay_url in &device_urls {
            let count = urls_per_host.entry(ssrf::relay_host(relay_url)).or_insert(0);
            *count += 1;
            if *count > state.config.max_relays_per_host {
                return Err(Error::Capacity(format!(
                    "at most {} distinct relay URLs per host",
                    state.config.max_relays_per_host
                )));
            }
        }
    }

    let apns_token = open_envelope(&state, &request.token_envelope)?;
    let device_token = decode_optional_token(request.device_token.as_deref())?;
    let digest = payload::subscriptions_digest(&wire_entries);
    let signed = payload::register(
        device_token.as_deref(),
        &request.user_key,
        &request.timestamp,
        &apns_token,
        &digest,
    );
    // Freshness before the signature check — it is cheaper — and
    // freshness ONLY: the signature is CLAIMED last, inside the store
    // write's transaction, so a transient refusal (capacity, a relay
    // that briefly fails to resolve, a DeviceCheck hiccup) does not
    // burn it and the client's retry of the identical body can
    // succeed.
    check_session_freshness(&state, &request.timestamp)?;
    verify_user_signature(&request.user_key, &signed, &request.signature)?;
    // Everything deterministic has passed; only now may the request
    // cost outbound calls — one DeviceCheck round trip, then DNS.
    validate_device(&state, device_token.as_deref()).await?;

    // Only relays that pass the public-resolution check are accepted.
    // The watcher re-checks at every connect; this refusal at
    // registration is what gives the client an actionable error. The
    // default relay is the operator's own and skips the lookup.
    // Resolution is a property of the HOST, so the lookups are deduped
    // by host — the per-device host cap above bounds them to at most
    // `max_relays_per_device` names. They run concurrently — serially,
    // a request full of slow names could hold the handler for minutes.
    let lookups = device_hosts
        .iter()
        .map(|host| format!("wss://{host}"))
        .collect::<Vec<_>>();
    let lookups = lookups.iter().map(|url| ssrf::resolves_publicly(url));
    futures_util::future::try_join_all(lookups).await.map_err(Error::RelayInvalid)?;

    let device_id = util::sha256_hex(&apns_token);
    let encrypted_token = crypto::encrypt_for_storage(&apns_token, &state.storage_key)
        .map_err(Error::Internal)?;
    // Everything fallible has passed. The store claims the signature
    // single-use, enforces the global relay cap (with its grandfather
    // clause), and writes the registration in ONE transaction: a
    // concurrent registration cannot slip the pool past the cap
    // between a check here and the write, and a capacity rollback
    // un-claims the signature so the identical retry stays valid.
    let now = OffsetDateTime::now_utc();
    state.store.upsert_registration(
        &device_id,
        &encrypted_token,
        &pairs,
        now.unix_timestamp(),
        &request.signature,
        now.unix_timestamp() - state.config.session_max_skew_secs * 2,
        state.config.max_relays_global,
        &state.config.default_relay,
    )?;
    state.registrations_changed.notify_waiters();
    tracing::debug!(tags = pairs.len(), "registration upserted");

    let expires = now + time::Duration::days(state.config.stale_days);
    Ok(Json(RegisterResponse { expires_at: util::format_timestamp(expires) }))
}

async fn unregister(
    State(state): State<Arc<AppState>>,
    Json(request): Json<UnregisterRequest>,
) -> Result<Json<serde_json::Value>, Error> {
    // Shares the register window: the point is one budget on the
    // whole unauthenticated registration surface.
    claim_register_slot(&state, OffsetDateTime::now_utc())?;
    let apns_token = open_envelope(&state, &request.token_envelope)?;
    let device_token = decode_optional_token(request.device_token.as_deref())?;
    let signed = payload::unregister(
        device_token.as_deref(),
        &request.user_key,
        &request.timestamp,
        &apns_token,
    );
    check_session_freshness(&state, &request.timestamp)?;
    verify_user_signature(&request.user_key, &signed, &request.signature)?;
    // No DeviceCheck on unregister: proving control of the token (the
    // envelope decrypted, and the signature covers its content) is
    // enough authority to delete, and deletion is the harmless
    // direction.

    let device_id = util::sha256_hex(&apns_token);
    // Claim last, immediately before the delete it authorizes.
    claim_session(&state, &request.signature)?;
    if state.store.delete_device(&device_id)? {
        state.registrations_changed.notify_waiters();
    }
    // Idempotent by design: unregistering an unknown device is a
    // success, so a client retrying after a lost response converges.
    Ok(Json(json!({ "status": "ok" })))
}

fn open_envelope(state: &AppState, envelope: &TokenEnvelope) -> Result<Vec<u8>, Error> {
    let token = crypto::open_token_envelope(envelope, &state.envelope_secret)
        .map_err(Error::BadRequest)?;
    // APNs tokens are 32 bytes today; Apple documents the length as
    // variable, so bound rather than pin it.
    if token.is_empty() || token.len() > 128 {
        return Err(Error::BadRequest(format!(
            "push token is {} bytes, expected 1..=128",
            token.len()
        )));
    }
    Ok(token)
}

/// A registered tag is the first 8 bytes of a SHA-256, lowercase hex —
/// 16 characters. Anything else is not an inbox tag.
fn validate_tag(tag: &str) -> Result<(), Error> {
    if tag.len() == 16 && tag.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(Error::BadRequest(format!("{tag:?} is not an inbox tag")))
    }
}

fn decode_optional_token(raw: Option<&str>) -> Result<Option<Vec<u8>>, Error> {
    match raw {
        None => Ok(None),
        Some(value) => util::base64_decode(value)
            .map(Some)
            .ok_or_else(|| Error::BadRequest("deviceToken is not base64".into())),
    }
}

/// Verify an Ed25519 signature made by the user's identity key, named
/// by its `onym:key:<hex>` reference. The key authenticates this call
/// and is then dropped — nothing derived from it is stored.
fn verify_user_signature(user_key: &str, message: &[u8], signature: &str) -> Result<(), Error> {
    let key_bytes = util::key_bytes_from_reference(user_key)
        .ok_or_else(|| Error::BadRequest(format!("{user_key:?} is not an onym:key: reference")))?;
    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| Error::BadRequest("user key is not 32 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| Error::BadRequest(format!("user key is not a valid Ed25519 key: {e}")))?;
    let raw = util::base64_decode(signature)
        .ok_or_else(|| Error::BadRequest("signature is not base64".into()))?;
    let signature = Signature::from_slice(&raw)
        .map_err(|e| Error::BadRequest(format!("signature is malformed: {e}")))?;
    key.verify_strict(message, &signature)
        .map_err(|_| Error::SignatureInvalid("identity signature did not verify".into()))
}

/// A signed session is fresh and single-use. The signature covers a
/// timestamp, so without a freshness check a captured body is
/// replayable forever; taking the signature single-use (see
/// [`claim_session`]) closes the window entirely. Freshness is checked
/// early because it is cheap; the claim happens last so that a refusal
/// between the two does not burn the signature.
fn check_session_freshness(state: &AppState, timestamp: &str) -> Result<(), Error> {
    let stamped = util::parse_timestamp(timestamp)
        .map_err(|e| Error::BadRequest(format!("timestamp: {e}")))?;
    let now = OffsetDateTime::now_utc();
    let skew = (now - stamped).whole_seconds().abs();
    if skew > state.config.session_max_skew_secs {
        return Err(Error::SignatureInvalid(format!(
            "session timestamp is {skew}s from now (limit {}s)",
            state.config.session_max_skew_secs
        )));
    }
    Ok(())
}

/// Take the signature single-use (the unregister path — register
/// claims inside its store transaction). Called immediately before the
/// delete the session authorizes, after every other refusal has had
/// its chance — a request refused for a transient reason must remain
/// resubmittable as-is.
fn claim_session(state: &AppState, signature: &str) -> Result<(), Error> {
    let now = OffsetDateTime::now_utc();
    let retain_before = now.unix_timestamp() - state.config.session_max_skew_secs * 2;
    let fresh =
        state.store.claim_signature(signature, now.unix_timestamp(), retain_before)?;
    if !fresh {
        return Err(Error::SignatureInvalid("session signature already used".into()));
    }
    Ok(())
}

/// Require a fresh DeviceCheck token when the credentials are
/// configured. A missing token is refused — before any network call —
/// unless the operator opted out (`PUSH_ALLOW_NO_DEVICECHECK`) or the
/// environment is development, where simulators cannot mint one. A
/// present token Apple rejects is always refused.
async fn validate_device(state: &AppState, device_token: Option<&[u8]>) -> Result<(), Error> {
    let Some(device_check) = &state.device_check else {
        return Ok(());
    };
    let Some(token) = device_token else {
        if state.config.allow_no_devicecheck
            || state.config.devicecheck_environment
                == crate::devicecheck::Environment::Development
        {
            return Ok(());
        }
        return Err(Error::SignatureInvalid(
            "deviceToken is required: this service verifies device attestation".into(),
        ));
    };
    let encoded = util::base64_encode(token);
    if device_check.validate(&encoded).await? {
        Ok(())
    } else {
        Err(Error::SignatureInvalid("Apple rejected the device token".into()))
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::testutil::{self, TestUser};

    async fn call(state: &Arc<AppState>, path: &str, body: Value) -> (StatusCode, Value) {
        let response = router(Arc::clone(state))
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    const APNS_TOKEN: &[u8] = &[0x0a, 0x0b, 0x0c, 0x0d];

    fn register_body(state: &AppState, user: &TestUser, subs: &[(&str, &[&str])]) -> Value {
        let timestamp = util::format_timestamp(OffsetDateTime::now_utc());
        register_body_at(state, user, subs, &timestamp)
    }

    fn register_body_at(
        state: &AppState,
        user: &TestUser,
        subs: &[(&str, &[&str])],
        timestamp: &str,
    ) -> Value {
        let envelope = testutil::seal_envelope(APNS_TOKEN, &state.envelope_public);
        let wire_entries: Vec<(String, Vec<String>)> = subs
            .iter()
            .map(|(tag, relays)| {
                (tag.to_string(), relays.iter().map(|r| r.to_string()).collect())
            })
            .collect();
        let digest = crate::payload::subscriptions_digest(&wire_entries);
        let signed = crate::payload::register(
            None,
            &user.key_reference(),
            timestamp,
            APNS_TOKEN,
            &digest,
        );
        json!({
            "userKey": user.key_reference(),
            "timestamp": timestamp,
            "signature": user.sign_base64(&signed),
            "tokenEnvelope": {
                "ephemeralPublicKey": envelope.ephemeral_public_key,
                "nonce": envelope.nonce,
                "ciphertext": envelope.ciphertext,
                "authenticationTag": envelope.authentication_tag,
            },
            "subscriptions": subs.iter().map(|(tag, relays)| json!({
                "tag": tag,
                "relays": relays,
            })).collect::<Vec<_>>(),
        })
    }

    fn unregister_body(state: &AppState, user: &TestUser, skew_secs: i64) -> Value {
        let envelope = testutil::seal_envelope(APNS_TOKEN, &state.envelope_public);
        let timestamp =
            util::format_timestamp(OffsetDateTime::now_utc() + time::Duration::seconds(skew_secs));
        let signed = crate::payload::unregister(
            None,
            &user.key_reference(),
            &timestamp,
            APNS_TOKEN,
        );
        json!({
            "userKey": user.key_reference(),
            "timestamp": timestamp,
            "signature": user.sign_base64(&signed),
            "tokenEnvelope": {
                "ephemeralPublicKey": envelope.ephemeral_public_key,
                "nonce": envelope.nonce,
                "ciphertext": envelope.ciphertext,
                "authenticationTag": envelope.authentication_tag,
            },
        })
    }

    const TAG: &str = "a1b2c3d4e5f60718";

    #[tokio::test]
    async fn a_valid_registration_is_stored_and_answered_with_an_expiry() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(answer["expiresAt"].is_string());

        let devices = state.store.devices_for_tag_on_relay(TAG, "wss://nostr.onym.app").unwrap();
        assert_eq!(devices.len(), 1);
        // The stored token is encrypted, not the raw bytes.
        assert_ne!(devices[0].1, APNS_TOKEN);
        assert_eq!(
            crate::crypto::decrypt_from_storage(&devices[0].1, &state.storage_key).unwrap(),
            APNS_TOKEN
        );
    }

    #[tokio::test]
    async fn a_wrong_signature_is_refused() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        let mut body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        // Signed by a different key than the one presented.
        let other = TestUser::new(2);
        body["userKey"] = json!(other.key_reference());
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer["error"], "signature_invalid");
    }

    #[tokio::test]
    async fn a_stale_timestamp_is_refused() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        let stale = util::format_timestamp(OffsetDateTime::now_utc() - time::Duration::hours(2));
        let body = register_body_at(&state, &user, &[(TAG, &["wss://nostr.onym.app"])], &stale);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer["error"], "signature_invalid");
    }

    #[tokio::test]
    async fn a_replayed_signature_is_refused() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        let (first, _) = call(&state, "/v1/register", body.clone()).await;
        assert_eq!(first, StatusCode::OK);
        let (replay, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(replay, StatusCode::UNAUTHORIZED);
        assert_eq!(answer["error"], "signature_invalid");
    }

    #[tokio::test]
    async fn malformed_tags_and_relays_are_refused() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);

        let (status, answer) =
            call(&state, "/v1/register", register_body(&state, &user, &[("not-a-tag", &["wss://nostr.onym.app"])])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");

        let (status, answer) =
            call(&state, "/v1/register", register_body(&state, &user, &[(TAG, &["ws://nostr.onym.app"])])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(answer["error"], "relay_invalid");
    }

    #[tokio::test]
    async fn the_per_device_tag_cap_holds() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        // test_config allows 4 tags; present 5.
        let tags: Vec<String> = (0..5).map(|i| format!("{i:016x}")).collect();
        let subs: Vec<(&str, &[&str])> =
            tags.iter().map(|t| (t.as_str(), ["wss://nostr.onym.app"].as_slice())).collect();
        let (status, answer) = call(&state, "/v1/register", register_body(&state, &user, &subs)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer["error"], "capacity");
    }

    /// The cap counts what the device would watch: a tag repeated
    /// across entries is one tag, not several.
    #[tokio::test]
    async fn duplicate_tags_count_once_against_the_cap() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        // Five entries, one distinct tag — under the cap of 4.
        let subs: Vec<(&str, &[&str])> =
            (0..5).map(|_| (TAG, ["wss://nostr.onym.app"].as_slice())).collect();
        let (status, answer) =
            call(&state, "/v1/register", register_body(&state, &user, &subs)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// The per-tag relay cap counts distinct relays per distinct TAG,
    /// not per entry: the same tag split across four entries with one
    /// relay each is four relays for that tag, and a cap of two
    /// refuses it. (Refused before any crypto or DNS, so the fake
    /// domains never resolve.)
    #[tokio::test]
    async fn the_per_tag_relay_cap_counts_across_split_entries() {
        let state = testutil::make_state(testutil::test_config());
        // An empty stub, like the neighbouring ordering tests: the
        // refusal must not silently start depending on the network if
        // the cap-before-DNS ordering ever changes.
        crate::ssrf::stub_resolver::install(&[]);
        let user = TestUser::new(1);
        let relays: Vec<String> =
            (1..=4).map(|i| format!("wss://r{i}.example.com")).collect();
        let singles: Vec<[&str; 1]> = relays.iter().map(|r| [r.as_str()]).collect();
        let subs: Vec<(&str, &[&str])> =
            singles.iter().map(|r| (TAG, r.as_slice())).collect();
        let (status, answer) =
            call(&state, "/v1/register", register_body(&state, &user, &subs)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["error"], "capacity");
        assert!(
            crate::ssrf::stub_resolver::lookups().is_empty(),
            "the refusal must cost no DNS"
        );
    }

    /// A transient refusal must not burn the single-use signature:
    /// once the cause is gone, resubmitting the IDENTICAL body
    /// succeeds. Exercised with the global relay cap — a NET-GROWTH
    /// request is refused while another device holds the pool, and
    /// accepted after that device unregisters.
    #[tokio::test]
    async fn a_capacity_refusal_does_not_burn_the_signature() {
        let mut config = testutil::test_config();
        config.max_relays_global = 1;
        let state = testutil::make_state(config);
        crate::ssrf::stub_resolver::install(&["fourth.example.com"]);
        // Another device already fills the one-relay pool, so a new
        // third-party relay would be net growth past the cap.
        state
            .store
            .seed_registration(
                "other-device",
                b"enc",
                &[("00ff00ff00ff00ff".to_string(), "wss://third.example.com".to_string())],
                100,
            )
            .unwrap();

        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://fourth.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["error"], "capacity");

        // The other device unregisters; the identical body — same
        // timestamp, same signature bytes — now succeeds, proving the
        // refusal claimed nothing.
        state.store.delete_device("other-device").unwrap();
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// The grandfather clause end to end: other devices fill the pool
    /// past what this device could newly ask for, yet its replace-all
    /// refresh of relays it already holds succeeds — the pool does not
    /// grow, so the cap has nothing to refuse. A shrink succeeds too.
    #[tokio::test]
    async fn a_refresh_is_never_starved_by_a_full_pool() {
        let mut config = testutil::test_config();
        config.max_relays_global = 1;
        let state = testutil::make_state(config);
        crate::ssrf::stub_resolver::install(&["mine.example.com"]);

        // This device registers its relay while there is room.
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://mine.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");

        // Another device fills the pool past the cap (seeded directly:
        // the store models an operator-lowered cap the same way).
        state
            .store
            .seed_registration(
                "other-device",
                b"enc",
                &[("00ff00ff00ff00ff".to_string(), "wss://third.example.com".to_string())],
                100,
            )
            .unwrap();

        // The periodic refresh — the same subscription set, a fresh
        // timestamp (a real refresh comes later, and an identical-
        // second body would reuse the signature bytes and be refused
        // as a replay) — succeeds although the pool is over cap:
        // nothing grows.
        let later =
            util::format_timestamp(OffsetDateTime::now_utc() + time::Duration::seconds(5));
        let refresh =
            register_body_at(&state, &user, &[(TAG, &["wss://mine.example.com"])], &later);
        let (status, answer) = call(&state, "/v1/register", refresh).await;
        assert_eq!(status, StatusCode::OK, "{answer}");

        // A shrink to the default relay only also succeeds.
        let shrink = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        let (status, answer) = call(&state, "/v1/register", shrink).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// With DeviceCheck configured, a registration without a device
    /// token is refused — before any call to Apple leaves the process.
    #[tokio::test]
    async fn a_missing_device_token_is_refused_when_devicecheck_is_configured() {
        let mut config = testutil::test_config();
        config.devicecheck_environment = crate::devicecheck::Environment::Production;
        // The base URL is never reached: the refusal happens before
        // any network call when the token is absent.
        let device_check =
            crate::devicecheck::DeviceCheck::for_tests("http://unreachable.invalid".into());
        let state = testutil::make_state_with_device_check(config, Some(device_check));
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        assert_eq!(answer["error"], "signature_invalid");
    }

    /// The two sanctioned ways around the missing-token refusal: the
    /// development environment (simulators cannot mint a token), and
    /// the explicit operator opt-out.
    #[tokio::test]
    async fn development_env_or_explicit_opt_out_allow_a_missing_token() {
        for (environment, allow) in [
            (crate::devicecheck::Environment::Development, false),
            (crate::devicecheck::Environment::Production, true),
        ] {
            let mut config = testutil::test_config();
            config.devicecheck_environment = environment;
            config.allow_no_devicecheck = allow;
            let device_check =
                crate::devicecheck::DeviceCheck::for_tests("http://unreachable.invalid".into());
            let state = testutil::make_state_with_device_check(config, Some(device_check));
            let user = TestUser::new(1);
            let body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
            let (status, answer) = call(&state, "/v1/register", body).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
    }

    #[tokio::test]
    async fn unregister_deletes_and_is_idempotent() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        let (status, _) = call(
            &state,
            "/v1/register",
            register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = call(&state, "/v1/unregister", unregister_body(&state, &user, 0)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(state
            .store
            .devices_for_tag_on_relay(TAG, "wss://nostr.onym.app")
            .unwrap()
            .is_empty());

        // Unregistering again converges rather than erroring. (A
        // distinct timestamp, as any real retry after a beat would
        // carry — an identical-second retry reuses the same signature
        // bytes and is refused as a replay, which is the single-use
        // rule doing its job.)
        let (status, _) = call(&state, "/v1/unregister", unregister_body(&state, &user, 1)).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// The per-host URL cap is the device's own: a fourth distinct URL
    /// on one host (cap 3 in test_config) refuses with 422 capacity —
    /// before any DNS, which the stub's empty lookup log proves.
    #[tokio::test]
    async fn a_devices_own_fourth_url_on_one_host_is_refused_before_dns() {
        let state = testutil::make_state(testutil::test_config());
        crate::ssrf::stub_resolver::install(&["relay.example.com"]);
        let user = TestUser::new(1);
        let second_tag = "00ff00ff00ff00ff";
        let body = register_body(
            &state,
            &user,
            &[
                (TAG, &["wss://relay.example.com/1", "wss://relay.example.com/2"]),
                (second_tag, &["wss://relay.example.com/3", "wss://relay.example.com/4"]),
            ],
        );
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["error"], "capacity");
        assert!(answer["message"].as_str().unwrap().contains("per host"), "{answer}");
        assert!(
            crate::ssrf::stub_resolver::lookups().is_empty(),
            "the refusal must cost no DNS"
        );
    }

    /// ...and it is NOT a pool-wide count: another device's URLs on a
    /// host do not block this device from registering that host.
    #[tokio::test]
    async fn another_devices_urls_do_not_block_a_host_for_this_device() {
        let mut config = testutil::test_config();
        config.max_relays_global = 10;
        let state = testutil::make_state(config);
        crate::ssrf::stub_resolver::install(&["relay.example.com"]);
        // Another device already holds three URLs (its own per-host
        // maximum) on the host.
        state
            .store
            .seed_registration(
                "other-device",
                b"enc",
                &[
                    ("00ff00ff00ff00ff".to_string(), "wss://relay.example.com/1".to_string()),
                    ("00ff00ff00ff00ff".to_string(), "wss://relay.example.com/2".to_string()),
                    ("00ff00ff00ff00ff".to_string(), "wss://relay.example.com/3".to_string()),
                ],
                100,
            )
            .unwrap();
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://relay.example.com/mine"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// Too many hosts refuses with capacity BEFORE any DNS — the
    /// unresolvable names in the request are never looked up — while
    /// the same names within the caps fail as relay_invalid, proving
    /// the ordering: deterministic caps first, network last.
    #[tokio::test]
    async fn cap_refusals_cost_no_dns_and_precede_resolution() {
        let state = testutil::make_state(testutil::test_config());
        // The stub resolves nothing: any lookup would fail — and the
        // log shows whether one was even attempted.
        crate::ssrf::stub_resolver::install(&[]);
        let user = TestUser::new(1);
        // Four distinct hosts against test_config's per-device cap of
        // three, spread across tags to stay inside the per-tag cap.
        let body = register_body(
            &state,
            &user,
            &[
                (TAG, &["wss://a.example.com", "wss://b.example.com"]),
                ("00ff00ff00ff00ff", &["wss://c.example.com", "wss://d.example.com"]),
            ],
        );
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["error"], "capacity");
        assert!(crate::ssrf::stub_resolver::lookups().is_empty(), "no DNS may have run");

        // Within the caps, the same unresolvable names DO reach DNS
        // and refuse as relay_invalid.
        let body = register_body(&state, &user, &[(TAG, &["wss://a.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error"], "relay_invalid");
        assert_eq!(crate::ssrf::stub_resolver::lookups(), vec!["a.example.com".to_string()]);
    }

    /// DNS is deduped by HOST, not URL: two paths on one host cost one
    /// lookup.
    #[tokio::test]
    async fn dns_lookups_are_deduped_by_host() {
        let state = testutil::make_state(testutil::test_config());
        crate::ssrf::stub_resolver::install(&["relay.example.com"]);
        let user = TestUser::new(1);
        let body = register_body(
            &state,
            &user,
            &[(TAG, &["wss://relay.example.com/a", "wss://relay.example.com/b"])],
        );
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            crate::ssrf::stub_resolver::lookups(),
            vec!["relay.example.com".to_string()],
            "one host, one lookup"
        );
    }

    /// The load-bearing SSRF refusal, wired end to end: a relay whose
    /// name RESOLVES — but to a private address — is refused through
    /// POST /v1/register. The stub replaces only the lookup; the
    /// `is_global` filter this test exists to protect runs on the
    /// stubbed answer, so deleting that filter fails this test.
    #[tokio::test]
    async fn a_relay_resolving_to_a_private_address_is_refused() {
        use std::net::IpAddr;
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        for private in ["169.254.169.254", "10.0.0.5", "::1"] {
            let addr: IpAddr = private.parse().unwrap();
            crate::ssrf::stub_resolver::install_with(&[("relay.example.com", vec![addr])]);
            let body = register_body(&state, &user, &[(TAG, &["wss://relay.example.com"])]);
            let (status, answer) = call(&state, "/v1/register", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{private}: {answer}");
            assert_eq!(answer["error"], "relay_invalid", "{private}");
            assert_eq!(
                crate::ssrf::stub_resolver::lookups(),
                vec!["relay.example.com".to_string()],
                "{private}: the refusal must come from the address check, after one lookup"
            );
        }
        // One private address among public ones is still a refusal:
        // every resolved address must be global.
        crate::ssrf::stub_resolver::install_with(&[(
            "relay.example.com",
            vec![
                crate::ssrf::stub_resolver::PUBLIC_ADDR,
                "192.168.1.1".parse().unwrap(),
            ],
        )]);
        let body = register_body(&state, &user, &[(TAG, &["wss://relay.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error"], "relay_invalid");
        // The same wiring passes a genuinely public answer — proving
        // the refusals above came from the addresses, not the stub.
        crate::ssrf::stub_resolver::install_with(&[(
            "relay.example.com",
            vec![crate::ssrf::stub_resolver::PUBLIC_ADDR],
        )]);
        let body = register_body(&state, &user, &[(TAG, &["wss://relay.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// A name resolving to NO addresses is refused too — the empty
    /// answer must not slip past a filter that refuses nothing.
    #[tokio::test]
    async fn a_relay_resolving_to_no_addresses_is_refused() {
        let state = testutil::make_state(testutil::test_config());
        let user = TestUser::new(1);
        crate::ssrf::stub_resolver::install_with(&[("relay.example.com", vec![])]);
        let body = register_body(&state, &user, &[(TAG, &["wss://relay.example.com"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error"], "relay_invalid");
    }

    /// The fixed-window limiter: the window admits its budget, refuses
    /// the next request, and a new window admits again. Tested with an
    /// injected clock — the window arithmetic is what matters.
    #[test]
    fn the_register_window_admits_refuses_and_rolls_over() {
        let mut config = testutil::test_config();
        config.register_rate_limit_per_min = 2;
        let state = testutil::make_state(config);
        let start = OffsetDateTime::now_utc();
        assert!(claim_register_slot(&state, start).is_ok());
        assert!(claim_register_slot(&state, start + time::Duration::seconds(10)).is_ok());
        let refused = claim_register_slot(&state, start + time::Duration::seconds(20));
        assert!(matches!(refused, Err(Error::RateLimited(_))), "{refused:?}");
        // The window rolls over one minute after it opened.
        assert!(claim_register_slot(&state, start + time::Duration::seconds(61)).is_ok());
    }

    /// Register and unregister share one budget, and the refusal
    /// surfaces as HTTP 429 with the client-known "capacity" code.
    #[tokio::test]
    async fn the_rate_limit_answers_429_across_both_endpoints() {
        let mut config = testutil::test_config();
        config.register_rate_limit_per_min = 1;
        let state = testutil::make_state(config);
        let user = TestUser::new(1);
        let body = register_body(&state, &user, &[(TAG, &["wss://nostr.onym.app"])]);
        let (status, answer) = call(&state, "/v1/register", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        // The second request of the window — an unregister — is
        // refused with 429 and the capacity code.
        let (status, answer) = call(&state, "/v1/unregister", unregister_body(&state, &user, 0)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{answer}");
        assert_eq!(answer["error"], "capacity");
    }

    #[tokio::test]
    async fn the_registration_key_is_served() {
        let state = testutil::make_state(testutil::test_config());
        let response = router(Arc::clone(&state))
            .oneshot(Request::get("/v1/registration-key").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["publicKey"],
            util::base64_encode(state.envelope_public.as_bytes())
        );
    }
}
