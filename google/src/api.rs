//! HTTP surface: health, the envelope public key, the challenge
//! issuer, and the two registration endpoints.
//!
//! Everything here is authenticated the way the moderation backend's
//! Android profile authenticates sessions: a server-issued single-use
//! challenge folded into a signed, timestamped payload, plus a fresh
//! Play Integrity token — bound to the same payload through
//! `requestHash` — when configured. Nothing here logs an IP, a token,
//! or a tag above debug level.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::classifier;
use crate::config::Config;
use crate::crypto::{self, TokenEnvelope};
use crate::error::Error;
use crate::play_integrity::PlayIntegrity;
use crate::store::Store;
use crate::{payload, ssrf, util};

pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub play: Option<PlayIntegrity>,
    pub envelope_secret: x25519_dalek::StaticSecret,
    pub envelope_public: x25519_dalek::PublicKey,
    pub storage_key: [u8; 32],
    /// Pinged after any registration change; the relay pool reloads
    /// its filter sets when it fires.
    pub registrations_changed: tokio::sync::Notify,
    /// Fixed-window counter for the unauthenticated challenge
    /// endpoint: (window start, issues so far). See `challenge`.
    pub challenge_window: std::sync::Mutex<(OffsetDateTime, u32)>,
    /// Fixed-window counter for the register/unregister endpoints:
    /// (window start, requests admitted so far). Process-wide and
    /// deliberately NOT per-IP — this service never reads or keeps a
    /// client address; per-source limiting belongs at the operator's
    /// edge. See `claim_register_slot`.
    pub register_window: std::sync::Mutex<(OffsetDateTime, u32)>,
}

/// Unexpired challenges the store will hold before issuing refuses.
/// Bounds the table against a distributed request rate; legitimate
/// load never approaches it (challenges live `PUSH_CHALLENGE_TTL_SECS`
/// and are single-use).
const MAX_OUTSTANDING_CHALLENGES: i64 = 10_000;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/registration-key", get(registration_key))
        .route("/v1/challenge", post(challenge))
        .route("/v1/register", post(register))
        .route("/v1/unregister", post(unregister))
        .with_state(state)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// The static X25519 key clients encrypt their FCM token to. Public
/// by design; fetched before each register call so key rotation needs
/// no client release.
async fn registration_key(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({ "publicKey": util::base64_encode(state.envelope_public.as_bytes()) }))
}

// ─── Challenge ───────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ChallengeRequest {
    purpose: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedChallenge {
    /// Base64 of 32 random bytes. The client folds the *raw bytes*
    /// into its signed payload and passes the payload's hash to Play
    /// Integrity as `requestHash`; it presents this base64 string back
    /// verbatim so the payload can be recomputed here.
    challenge: String,
    expires_at: String,
}

/// Issue a single-use challenge for a register or unregister session.
/// Unauthenticated by design — a challenge authorizes nothing by
/// itself; it only lets the later signed request prove freshness and
/// give Play's `requestHash` something server-chosen to bind.
///
/// Unauthenticated also means abusable: without a bound, a loop grows
/// the challenges table at request-rate × TTL. Two caps close that —
/// a fixed-window issue rate (`PUSH_CHALLENGE_RATE_LIMIT_PER_MIN`;
/// 429, retryable backoff) and a ceiling on outstanding rows so the
/// table stays bounded even if the window budget is ever raised — the
/// ceiling is the tighter bound in practice.
async fn challenge(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ChallengeRequest>,
) -> Result<Json<IssuedChallenge>, Error> {
    if !matches!(request.purpose.as_str(), "register" | "unregister") {
        return Err(Error::BadRequest(format!(
            "unknown challenge purpose {:?} (expected register|unregister)",
            request.purpose
        )));
    }
    let now = OffsetDateTime::now_utc();
    claim_challenge_issue_slot(&state, now)?;
    let mut raw = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let challenge = util::base64_encode(&raw);
    state.store.issue_challenge(
        &challenge,
        &request.purpose,
        now.unix_timestamp(),
        now.unix_timestamp() - state.config.challenge_ttl_secs,
    )?;
    let expires_at = util::format_timestamp(
        now + time::Duration::seconds(state.config.challenge_ttl_secs),
    );
    Ok(Json(IssuedChallenge { challenge, expires_at }))
}

/// One issue slot from the fixed window, plus the outstanding-rows
/// ceiling. Split from the handler so the arithmetic is testable with
/// an injected `now`.
fn claim_challenge_issue_slot(state: &AppState, now: OffsetDateTime) -> Result<(), Error> {
    {
        // Recover from poison like `register_window` and `Store::lock`:
        // a panic in one request must not leave this counter
        // permanently 500ing /v1/challenge — which would brick register
        // AND unregister, since both start here.
        let mut window = state.challenge_window.lock().unwrap_or_else(|p| p.into_inner());
        if now - window.0 >= time::Duration::minutes(1) {
            *window = (now, 0);
        }
        if window.1 >= state.config.challenge_rate_limit_per_min {
            return Err(Error::RateLimited(
                "challenge issuance is throttled; retry shortly".into(),
            ));
        }
        window.1 += 1;
    }
    let outstanding = state
        .store
        .outstanding_challenges(now.unix_timestamp() - state.config.challenge_ttl_secs)?;
    if outstanding >= MAX_OUTSTANDING_CHALLENGES {
        return Err(Error::RateLimited(
            "too many unconsumed challenges outstanding; retry shortly".into(),
        ));
    }
    Ok(())
}

// ─── Register / unregister ───────────────────────────────────────────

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
    /// The base64 challenge exactly as `/v1/challenge` issued it.
    challenge: String,
    /// Play Integrity token, omitted (not null) when the client could
    /// not mint one. Required whenever Play Integrity is configured,
    /// unless the operator set PUSH_ALLOW_NO_INTEGRITY.
    integrity_token: Option<String>,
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
    challenge: String,
    /// Accepted for wire symmetry with register; not verified —
    /// deletion is the harmless direction (see `unregister`).
    #[allow(dead_code)]
    integrity_token: Option<String>,
    token_envelope: TokenEnvelope,
}

/// One admission from the fixed per-minute window shared by register
/// and unregister. Before the session signature is even looked at,
/// each of these requests can cost an outbound Play Integrity call
/// and DNS lookups — without a budget the endpoint is an
/// unauthenticated outbound amplifier. Split from the handlers so the
/// window arithmetic is testable with an injected `now`.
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

    let fcm_token = open_envelope(&state, &request.token_envelope)?;
    let challenge_bytes = decode_challenge(&request.challenge)?;
    let digest = payload::subscriptions_digest(&wire_entries);
    let signed = payload::register(
        &challenge_bytes,
        &request.user_key,
        &request.timestamp,
        &fcm_token,
        &digest,
    );
    // Freshness before the signature check — it is cheaper — and
    // freshness and challenge validity ONLY: both the signature and
    // the challenge are CLAIMED last, inside the store write's
    // transaction, so a transient refusal (capacity, a relay that
    // briefly fails to resolve, a Google hiccup) does not burn them
    // and the client's retry of the identical body can succeed.
    check_session_freshness(&state, &request.timestamp)?;
    verify_user_signature(&request.user_key, &signed, &request.signature)?;
    check_challenge_usable(&state, &request.challenge, "register")?;
    // Everything deterministic has passed; only now may the request
    // cost outbound calls — one Play Integrity round trip, then DNS.
    validate_integrity(&state, request.integrity_token.as_deref(), &signed).await?;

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

    let device_id = util::sha256_hex(&fcm_token);
    let encrypted_token = crypto::encrypt_for_storage(&fcm_token, &state.storage_key)
        .map_err(Error::Internal)?;
    // Everything fallible has passed. The store claims the signature
    // and the challenge single-use, enforces the global relay cap
    // (with its grandfather clause), and writes the registration in
    // ONE transaction: a concurrent registration cannot slip the pool
    // past the cap between a check here and the write, and a capacity
    // rollback un-claims both so the identical retry stays valid.
    let now = OffsetDateTime::now_utc();
    state.store.upsert_registration(
        &device_id,
        &encrypted_token,
        &pairs,
        now.unix_timestamp(),
        &request.signature,
        now.unix_timestamp() - state.config.session_max_skew_secs * 2,
        &request.challenge,
        "register",
        now.unix_timestamp() - state.config.challenge_ttl_secs,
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
    let fcm_token = open_envelope(&state, &request.token_envelope)?;
    let challenge_bytes = decode_challenge(&request.challenge)?;
    let signed = payload::unregister(
        &challenge_bytes,
        &request.user_key,
        &request.timestamp,
        &fcm_token,
    );
    check_session_freshness(&state, &request.timestamp)?;
    verify_user_signature(&request.user_key, &signed, &request.signature)?;
    check_challenge_usable(&state, &request.challenge, "unregister")?;
    // No Play Integrity on unregister: proving control of the token
    // (the envelope decrypted, and the signature covers its content)
    // is enough authority to delete, and deletion is the harmless
    // direction. The challenge still binds the session to something
    // server-chosen and single-use.

    let device_id = util::sha256_hex(&fcm_token);
    // Claim last — signature and challenge together, in the same
    // transaction as the delete they authorize.
    let now = OffsetDateTime::now_utc();
    let existed = state.store.claim_session_and_delete(
        &device_id,
        now.unix_timestamp(),
        &request.signature,
        now.unix_timestamp() - state.config.session_max_skew_secs * 2,
        &request.challenge,
        "unregister",
        now.unix_timestamp() - state.config.challenge_ttl_secs,
    )?;
    if existed {
        state.registrations_changed.notify_waiters();
    }
    // Idempotent by design: unregistering an unknown device is a
    // success, so a client retrying after a lost response converges.
    Ok(Json(json!({ "status": "ok" })))
}

fn open_envelope(state: &AppState, envelope: &TokenEnvelope) -> Result<Vec<u8>, Error> {
    let token = crypto::open_token_envelope(envelope, &state.envelope_secret)
        .map_err(Error::BadRequest)?;
    // FCM registration tokens are opaque strings, typically ~150-200
    // characters; Google documents no fixed length, so bound rather
    // than pin it.
    if token.is_empty() || token.len() > 4096 {
        return Err(Error::BadRequest(format!(
            "push token is {} bytes, expected 1..=4096",
            token.len()
        )));
    }
    // The token must be the UTF-8 bytes of the token string — FCM
    // addresses devices by the string, and dispatch decodes the stored
    // bytes back at fire time. Refusing here keeps every stored row
    // sendable.
    if std::str::from_utf8(&token).is_err() {
        return Err(Error::BadRequest("push token is not UTF-8".into()));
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

/// The raw challenge bytes the signed payload folds in. Exactly 32:
/// that is what this service issues, and anything else was not issued
/// here.
fn decode_challenge(raw: &str) -> Result<Vec<u8>, Error> {
    let bytes =
        util::base64_decode(raw).ok_or_else(|| Error::BadRequest("challenge is not base64".into()))?;
    if bytes.len() != 32 {
        return Err(Error::BadRequest(format!(
            "challenge is {} bytes, expected 32",
            bytes.len()
        )));
    }
    Ok(bytes)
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
/// replayable forever; taking the signature single-use (inside the
/// store transaction) closes the window entirely. Freshness is checked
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

/// The challenge exists, is unexpired, and was issued for this purpose
/// — checked WITHOUT claiming, for the same reason freshness is: the
/// claim lives in the store transaction, after every transient refusal
/// has had its chance. A challenge that fails here was never issued,
/// has expired, was already spent, or names the other purpose — all
/// refused as an authentication failure.
fn check_challenge_usable(state: &AppState, challenge: &str, purpose: &str) -> Result<(), Error> {
    let issued_after =
        OffsetDateTime::now_utc().unix_timestamp() - state.config.challenge_ttl_secs;
    if !state.store.challenge_is_usable(challenge, purpose, issued_after)? {
        return Err(Error::SignatureInvalid(
            "challenge is unknown, expired, already used, or for a different purpose; \
             fetch a fresh one"
                .into(),
        ));
    }
    Ok(())
}

/// Require a fresh Play Integrity token when the credentials are
/// configured. A missing token is refused — before any network call —
/// unless the operator opted out (`PUSH_ALLOW_NO_INTEGRITY`). A
/// present token Google rejects, or whose decoded verdict fails any
/// classifier prerequisite (freshness, package, `requestHash` binding
/// to exactly this signed payload, Play recognition, certificate,
/// license), is always refused.
async fn validate_integrity(
    state: &AppState,
    integrity_token: Option<&str>,
    signed_payload: &[u8],
) -> Result<(), Error> {
    let Some(play) = &state.play else {
        return Ok(());
    };
    let Some(token) = integrity_token else {
        if state.config.allow_no_integrity {
            return Ok(());
        }
        return Err(Error::SignatureInvalid(
            "integrityToken is required: this service verifies device attestation".into(),
        ));
    };
    let Some(decoded) = play.decode(token).await? else {
        return Err(Error::SignatureInvalid(
            "Google did not validate this integrity token".into(),
        ));
    };
    let request_hash = payload::request_hash(signed_payload);
    let expected = classifier::Expected {
        package_name: state.config.play_package_name.as_deref().unwrap_or_default(),
        cert_sha256_digests: &state.config.play_cert_sha256_digests,
        request_hash: &request_hash,
        now_millis: (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64,
        max_age_millis: state.config.play_token_max_age_secs * 1000,
    };
    classifier::classify(&decoded, &expected)
        .map_err(|failure| Error::SignatureInvalid(failure.describe().into()))
}
