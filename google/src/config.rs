//! Environment-driven configuration, in the shape onym-relayer and
//! onym-moderation use: everything from env vars, validated once at
//! boot with a usage message rather than failing later at first
//! request.

use std::env;

use crate::google_auth::ServiceAccountKey;

pub struct Config {
    pub bind_addr: String,
    pub store_path: String,
    /// Directory holding the storage key and the X25519 envelope key.
    pub data_dir: String,

    /// ONE Google Cloud service-account key serves both clients — FCM
    /// (scope `firebase.messaging`) and Play Integrity (scope
    /// `playintegrity`) — the way one Apple .p8 can carry both the
    /// APNs and DeviceCheck capabilities. Each client mints its own
    /// scoped bearer from this key. Absent means neither works:
    /// degraded toward silence, never toward leaking.
    pub google_sa_key: Option<ServiceAccountKey>,

    /// Firebase project id for the FCM v1 send endpoint. Absent means
    /// the service registers devices but sends nothing.
    pub fcm_project_id: Option<String>,

    /// Play Integrity expectations for registration abuse resistance.
    /// Absent means registrations are accepted on the session
    /// signature alone.
    pub play_package_name: Option<String>,
    /// Accepted signing-certificate SHA-256 digests, exactly as Google
    /// spells them in `certificateSha256Digest`.
    pub play_cert_sha256_digests: Vec<String>,
    /// Freshness window for a token's `requestDetails.timestampMillis`.
    pub play_token_max_age_secs: i64,
    /// When Play Integrity is configured, a registration without an
    /// integrityToken is refused — unless this explicit opt-out is
    /// set. Default false: attestation configured means attestation
    /// required. (No development carve-out as on Apple: emulators with
    /// Play services can mint a token.)
    pub allow_no_integrity: bool,

    /// How long an issued challenge stays presentable, seconds.
    pub challenge_ttl_secs: i64,

    /// The relay watched even when nobody registered it explicitly.
    /// Exempt from `max_relays_global`, not from validation. Normalized
    /// at boot so comparisons against normalized registered relays
    /// (cap exemption, resolve skip) cannot miss on case or a trailing
    /// slash.
    pub default_relay: String,

    /// Per-device, per-host, and global caps on what a registration
    /// may ask for. The watcher holds one outbound WebSocket per
    /// distinct registered URL, so the URL-denominated global cap
    /// bounds how many outbound WebSockets this service will ever hold
    /// — that sentence is only true because the cap counts URLs.
    pub max_tags_per_device: usize,
    pub max_relays_per_tag: usize,
    /// Distinct third-party relay HOSTS one device may hold at once.
    /// Unlike the other per-device caps (hygiene against buggy
    /// clients), this one bounds what a single registration can add to
    /// the shared pool: without it, tags × relays-per-tag (16 × 4 = 64)
    /// exceeds the whole global pool (50), so one device could fill it
    /// in a single request. Must not exceed `max_relays_global`;
    /// validated at boot.
    pub max_relays_per_device: usize,
    /// Distinct URLs any single HOST may accumulate across all
    /// devices. Paths are genuinely different WebSocket endpoints (so
    /// they each cost a socket against the global URL cap), but
    /// without this cap one host could mint paths and amplify itself
    /// across the whole global budget. The arithmetic: one device may
    /// name ≤ `max_relays_per_device` hosts × ≤ this many URLs each
    /// (8 × 4 = 32 URLs by default), inside a global pool of
    /// `max_relays_global` (50) URLs.
    pub max_relays_per_host: usize,
    pub max_relays_global: usize,

    /// Floor between two push attempts to the same (device, tag),
    /// seconds. Collapse below this floor bounds per-conversation
    /// timing resolution at normal cadence; messages spaced wider than
    /// the floor still each earn a (jittered) push, which is why the
    /// default is 30 rather than a token few seconds.
    pub min_interval_secs: u64,
    /// Upper bound of the uniform random delay before each push,
    /// seconds. Jitter is the defense against inferring co-membership
    /// from devices that are always notified in the same instant.
    pub jitter_max_secs: u64,

    /// Registrations not refreshed for this many days are deleted.
    pub stale_days: i64,
    /// How far a signed session timestamp may be from our clock before
    /// the request is refused, in seconds.
    pub session_max_skew_secs: i64,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = env::var("PUSH_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
        let store_path =
            env::var("PUSH_STORE_PATH").unwrap_or_else(|_| "/data/push.sqlite".into());
        let data_dir = env::var("PUSH_DATA_DIR").unwrap_or_else(|_| "/data".into());

        // The key may arrive as a path (compose secret/volume) or
        // inline (env var), because deployment shapes differ.
        //
        // A path that does not exist is NOT fatal: docker-compose
        // always sets PUSH_GOOGLE_SA_KEY_PATH, so treating the missing
        // secret as a boot error would turn "deploy without the key,
        // run degraded" — register-only, signature-only — into a
        // restart crash-loop. A file that exists but will not read or
        // parse still fails loudly: that is a real misconfiguration,
        // not an intentionally keyless deployment.
        let sa_raw = match env::var("PUSH_GOOGLE_SA_KEY_PATH") {
            Ok(path) if std::path::Path::new(&path).exists() => Some(
                std::fs::read(&path).map_err(|e| format!("PUSH_GOOGLE_SA_KEY_PATH {path}: {e}"))?,
            ),
            Ok(path) => {
                tracing::warn!(
                    %path,
                    "PUSH_GOOGLE_SA_KEY_PATH does not exist — running without Google \
                     credentials unless PUSH_GOOGLE_SA_KEY_JSON is set"
                );
                env::var("PUSH_GOOGLE_SA_KEY_JSON").ok().map(String::into_bytes)
            }
            Err(_) => env::var("PUSH_GOOGLE_SA_KEY_JSON").ok().map(String::into_bytes),
        };
        let google_sa_key = sa_raw
            .map(|raw| ServiceAccountKey::from_json(&raw))
            .transpose()?;

        let fcm_project_id = env::var("PUSH_FCM_PROJECT_ID").ok().filter(|v| !v.is_empty());
        let play_package_name =
            env::var("PUSH_PLAY_PACKAGE_NAME").ok().filter(|v| !v.is_empty());
        let play_cert_sha256_digests: Vec<String> = env::var("PUSH_PLAY_CERT_SHA256_DIGESTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect();

        let default_relay =
            env::var("PUSH_DEFAULT_RELAY").unwrap_or_else(|_| "wss://nostr.onym.app".into());
        let default_relay = crate::ssrf::normalize_relay_url(&default_relay)
            .map_err(|e| format!("PUSH_DEFAULT_RELAY is not a valid relay URL — {e}"))?;

        let max_relays_per_device = parse_or("PUSH_MAX_RELAYS_PER_DEVICE", 8)?;
        let max_relays_per_host = parse_or("PUSH_MAX_RELAYS_PER_HOST", 4)?;
        let max_relays_global = parse_or("PUSH_MAX_RELAYS_GLOBAL", 50)?;
        validate_relay_caps(max_relays_per_device, max_relays_global)?;

        Ok(Self {
            bind_addr,
            store_path,
            data_dir,
            google_sa_key,
            fcm_project_id,
            play_package_name,
            play_cert_sha256_digests,
            play_token_max_age_secs: parse_or("PUSH_PLAY_TOKEN_MAX_AGE_SECS", 600)?,
            allow_no_integrity: parse_or("PUSH_ALLOW_NO_INTEGRITY", false)?,
            challenge_ttl_secs: parse_or("PUSH_CHALLENGE_TTL_SECS", 600)?,
            default_relay,
            max_tags_per_device: parse_or("PUSH_MAX_TAGS_PER_DEVICE", 16)?,
            max_relays_per_tag: parse_or("PUSH_MAX_RELAYS_PER_TAG", 4)?,
            max_relays_per_device,
            max_relays_per_host,
            max_relays_global,
            min_interval_secs: parse_or("PUSH_MIN_INTERVAL_SECS", 30)?,
            jitter_max_secs: parse_or("PUSH_JITTER_MAX_SECS", 15)?,
            stale_days: parse_or("PUSH_STALE_DAYS", 60)?,
            session_max_skew_secs: parse_or("PUSH_SESSION_MAX_SKEW_SECS", 300)?,
        })
    }

    pub fn fcm_configured(&self) -> bool {
        self.google_sa_key.is_some() && self.fcm_project_id.is_some()
    }

    /// Whether the deployment can verify Play Integrity tokens. The
    /// certificate digests are part of the answer: a classifier with
    /// no expected digest would refuse every token anyway.
    pub fn play_configured(&self) -> bool {
        self.google_sa_key.is_some()
            && self.play_package_name.is_some()
            && !self.play_cert_sha256_digests.is_empty()
    }

    pub fn usage() -> &'static str {
        r#"Google service account (ONE key, two scopes — the FCM client mints
firebase.messaging bearers from it and the Play Integrity client mints
playintegrity bearers; grant the account both roles):
  PUSH_GOOGLE_SA_KEY_PATH       Path to the service-account JSON key of the
                                Cloud project linked to Firebase and the
                                Play Console
  PUSH_GOOGLE_SA_KEY_JSON       ...or the JSON inline

FCM (required to actually deliver pushes; without these the service
registers devices and sends nothing):
  PUSH_FCM_PROJECT_ID           Firebase project id for the v1 send endpoint

Google Play Integrity (recommended; without these registrations are
accepted on the session signature alone):
  PUSH_PLAY_PACKAGE_NAME        The app's package name (e.g. app.onym.android)
  PUSH_PLAY_CERT_SHA256_DIGESTS Comma-separated accepted signing-certificate
                                SHA-256 digests, Google's spelling
  PUSH_PLAY_TOKEN_MAX_AGE_SECS  Freshness window for a token's timestampMillis
                                (default: 600)
  PUSH_ALLOW_NO_INTEGRITY       true | false (default: false). When Play
                                Integrity is configured, a registration
                                without an integrityToken is refused unless
                                this opt-out is set.

Optional:
  PUSH_BIND                     Listen address (default: 0.0.0.0:8080)
  PUSH_STORE_PATH               SQLite path (default: /data/push.sqlite)
  PUSH_DATA_DIR                 Key material directory (default: /data)
  PUSH_DEFAULT_RELAY            Always-watched relay (default: wss://nostr.onym.app)
  PUSH_CHALLENGE_TTL_SECS       Challenge shelf life (default: 600)
  PUSH_MAX_TAGS_PER_DEVICE      Default: 16
  PUSH_MAX_RELAYS_PER_TAG       Default: 4
  PUSH_MAX_RELAYS_PER_DEVICE    Distinct third-party relay hosts one device may
                                hold (default: 8). Bounds a single device's
                                contribution to the global pool; must not
                                exceed PUSH_MAX_RELAYS_GLOBAL.
  PUSH_MAX_RELAYS_PER_HOST      Distinct relay URLs one host may accumulate
                                across all devices (default: 4). Stops one
                                host amplifying itself across the pool by
                                minting paths. One device: <= 8 hosts x <= 4
                                URLs/host = <= 32 URLs.
  PUSH_MAX_RELAYS_GLOBAL        Distinct third-party relay URLs watched at
                                once (default: 50). One WebSocket per URL, so
                                this is the outbound socket bound.
  PUSH_MIN_INTERVAL_SECS        Floor between push attempts to one (device, tag)
                                (default: 30)
  PUSH_JITTER_MAX_SECS          Random delay bound before each push (default: 15)
  PUSH_STALE_DAYS               Drop registrations not refreshed for this many
                                days (default: 60)
  PUSH_SESSION_MAX_SKEW_SECS    Freshness window for signed session timestamps
                                (default: 300)
"#
    }
}

/// A per-device relay cap above the global cap would be a lie — it
/// promises a device room the pool can never grant. Refused at boot,
/// where the operator can fix the environment, not at first request.
fn validate_relay_caps(per_device: usize, global: usize) -> Result<(), String> {
    if per_device > global {
        return Err(format!(
            "PUSH_MAX_RELAYS_PER_DEVICE ({per_device}) must not exceed \
             PUSH_MAX_RELAYS_GLOBAL ({global}): a single device cannot be \
             promised more relays than the whole pool holds"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_caps_must_nest() {
        assert!(validate_relay_caps(8, 50).is_ok());
        assert!(validate_relay_caps(50, 50).is_ok());
        let err = validate_relay_caps(51, 50).unwrap_err();
        assert!(err.contains("PUSH_MAX_RELAYS_PER_DEVICE"));
        assert!(err.contains("PUSH_MAX_RELAYS_GLOBAL"));
    }
}

fn parse_or<T: std::str::FromStr>(var: &str, default: T) -> Result<T, String> {
    match env::var(var) {
        Ok(raw) => raw.parse().map_err(|_| format!("{var} {raw:?} cannot be parsed")),
        Err(_) => Ok(default),
    }
}
