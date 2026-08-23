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
    /// Distinct URLs ONE DEVICE may register per host. Paths are
    /// genuinely different WebSocket endpoints (so they each cost a
    /// socket against the global URL cap), but a device must not mint
    /// paths to multiply its own footprint. Deliberately per-device,
    /// not pool-wide: a pool-wide per-host count would let four
    /// fabricated registrations block every honest device from a
    /// popular host forever. Cross-device path amplification of the
    /// socket pool stays bounded by `max_relays_global` — the budget
    /// that actually counts sockets. The arithmetic: one device may
    /// name ≤ `max_relays_per_device` hosts × ≤ this many URLs each
    /// (8 × 4 = 32 URLs by default), inside a global pool of
    /// `max_relays_global` (50) URLs.
    pub max_relays_per_host: usize,
    pub max_relays_global: usize,

    /// Process-wide fixed-window budget for /v1/register and
    /// /v1/unregister calls per minute. Global, not per-IP — this
    /// service never reads or keeps a client address, so the limiter
    /// cannot be finer without giving that up; per-source limiting
    /// belongs at the operator's edge. What it bounds: the outbound
    /// calls an anonymous caller can trigger (Play Integrity, DNS).
    pub register_rate_limit_per_min: u32,

    /// Process-wide fixed-window budget for /v1/challenge issues per
    /// minute. Generous against real clients (one challenge per
    /// register or unregister session), tight against a table-growing
    /// loop. In practice the outstanding-rows ceiling
    /// (`MAX_OUTSTANDING_CHALLENGES` in api.rs) is the tighter bound —
    /// this window mostly caps the write rate toward that ceiling.
    pub challenge_rate_limit_per_min: u32,

    /// Floor between two push attempts to the same (device, tag),
    /// seconds. Collapse below this floor bounds per-conversation
    /// timing resolution at normal cadence; messages spaced wider than
    /// the floor still each earn a (jittered) push, which is why the
    /// default is 30 rather than a token few seconds.
    pub min_interval_secs: u64,
    /// Upper bound of the uniform random delay before each push,
    /// seconds. Jitter is the defense against inferring co-membership
    /// from devices that are always notified in the same instant.
    ///
    /// The default is 3, down from 15, and the trade is deliberate: at
    /// 15 the wake could land most of a minute after the message, long
    /// enough that a user who sent it and then pocketed the phone gets
    /// buzzed by their own message from a screen they already closed.
    /// Two group members are now woken up to 6s apart rather than 30s,
    /// so the decorrelation this buys is weaker — real against an
    /// observer sampling coarsely, thin against one timing to the
    /// second. Operators wanting the old spread set
    /// PUSH_JITTER_MAX_SECS. Kept equal to the Apple service's default
    /// on purpose: the sender cannot be identified on either side, so
    /// the reasoning is the same and a split default would only be an
    /// unexplained difference in how late a phone buzzes.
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
        // An EMPTY value means unset, same as an absent variable: the
        // Actions deploy writes `PUSH_GOOGLE_SA_KEY_JSON=` even when
        // the secret is not configured, and an empty string parsed as
        // a key file turns the intentionally-keyless degraded mode
        // into a boot crash-loop.
        let inline_sa = || {
            env::var("PUSH_GOOGLE_SA_KEY_JSON")
                .ok()
                .filter(|v| !v.is_empty())
                .map(String::into_bytes)
        };
        let sa_raw = match env::var("PUSH_GOOGLE_SA_KEY_PATH").ok().filter(|v| !v.is_empty()) {
            Some(path) if std::path::Path::new(&path).exists() => Some(
                std::fs::read(&path).map_err(|e| format!("PUSH_GOOGLE_SA_KEY_PATH {path}: {e}"))?,
            ),
            Some(path) => {
                tracing::warn!(
                    %path,
                    "PUSH_GOOGLE_SA_KEY_PATH does not exist — running without Google \
                     credentials unless PUSH_GOOGLE_SA_KEY_JSON is set"
                );
                inline_sa()
            }
            None => inline_sa(),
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

        let limits = Limits {
            max_tags_per_device: parse_or("PUSH_MAX_TAGS_PER_DEVICE", 16)?,
            max_relays_per_tag: parse_or("PUSH_MAX_RELAYS_PER_TAG", 4)?,
            max_relays_per_device: parse_or("PUSH_MAX_RELAYS_PER_DEVICE", 8)?,
            max_relays_per_host: parse_or("PUSH_MAX_RELAYS_PER_HOST", 4)?,
            max_relays_global: parse_or("PUSH_MAX_RELAYS_GLOBAL", 50)?,
            register_rate_limit_per_min: parse_or("PUSH_REGISTER_RATE_LIMIT_PER_MIN", 60)?,
            challenge_rate_limit_per_min: parse_or("PUSH_CHALLENGE_RATE_LIMIT_PER_MIN", 600)?,
            challenge_ttl_secs: parse_or("PUSH_CHALLENGE_TTL_SECS", 600)?,
            stale_days: parse_or("PUSH_STALE_DAYS", 60)?,
            session_max_skew_secs: parse_or("PUSH_SESSION_MAX_SKEW_SECS", 300)?,
        };
        limits.validate()?;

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
            challenge_ttl_secs: limits.challenge_ttl_secs,
            default_relay,
            max_tags_per_device: limits.max_tags_per_device,
            max_relays_per_tag: limits.max_relays_per_tag,
            max_relays_per_device: limits.max_relays_per_device,
            max_relays_per_host: limits.max_relays_per_host,
            max_relays_global: limits.max_relays_global,
            register_rate_limit_per_min: limits.register_rate_limit_per_min,
            challenge_rate_limit_per_min: limits.challenge_rate_limit_per_min,
            min_interval_secs: parse_or("PUSH_MIN_INTERVAL_SECS", 30)?,
            jitter_max_secs: parse_or("PUSH_JITTER_MAX_SECS", 3)?,
            stale_days: limits.stale_days,
            session_max_skew_secs: limits.session_max_skew_secs,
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
  PUSH_MAX_RELAYS_PER_HOST      Distinct relay URLs one DEVICE may register
                                per host (default: 4). Stops a device minting
                                paths to multiply its own footprint; scoped
                                per device so nobody can block a popular host
                                for everyone else. One device: <= 8 hosts x
                                <= 4 URLs/host = <= 32 URLs.
  PUSH_MAX_RELAYS_GLOBAL        Distinct third-party relay URLs watched at
                                once (default: 50). One WebSocket per URL, so
                                this is the outbound socket bound. A pool
                                already over the cap may hold or shrink but
                                never grow: a device's identical refresh or a
                                shrink always succeeds, net growth is refused.
  PUSH_REGISTER_RATE_LIMIT_PER_MIN
                                Process-wide register/unregister calls
                                admitted per minute (default: 60). Global by
                                design — no per-IP state is ever kept; run
                                per-source limits at the edge if needed.
  PUSH_CHALLENGE_RATE_LIMIT_PER_MIN
                                Process-wide /v1/challenge issues admitted per
                                minute (default: 600). Same global-by-design
                                shape. The outstanding-challenges ceiling is
                                the tighter bound in practice; this caps the
                                write rate toward it.
  PUSH_MIN_INTERVAL_SECS        Floor between push attempts to one (device, tag)
                                (default: 30)
  PUSH_JITTER_MAX_SECS          Random delay bound before each push (default: 3).
                                Raise it to widen the spread between two
                                members of one group at the cost of a later wake.
  PUSH_STALE_DAYS               Drop registrations not refreshed for this many
                                days (default: 60)
  PUSH_SESSION_MAX_SKEW_SECS    Freshness window for signed session timestamps
                                (default: 300)

Every cap, window, TTL, and day count above must be at least 1; zero
does not disable a mechanism, it refuses or deletes everything, so
boot refuses it instead.
"#
    }
}

/// The numeric knobs whose misconfiguration is destructive rather
/// than merely odd, gathered so boot can refuse them all in one
/// place. A zero here is never a tuning choice: `stale_days = 0`
/// deletes every registration on the first sweep, a zero skew, TTL or
/// cap refuses every request, a zero rate limit refuses every
/// register. Refused at boot, where the operator can fix the
/// environment, not at first request (or first sweep).
struct Limits {
    max_tags_per_device: usize,
    max_relays_per_tag: usize,
    max_relays_per_device: usize,
    max_relays_per_host: usize,
    max_relays_global: usize,
    register_rate_limit_per_min: u32,
    challenge_rate_limit_per_min: u32,
    challenge_ttl_secs: i64,
    stale_days: i64,
    session_max_skew_secs: i64,
}

impl Limits {
    fn validate(&self) -> Result<(), String> {
        let positives: [(&str, i64); 10] = [
            ("PUSH_MAX_TAGS_PER_DEVICE", self.max_tags_per_device as i64),
            ("PUSH_MAX_RELAYS_PER_TAG", self.max_relays_per_tag as i64),
            ("PUSH_MAX_RELAYS_PER_DEVICE", self.max_relays_per_device as i64),
            ("PUSH_MAX_RELAYS_PER_HOST", self.max_relays_per_host as i64),
            ("PUSH_MAX_RELAYS_GLOBAL", self.max_relays_global as i64),
            ("PUSH_REGISTER_RATE_LIMIT_PER_MIN", self.register_rate_limit_per_min as i64),
            ("PUSH_CHALLENGE_RATE_LIMIT_PER_MIN", self.challenge_rate_limit_per_min as i64),
            ("PUSH_CHALLENGE_TTL_SECS", self.challenge_ttl_secs),
            ("PUSH_STALE_DAYS", self.stale_days),
            ("PUSH_SESSION_MAX_SKEW_SECS", self.session_max_skew_secs),
        ];
        for (name, value) in positives {
            if value < 1 {
                return Err(format!(
                    "{name} ({value}) must be at least 1 — zero or below does not \
                     disable the mechanism, it refuses or deletes everything"
                ));
            }
        }
        // A per-device relay cap above the global cap would be a lie —
        // it promises a device room the pool can never grant.
        if self.max_relays_per_device > self.max_relays_global {
            return Err(format!(
                "PUSH_MAX_RELAYS_PER_DEVICE ({}) must not exceed \
                 PUSH_MAX_RELAYS_GLOBAL ({}): a single device cannot be \
                 promised more relays than the whole pool holds",
                self.max_relays_per_device, self.max_relays_global
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_tags_per_device: 16,
            max_relays_per_tag: 4,
            max_relays_per_device: 8,
            max_relays_per_host: 4,
            max_relays_global: 50,
            register_rate_limit_per_min: 60,
            challenge_rate_limit_per_min: 600,
            challenge_ttl_secs: 600,
            stale_days: 60,
            session_max_skew_secs: 300,
        }
    }

    #[test]
    fn relay_caps_must_nest() {
        assert!(limits().validate().is_ok());
        assert!(Limits { max_relays_per_device: 50, ..limits() }.validate().is_ok());
        let err = Limits { max_relays_per_device: 51, ..limits() }.validate().unwrap_err();
        assert!(err.contains("PUSH_MAX_RELAYS_PER_DEVICE"));
        assert!(err.contains("PUSH_MAX_RELAYS_GLOBAL"));
    }

    #[test]
    fn destructive_zeroes_are_refused_at_boot() {
        let cases: [(&str, Limits); 10] = [
            ("PUSH_MAX_TAGS_PER_DEVICE", Limits { max_tags_per_device: 0, ..limits() }),
            ("PUSH_MAX_RELAYS_PER_TAG", Limits { max_relays_per_tag: 0, ..limits() }),
            ("PUSH_MAX_RELAYS_PER_DEVICE", Limits { max_relays_per_device: 0, ..limits() }),
            ("PUSH_MAX_RELAYS_PER_HOST", Limits { max_relays_per_host: 0, ..limits() }),
            ("PUSH_MAX_RELAYS_GLOBAL", Limits { max_relays_global: 0, ..limits() }),
            (
                "PUSH_REGISTER_RATE_LIMIT_PER_MIN",
                Limits { register_rate_limit_per_min: 0, ..limits() },
            ),
            (
                "PUSH_CHALLENGE_RATE_LIMIT_PER_MIN",
                Limits { challenge_rate_limit_per_min: 0, ..limits() },
            ),
            ("PUSH_CHALLENGE_TTL_SECS", Limits { challenge_ttl_secs: 0, ..limits() }),
            ("PUSH_STALE_DAYS", Limits { stale_days: 0, ..limits() }),
            ("PUSH_SESSION_MAX_SKEW_SECS", Limits { session_max_skew_secs: 0, ..limits() }),
        ];
        for (name, case) in cases {
            let err = case.validate().unwrap_err();
            assert!(err.contains(name), "{name} zero must be refused; got: {err}");
        }
        let err = Limits { stale_days: -3, ..limits() }.validate().unwrap_err();
        assert!(err.contains("PUSH_STALE_DAYS"));
    }
}

fn parse_or<T: std::str::FromStr>(var: &str, default: T) -> Result<T, String> {
    match env::var(var) {
        Ok(raw) => raw.parse().map_err(|_| format!("{var} {raw:?} cannot be parsed")),
        Err(_) => Ok(default),
    }
}
