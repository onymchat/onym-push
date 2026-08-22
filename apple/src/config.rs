//! Environment-driven configuration, in the shape onym-relayer and
//! onym-moderation use: everything from env vars, validated once at
//! boot with a usage message rather than failing later at first
//! request.

use std::env;

use crate::devicecheck::Environment;

pub struct Config {
    pub bind_addr: String,
    pub store_path: String,
    /// Directory holding the storage key and the X25519 envelope key.
    pub data_dir: String,

    /// APNs credentials. Absent means the service registers devices but
    /// sends nothing — degraded toward silence, never toward leaking.
    pub apns_p8_pem: Option<Vec<u8>>,
    pub apns_key_id: Option<String>,
    pub apns_team_id: Option<String>,
    pub apns_bundle_id: Option<String>,
    pub apns_environment: Environment,

    /// Apple DeviceCheck credentials for registration abuse
    /// resistance. Absent means registrations are accepted on the
    /// session signature alone.
    pub devicecheck_p8_pem: Option<Vec<u8>>,
    pub devicecheck_key_id: Option<String>,
    pub devicecheck_team_id: Option<String>,
    pub devicecheck_environment: Environment,
    /// When DeviceCheck is configured, a registration without a
    /// deviceToken is refused — unless the environment is Development
    /// (simulators cannot mint a token) or this explicit opt-out is
    /// set. Default false: attestation configured means attestation
    /// required.
    pub allow_no_devicecheck: bool,

    /// The relay watched even when nobody registered it explicitly.
    /// Exempt from `max_relays_global`, not from validation. Normalized
    /// at boot so comparisons against normalized registered relays
    /// (cap exemption, resolve skip) cannot miss on case or a trailing
    /// slash.
    pub default_relay: String,

    /// Per-device and global caps on what a registration may ask for.
    /// The global relay cap bounds how many outbound WebSockets this
    /// service will ever hold.
    pub max_tags_per_device: usize,
    pub max_relays_per_tag: usize,
    pub max_relays_global: usize,

    /// Floor between two pushes to the same (device, tag), seconds.
    /// Collapse below this floor is what denies the operator (and
    /// Apple) per-message resolution.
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

        let apns_p8_pem = read_key("PUSH_APNS_KEY_PATH", "PUSH_APNS_KEY_PEM")?;
        let apns_key_id = env::var("PUSH_APNS_KEY_ID").ok();
        let apns_team_id = env::var("PUSH_APNS_TEAM_ID").ok();
        let apns_bundle_id = env::var("PUSH_APNS_BUNDLE_ID").ok();
        let apns_environment =
            Environment::parse(&env::var("PUSH_APNS_ENV").unwrap_or_else(|_| "production".into()))?;

        let devicecheck_p8_pem = read_key("PUSH_DEVICECHECK_KEY_PATH", "PUSH_DEVICECHECK_KEY_PEM")?;
        let devicecheck_key_id = env::var("PUSH_DEVICECHECK_KEY_ID").ok();
        let devicecheck_team_id = env::var("PUSH_DEVICECHECK_TEAM_ID").ok();
        let devicecheck_environment = Environment::parse(
            &env::var("PUSH_DEVICECHECK_ENV").unwrap_or_else(|_| "production".into()),
        )?;

        let default_relay =
            env::var("PUSH_DEFAULT_RELAY").unwrap_or_else(|_| "wss://nostr.onym.app".into());
        let default_relay = crate::ssrf::normalize_relay_url(&default_relay)
            .map_err(|e| format!("PUSH_DEFAULT_RELAY is not a valid relay URL — {e}"))?;

        Ok(Self {
            bind_addr,
            store_path,
            data_dir,
            apns_p8_pem,
            apns_key_id,
            apns_team_id,
            apns_bundle_id,
            apns_environment,
            devicecheck_p8_pem,
            devicecheck_key_id,
            devicecheck_team_id,
            devicecheck_environment,
            allow_no_devicecheck: parse_or("PUSH_ALLOW_NO_DEVICECHECK", false)?,
            default_relay,
            max_tags_per_device: parse_or("PUSH_MAX_TAGS_PER_DEVICE", 16)?,
            max_relays_per_tag: parse_or("PUSH_MAX_RELAYS_PER_TAG", 4)?,
            max_relays_global: parse_or("PUSH_MAX_RELAYS_GLOBAL", 50)?,
            min_interval_secs: parse_or("PUSH_MIN_INTERVAL_SECS", 5)?,
            jitter_max_secs: parse_or("PUSH_JITTER_MAX_SECS", 15)?,
            stale_days: parse_or("PUSH_STALE_DAYS", 60)?,
            session_max_skew_secs: parse_or("PUSH_SESSION_MAX_SKEW_SECS", 300)?,
        })
    }

    pub fn apns_configured(&self) -> bool {
        self.apns_p8_pem.is_some()
            && self.apns_key_id.is_some()
            && self.apns_team_id.is_some()
            && self.apns_bundle_id.is_some()
    }

    pub fn device_check_configured(&self) -> bool {
        self.devicecheck_p8_pem.is_some()
            && self.devicecheck_key_id.is_some()
            && self.devicecheck_team_id.is_some()
    }

    pub fn usage() -> &'static str {
        r#"APNs (required to actually deliver pushes; without these the
service registers devices and sends nothing):
  PUSH_APNS_KEY_PATH            Path to AuthKey_<KEYID>.p8
  PUSH_APNS_KEY_PEM             ...or the PEM inline (\n-escaped)
  PUSH_APNS_KEY_ID              10-character key id
  PUSH_APNS_TEAM_ID             10-character Apple team id
  PUSH_APNS_BUNDLE_ID           The app's bundle id (apns-topic)
  PUSH_APNS_ENV                 production | development (default: production)

Apple DeviceCheck (recommended; without these registrations are
accepted on the session signature alone):
  PUSH_DEVICECHECK_KEY_PATH     Path to AuthKey_<KEYID>.p8 (may be the same key
                                if it has both capabilities)
  PUSH_DEVICECHECK_KEY_PEM      ...or the PEM inline (\n-escaped)
  PUSH_DEVICECHECK_KEY_ID       10-character key id
  PUSH_DEVICECHECK_TEAM_ID      10-character Apple team id
  PUSH_DEVICECHECK_ENV          production | development (default: production)
  PUSH_ALLOW_NO_DEVICECHECK     true | false (default: false). When DeviceCheck
                                is configured, a registration without a
                                deviceToken is refused unless the environment is
                                development or this opt-out is set.

Optional:
  PUSH_BIND                     Listen address (default: 0.0.0.0:8080)
  PUSH_STORE_PATH               SQLite path (default: /data/push.sqlite)
  PUSH_DATA_DIR                 Key material directory (default: /data)
  PUSH_DEFAULT_RELAY            Always-watched relay (default: wss://nostr.onym.app)
  PUSH_MAX_TAGS_PER_DEVICE      Default: 16
  PUSH_MAX_RELAYS_PER_TAG       Default: 4
  PUSH_MAX_RELAYS_GLOBAL        Distinct third-party relays watched at once
                                (default: 50)
  PUSH_MIN_INTERVAL_SECS        Floor between pushes to one (device, tag)
                                (default: 5)
  PUSH_JITTER_MAX_SECS          Random delay bound before each push (default: 15)
  PUSH_STALE_DAYS               Drop registrations not refreshed for this many
                                days (default: 60)
  PUSH_SESSION_MAX_SKEW_SECS    Freshness window for signed session timestamps
                                (default: 300)
"#
    }
}

/// The .p8 may arrive as a path (compose secret/volume) or inline (env
/// var), because deployment shapes differ.
fn read_key(path_var: &str, pem_var: &str) -> Result<Option<Vec<u8>>, String> {
    match env::var(path_var) {
        Ok(path) => Ok(Some(
            std::fs::read(&path).map_err(|e| format!("{path_var} {path}: {e}"))?,
        )),
        Err(_) => Ok(env::var(pem_var)
            .ok()
            .map(|pem| pem.replace("\\n", "\n").into_bytes())),
    }
}

fn parse_or<T: std::str::FromStr>(var: &str, default: T) -> Result<T, String> {
    match env::var(var) {
        Ok(raw) => raw.parse().map_err(|_| format!("{var} {raw:?} cannot be parsed")),
        Err(_) => Ok(default),
    }
}
