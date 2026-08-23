//! Shared test fixtures: an AppState with no Apple credentials, and a
//! client-side implementation of the registration envelope + session
//! signature so API tests can present exactly what the iOS client
//! presents.

use std::sync::Arc;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::api::AppState;
use crate::config::Config;
use crate::crypto::TokenEnvelope;
use crate::devicecheck::Environment;
use crate::store::Store;
use crate::util;

pub(crate) const STORAGE_KEY: [u8; 32] = [9u8; 32];
pub(crate) const ENVELOPE_SECRET: [u8; 32] = [7u8; 32];

pub(crate) fn test_config() -> Config {
    Config {
        bind_addr: "127.0.0.1:0".into(),
        store_path: ":memory:".into(),
        data_dir: "/tmp".into(),
        apns_p8_pem: None,
        apns_key_id: None,
        apns_team_id: None,
        apns_bundle_id: None,
        apns_environment: Environment::Development,
        devicecheck_p8_pem: None,
        devicecheck_key_id: None,
        devicecheck_team_id: None,
        devicecheck_environment: Environment::Development,
        allow_no_devicecheck: false,
        default_relay: "wss://nostr.onym.app".into(),
        max_tags_per_device: 4,
        max_relays_per_tag: 2,
        max_relays_per_device: 3,
        max_relays_per_host: 3,
        max_relays_global: 3,
        register_rate_limit_per_min: 1000,
        min_interval_secs: 5,
        jitter_max_secs: 15,
        stale_days: 60,
        session_max_skew_secs: 300,
    }
}

pub(crate) fn make_state(config: Config) -> Arc<AppState> {
    make_state_with_device_check(config, None)
}

pub(crate) fn make_state_with_device_check(
    config: Config,
    device_check: Option<crate::devicecheck::DeviceCheck>,
) -> Arc<AppState> {
    let envelope_secret = StaticSecret::from(ENVELOPE_SECRET);
    let envelope_public = PublicKey::from(&envelope_secret);
    Arc::new(AppState {
        config,
        store: Store::in_memory().unwrap(),
        device_check,
        envelope_secret,
        envelope_public,
        storage_key: STORAGE_KEY,
        registrations_changed: tokio::sync::Notify::new(),
        register_window: std::sync::Mutex::new((time::OffsetDateTime::now_utc(), 0)),
    })
}

/// Seal a token the way `PushTokenEnvelope.seal` does on iOS.
pub(crate) fn seal_envelope(apns_token: &[u8], server_public: &PublicKey) -> TokenEnvelope {
    let ephemeral_secret = StaticSecret::from([0x42u8; 32]);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(server_public);
    let hkdf = Hkdf::<Sha256>::new(Some(b"onym-push-token-v1"), shared.as_bytes());
    let mut aes_key = [0u8; 32];
    hkdf.expand(b"aes-256-gcm", &mut aes_key).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&aes_key).unwrap();
    let nonce = [0x24u8; 12];
    let mut sealed = cipher.encrypt(Nonce::from_slice(&nonce), apns_token).unwrap();
    let tag = sealed.split_off(sealed.len() - 16);
    TokenEnvelope {
        ephemeral_public_key: util::base64_encode(ephemeral_public.as_bytes()),
        nonce: util::base64_encode(&nonce),
        ciphertext: util::base64_encode(&sealed),
        authentication_tag: util::base64_encode(&tag),
    }
}

pub(crate) struct TestUser {
    pub key: SigningKey,
}

impl TestUser {
    pub fn new(seed: u8) -> Self {
        Self { key: SigningKey::from_bytes(&[seed; 32]) }
    }

    pub fn key_reference(&self) -> String {
        format!("onym:key:{}", hex::encode(self.key.verifying_key().as_bytes()))
    }

    pub fn sign_base64(&self, message: &[u8]) -> String {
        util::base64_encode(&self.key.sign(message).to_bytes())
    }
}
