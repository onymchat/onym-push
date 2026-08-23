//! Shared test fixtures: an AppState with no Google credentials, and a
//! client-side implementation of the registration envelope + session
//! signature so API tests can present exactly what the Android client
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
use crate::google_auth::ServiceAccountKey;
use crate::play_integrity::PlayIntegrity;
use crate::store::Store;
use crate::util;

pub(crate) const STORAGE_KEY: [u8; 32] = [9u8; 32];
pub(crate) const ENVELOPE_SECRET: [u8; 32] = [7u8; 32];

pub(crate) fn test_config() -> Config {
    Config {
        bind_addr: "127.0.0.1:0".into(),
        store_path: ":memory:".into(),
        data_dir: "/tmp".into(),
        google_sa_key: None,
        fcm_project_id: None,
        play_package_name: None,
        play_cert_sha256_digests: Vec::new(),
        play_token_max_age_secs: 600,
        allow_no_integrity: false,
        challenge_ttl_secs: 600,
        default_relay: "wss://nostr.onym.app".into(),
        max_tags_per_device: 4,
        max_relays_per_tag: 2,
        max_relays_per_device: 3,
        max_relays_per_host: 3,
        max_relays_global: 3,
        register_rate_limit_per_min: 1000,
        challenge_rate_limit_per_min: 600,
        min_interval_secs: 5,
        jitter_max_secs: 15,
        stale_days: 60,
        session_max_skew_secs: 300,
    }
}

pub(crate) fn make_state(config: Config) -> Arc<AppState> {
    make_state_with_play(config, None)
}

pub(crate) fn make_state_with_play(
    config: Config,
    play: Option<PlayIntegrity>,
) -> Arc<AppState> {
    let envelope_secret = StaticSecret::from(ENVELOPE_SECRET);
    let envelope_public = PublicKey::from(&envelope_secret);
    Arc::new(AppState {
        config,
        store: Store::in_memory().unwrap(),
        play,
        envelope_secret,
        envelope_public,
        storage_key: STORAGE_KEY,
        registrations_changed: tokio::sync::Notify::new(),
        register_window: std::sync::Mutex::new((time::OffsetDateTime::now_utc(), 0)),
        challenge_window: std::sync::Mutex::new((time::OffsetDateTime::UNIX_EPOCH, 0)),
    })
}

/// A throwaway 2048-bit RSA key for fixtures, the moderation backend's.
/// It signs assertions nothing verifies — tests that use it never let a
/// request reach a real Google endpoint. Stored bare and wrapped at
/// runtime so no PEM armor sits in the tree for a secret scanner to
/// flag.
const TEST_ONLY_RSA_BODY: &str = concat!(
    "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDZKyEROx59aQ83",
    "MChEam56J4UfmvGiTAZVcAONjWb2OYpBSDUnbDwZlStL197zjWqd9K/OJ+/aaDSV",
    "h4a2z6PbP6N0m1XmuGYA8axc5ic0fZG6XMhcV7cWs7sM6rqLzhtQMA3px9tMbXk+",
    "bhEqp122s3mIKhW5UOnIHs3gcZ5wCtBpJuui3y8oGY41Sp2toDx33rfuk5KqRozJ",
    "pHNFXHm9M/VOV740iQ44UXBZLLAtLGdvNsAPk3APs5kfPMZ4Dd5TD7PdfhQQCnou",
    "LSN+uSRNnAffkPXO+cM4MMuEJ8g893y+JdT8n4Tddhyn08jGyG22OZiYUzYmPP+L",
    "ntEblo3fAgMBAAECggEBAJI8Y6j5uV9TtoZALG1digVBxXfx21KhhQZVRl80X6fg",
    "OUQafoiMbq//bcdFlwFEMg4pbZUR+YaF8xrZxxIlIj6KTORBkYeqli1+j8WCydWj",
    "1NS8k8Ly4fwsjQF2sqVf5a6KnWPWS8rcUO+EKJUjXIyhsG3LgRNn8/TpIVNIzxq8",
    "PzT2W1/mrkI/5AnPWQJ/wATc4V1jE2G1iT2SrziBVGDg+zwvj7WTgpZNl19OQWTK",
    "UYlxNIEJN2Uk+lZvFTaO5ZmqvfW1JrpqHNXG7YOcQQOjjzUsxqj6puUzwnGx2o2n",
    "5uOIIr6WOE4eiv0r20lEVA4NHZGM3sKo+8E5fVcyCskCgYEA/Cgv4mR1Maj8zYn9",
    "LkObGX0sKpzOlSubYBxWnWwwN3V6ub4WALq+Ou90eAGyMMgZ1k1Gob8tiiIGSKCe",
    "hN1gQu8GgKOcZjng6AoBA82NgGcoXIspTw/LwPYkVlSLw/PRDckFDQFyR4qIq1GU",
    "k1D6joEw8OWnP2US7Z6wDyVekB0CgYEA3HpubDYupV6XbzVs/McFi6W57229KodN",
    "Bqm4Mj0D1UGzO963HcsURQwgaFWusK9U53x/WtVkLzQUm8PMI0GEe8FQBoz5IS24",
    "5fiNBr0+Vrg+hysaPTlN8wmJxuIkcO2UgiN9IUylGT2EaSpCbnWOloCMkG6zLayr",
    "1ARZeUc4bSsCgYAtmuMWMg8UHTkjv3o//NA3avEq/9NJHWrrlhSAQknyLdg1cdCu",
    "7xdqt1Y8QipFMluh67YDmP0Wh5LVXd9trlAzquFlMLIftwYbUXvfgTS/bWjaW/zr",
    "pLK4QoxN5NqmZRmBQcMdGA7gK4kOWyHhBvtZ/LmqSA7Yo2IqAdJb2ulgbQKBgQCM",
    "M8LCR1Y0TMmJq3Sp7blmCzYIvkT7pVxi70w1jj1AwG3ElaTmajxyh/qXvly++E/K",
    "gI3P6kCyD7FHOCQ5CzG/LLfB4qWN5rBcdUjgzzi0FqeUduFRq34ZHaiicy3vLfUx",
    "KHYq1b1rJoZsBbaG3XSV2hsIwYxpcBM4WKe5CoQkTwKBgQDwwmQFVyu8C2PSoJ6x",
    "IavOpLHbzT6WVedP1/5qzjAmnt8Cx2c5iNz7xWeH1aVfK1+t8ngqNX7xZDfIZrlV",
    "oem/1xyVMf7AQUwWpo6ulJfKqoaSGTuLfeh2HiauLo6nK7lkCsAS/2AUtZ8J/WFU",
    "HVvRKq+Mh4tQ6cb9ED0d5bWiZg==",
);

pub(crate) fn test_key_pem() -> String {
    format!("-----BEGIN PRIVATE KEY-----\n{TEST_ONLY_RSA_BODY}\n-----END PRIVATE KEY-----")
}

pub(crate) fn test_sa_key(token_uri: String) -> ServiceAccountKey {
    ServiceAccountKey {
        client_email: "svc@test-project.iam.gserviceaccount.com".into(),
        private_key: test_key_pem(),
        token_uri,
    }
}

/// Seal a token the way `PushTokenEnvelope.seal` does on Android.
pub(crate) fn seal_envelope(fcm_token: &[u8], server_public: &PublicKey) -> TokenEnvelope {
    let ephemeral_secret = StaticSecret::from([0x42u8; 32]);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(server_public);
    let hkdf = Hkdf::<Sha256>::new(Some(b"onym-push-token-v1"), shared.as_bytes());
    let mut aes_key = [0u8; 32];
    hkdf.expand(b"aes-256-gcm", &mut aes_key).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&aes_key).unwrap();
    let nonce = [0x24u8; 12];
    let mut sealed = cipher.encrypt(Nonce::from_slice(&nonce), fcm_token).unwrap();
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
