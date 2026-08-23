//! Key material and token encryption.
//!
//! Two layers keep the raw FCM registration token out of places it
//! doesn't need to be. In transit the client encrypts it to this
//! service's static X25519 key (`x25519-aes-256-gcm-v1`, the scheme
//! the app already uses for invitations), so the token never sits
//! readable in a proxy buffer or request log. At rest it is encrypted
//! under a local storage key, so the SQLite file alone names no
//! devices.
//!
//! Both keys are generated on first boot and persisted in
//! `PUSH_DATA_DIR`. The HKDF salt is the same `onym-push-token-v1` the
//! Apple crate uses, deliberately: the purpose is identical, and
//! separation between the two services is per-server-key (each holds
//! its own X25519 secret) and per-context (the signed payloads spell
//! different contexts) — a captured Apple envelope is sealed to a
//! different key and useless here, salt or no salt.

use std::fs;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use serde::Deserialize;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

/// HKDF domain separation for the registration envelope. Distinct from
/// the invitation scheme's salt on purpose: a captured invitation
/// ciphertext and a captured registration envelope must never be
/// interchangeable inputs.
const ENVELOPE_HKDF_SALT: &[u8] = b"onym-push-token-v1";

/// Create the data directory owner-only (0700). `DirBuilder` applies
/// the mode only to directories it creates — an existing directory
/// keeps its permissions, so a deployment that already chose them is
/// left alone.
fn create_data_dir(data_dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("create data directory: {e}"))
}

/// Write key material readable by the owner alone (0600), and never
/// over an existing file — two racing first boots must not silently
/// truncate each other's key.
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.write_all(bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

/// An existing key file that is group- or other-readable gets a warning
/// rather than a refusal: killing a running deployment over permissions
/// it has lived with would be worse than telling the operator to fix
/// them. New files are always created 0600.
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{:o}", mode & 0o777),
                "key file is readable by group or others — chmod 600 it"
            );
        }
    }
}

/// Load an existing X25519 keypair from disk, or generate and persist
/// one. Rotating this key only breaks in-flight registrations — the
/// client fetches the current public key before each register call.
pub fn load_or_create_keypair(data_dir: &Path) -> Result<(StaticSecret, PublicKey), String> {
    let key_path = data_dir.join("x25519_private.key");
    if key_path.exists() {
        warn_if_readable_by_others(&key_path);
        let bytes =
            fs::read(&key_path).map_err(|e| format!("read X25519 private key: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|b: Vec<u8>| format!("X25519 key file is {} bytes, expected 32", b.len()))?;
        let secret = StaticSecret::from(arr);
        let public = PublicKey::from(&secret);
        Ok((secret, public))
    } else {
        let mut key_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let secret = StaticSecret::from(key_bytes);
        let public = PublicKey::from(&secret);
        create_data_dir(data_dir)?;
        write_key_file(&key_path, &key_bytes)?;
        tracing::info!(path = %key_path.display(), "generated envelope keypair");
        Ok((secret, public))
    }
}

/// Load or create the 32-byte key that encrypts FCM tokens at rest.
pub fn load_or_create_storage_key(data_dir: &Path) -> Result<[u8; 32], String> {
    let key_path = data_dir.join("storage.key");
    if key_path.exists() {
        warn_if_readable_by_others(&key_path);
        let bytes = fs::read(&key_path).map_err(|e| format!("read storage key: {e}"))?;
        bytes
            .try_into()
            .map_err(|b: Vec<u8>| format!("storage key file is {} bytes, expected 32", b.len()))
    } else {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        create_data_dir(data_dir)?;
        write_key_file(&key_path, &key)?;
        tracing::info!(path = %key_path.display(), "generated storage key");
        Ok(key)
    }
}

/// The registration envelope as the client transmits it, all fields
/// base64 in the client's camelCase JSON convention.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenEnvelope {
    pub ephemeral_public_key: String,
    pub nonce: String,
    pub ciphertext: String,
    pub authentication_tag: String,
}

/// Decrypt a registration envelope to the raw FCM token bytes.
pub fn open_token_envelope(
    envelope: &TokenEnvelope,
    private_key: &StaticSecret,
) -> Result<Vec<u8>, String> {
    let ephemeral: [u8; 32] = crate::util::base64_decode(&envelope.ephemeral_public_key)
        .ok_or("ephemeralPublicKey is not base64")?
        .try_into()
        .map_err(|b: Vec<u8>| format!("ephemeralPublicKey is {} bytes, expected 32", b.len()))?;
    let nonce_bytes = crate::util::base64_decode(&envelope.nonce).ok_or("nonce is not base64")?;
    if nonce_bytes.len() != 12 {
        return Err(format!("nonce is {} bytes, expected 12", nonce_bytes.len()));
    }
    let mut combined =
        crate::util::base64_decode(&envelope.ciphertext).ok_or("ciphertext is not base64")?;
    let tag = crate::util::base64_decode(&envelope.authentication_tag)
        .ok_or("authenticationTag is not base64")?;
    if tag.len() != 16 {
        return Err(format!("authenticationTag is {} bytes, expected 16", tag.len()));
    }
    combined.extend_from_slice(&tag);

    let shared = private_key.diffie_hellman(&PublicKey::from(ephemeral));
    let hkdf = Hkdf::<Sha256>::new(Some(ENVELOPE_HKDF_SALT), shared.as_bytes());
    let mut aes_key = [0u8; 32];
    hkdf.expand(b"aes-256-gcm", &mut aes_key)
        .map_err(|e| format!("HKDF expand: {e}"))?;

    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|e| format!("AES cipher: {e}"))?;
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), combined.as_ref())
        .map_err(|_| "envelope decryption failed".to_string())
}

/// Encrypt plaintext for storage. Output: nonce(12) || ciphertext || tag(16).
pub fn encrypt_for_storage(plaintext: &[u8], storage_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let cipher =
        Aes256Gcm::new_from_slice(storage_key).map_err(|e| format!("AES cipher: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| format!("storage encryption: {e}"))?;
    let mut combined = Vec::with_capacity(12 + encrypted.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&encrypted);
    Ok(combined)
}

/// Decrypt data encrypted with `encrypt_for_storage`.
pub fn decrypt_from_storage(combined: &[u8], storage_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if combined.len() < 12 + 16 {
        return Err("encrypted data too short".to_string());
    }
    let cipher =
        Aes256Gcm::new_from_slice(storage_key).map_err(|e| format!("AES cipher: {e}"))?;
    cipher
        .decrypt(Nonce::from_slice(&combined[..12]), &combined[12..])
        .map_err(|_| "storage decryption failed".to_string())
}
