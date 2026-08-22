//! Privacy-first push notification backend for onym-android.
//!
//! Devices register their inbox tags, the relays to watch for them,
//! and an encrypted FCM token; a relay watcher turns matching Nostr
//! events into content-free wakes after a random jitter. Senders never
//! contact this service, and the one mapping it holds — inbox tag to
//! encrypted push token — is the documented residual. See
//! ../../README.md for the full design.

mod api;
mod classifier;
mod config;
mod crypto;
mod dispatch;
mod error;
mod fcm;
mod google_auth;
mod payload;
mod play_integrity;
mod ssrf;
mod store;
#[cfg(test)]
mod testutil;
mod util;
mod watcher;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use api::AppState;
use config::Config;
use google_auth::GoogleAuth;
use play_integrity::PlayIntegrity;
use store::Store;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {e}\n");
            eprintln!("{}", Config::usage());
            std::process::exit(1);
        }
    };

    let store = match Store::open(&config.store_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    let data_dir = Path::new(&config.data_dir);
    let (envelope_secret, envelope_public) = match crypto::load_or_create_keypair(data_dir) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("envelope keypair: {e}");
            std::process::exit(1);
        }
    };
    let storage_key = match crypto::load_or_create_storage_key(data_dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("storage key: {e}");
            std::process::exit(1);
        }
    };

    let play = if config.play_configured() {
        let auth = match GoogleAuth::new(
            config.google_sa_key.clone().unwrap(),
            google_auth::SCOPE_PLAY_INTEGRITY,
        ) {
            Ok(auth) => auth,
            Err(e) => {
                eprintln!("Play Integrity configuration error: {e}");
                std::process::exit(1);
            }
        };
        match PlayIntegrity::new(auth, config.play_package_name.clone().unwrap()) {
            Ok(play) => Some(play),
            Err(e) => {
                eprintln!("Play Integrity configuration error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        // Not fatal: the session signature still gates registration,
        // but nothing proves the caller is the genuine app on a real
        // device.
        tracing::warn!(
            "Play Integrity is not configured — registrations are accepted on the \
             session signature alone. Set PUSH_GOOGLE_SA_KEY_* and PUSH_PLAY_* to \
             enable device proof."
        );
        None
    };
    // Google has no development carve-out (emulators with Play services
    // can mint a token), so the one way attestation goes optional while
    // credentials are configured is the explicit opt-out — which must
    // not be silent at boot, mirroring the Apple service's warning for
    // its development-mode escape.
    if play.is_some() && config.allow_no_integrity {
        tracing::warn!(
            "PUSH_ALLOW_NO_INTEGRITY is set — device attestation is effectively \
             optional: registrations without an integrityToken are accepted."
        );
    }

    let fcm_client = match fcm::FcmClient::new(&config) {
        Ok(Some(client)) => Some(client),
        Ok(None) => {
            // Not fatal: devices can register, and delivery starts the
            // moment credentials are configured and the service
            // restarts. Degraded toward silence, never toward leaking.
            tracing::warn!(
                "FCM credentials are not configured — devices can register but no push \
                 will ever be sent. Set PUSH_GOOGLE_SA_KEY_* and PUSH_FCM_PROJECT_ID to \
                 enable delivery."
            );
            None
        }
        Err(e) => {
            eprintln!("FCM configuration error: {e}");
            std::process::exit(1);
        }
    };

    let bind_addr = config.bind_addr.clone();
    let stale_days = config.stale_days;
    let state = Arc::new(AppState {
        config,
        store,
        play,
        envelope_secret,
        envelope_public,
        storage_key,
        registrations_changed: tokio::sync::Notify::new(),
        challenge_window: std::sync::Mutex::new((time::OffsetDateTime::UNIX_EPOCH, 0)),
        register_window: std::sync::Mutex::new((time::OffsetDateTime::UNIX_EPOCH, 0)),
    });

    // Watcher → dispatcher pipe: relay tasks emit matched tags, the
    // dispatcher turns them into jittered, collapsed pushes.
    let (dispatch_tx, dispatch_rx) = tokio::sync::mpsc::channel::<(String, String, String)>(1024);
    tokio::spawn(dispatch::Dispatcher::new(Arc::clone(&state), fcm_client).run(dispatch_rx));
    tokio::spawn(watcher::run_pool(Arc::clone(&state), dispatch_tx));

    // Daily sweep of registrations whose client stopped refreshing
    // them: an uninstalled app, a rotated token, a device gone quiet.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(86_400));
            loop {
                interval.tick().await;
                let cutoff = time::OffsetDateTime::now_utc().unix_timestamp()
                    - stale_days * 86_400;
                match state.store.delete_stale(cutoff) {
                    Ok(0) => {}
                    Ok(deleted) => {
                        tracing::info!(deleted, "swept stale registrations");
                        state.registrations_changed.notify_waiters();
                    }
                    Err(e) => tracing::warn!(error = %e, "stale sweep failed"),
                }
            }
        });
    }

    let app = api::router(state)
        .layer(tower_http::limit::RequestBodyLimitLayer::new(64 * 1024));

    let addr: SocketAddr = match bind_addr.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("PUSH_BIND {bind_addr:?} is not a socket address: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(%addr, "listening");

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
