//! Privacy-first push notification backend for onym-ios.
//!
//! Devices register their inbox tags, the relays to watch for them,
//! and an encrypted APNs token; a relay watcher turns matching Nostr
//! events into content-free "New message" pushes after a random
//! jitter. Senders never contact this service, and the one mapping it
//! holds — inbox tag to encrypted push token — is the documented
//! residual. See ../../README.md for the full design.

mod api;
mod apns;
mod config;
mod crypto;
mod devicecheck;
mod dispatch;
mod error;
mod payload;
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
use devicecheck::DeviceCheck;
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

    let device_check = if config.device_check_configured() {
        match DeviceCheck::new(
            config.devicecheck_p8_pem.as_deref().unwrap(),
            config.devicecheck_key_id.clone().unwrap(),
            config.devicecheck_team_id.clone().unwrap(),
            config.devicecheck_environment,
        ) {
            Ok(dc) => Some(dc),
            Err(e) => {
                eprintln!("DeviceCheck configuration error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        // Not fatal: the session signature still gates registration,
        // but nothing proves the caller is a genuine device.
        tracing::warn!(
            "DeviceCheck credentials are not configured — registrations are accepted on \
             the session signature alone. Set PUSH_DEVICECHECK_* to enable device proof."
        );
        None
    };
    // The development environment restores the no-deviceToken path even
    // with credentials configured (simulators cannot mint a token).
    // That is the same effective posture as PUSH_ALLOW_NO_DEVICECHECK,
    // so it earns the same boot-time warning — an operator who set
    // PUSH_DEVICECHECK_ENV=development in production would otherwise
    // silently run without required attestation.
    if device_check.is_some()
        && config.devicecheck_environment == devicecheck::Environment::Development
    {
        tracing::warn!(
            "PUSH_DEVICECHECK_ENV=development — device attestation is effectively \
             optional: registrations without a deviceToken are accepted in this mode."
        );
    }

    let apns_client = match apns::ApnsClient::new(&config) {
        Ok(Some(client)) => Some(client),
        Ok(None) => {
            // Not fatal: devices can register, and delivery starts the
            // moment credentials are configured and the service
            // restarts. Degraded toward silence, never toward leaking.
            tracing::warn!(
                "APNs credentials are not configured — devices can register but no push \
                 will ever be sent. Set PUSH_APNS_* to enable delivery."
            );
            None
        }
        Err(e) => {
            eprintln!("APNs configuration error: {e}");
            std::process::exit(1);
        }
    };

    let bind_addr = config.bind_addr.clone();
    let stale_days = config.stale_days;
    let state = Arc::new(AppState {
        config,
        store,
        device_check,
        envelope_secret,
        envelope_public,
        storage_key,
        registrations_changed: tokio::sync::Notify::new(),
        register_window: std::sync::Mutex::new((time::OffsetDateTime::now_utc(), 0)),
    });

    // Watcher → dispatcher pipe: relay tasks emit matched tags, the
    // dispatcher turns them into jittered, collapsed pushes.
    let (dispatch_tx, dispatch_rx) = tokio::sync::mpsc::channel::<(String, String, String)>(1024);
    tokio::spawn(dispatch::Dispatcher::new(Arc::clone(&state), apns_client).run(dispatch_rx));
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
