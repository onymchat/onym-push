//! The relay pool: one outbound WebSocket per registered relay, each
//! watching the union of inbox tags registered for that relay.
//!
//! Ported from the stellar-mls pn-relay watcher and reshaped for many
//! relays: the pool owner reconciles tasks against the store whenever
//! a registration changes, and each relay task gets its tag set down a
//! `watch` channel instead of re-querying the database.
//!
//! Two deliberate details:
//! - The REQ carries `since: now - 60`. The iOS client's own
//!   subscriptions replay backlog on connect; the watcher must not
//!   turn a reconnect's replay into a push storm.
//! - Event ids are deduplicated across relay tasks, so an event
//!   mirrored on two relays wakes a device once.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::api::AppState;
use crate::ssrf;

/// Nostr kinds carrying sealed inbox envelopes: current and legacy.
const INBOX_KINDS: [u32; 2] = [34113, 24113];
const SUBSCRIPTION_ID: &str = "push";

struct RelayHandle {
    filters: watch::Sender<BTreeSet<String>>,
    task: tokio::task::JoinHandle<()>,
}

/// Cross-task event-id LRU. Shared, so the same event seen on two
/// relays dispatches once.
#[derive(Default)]
struct SeenEvents {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl SeenEvents {
    fn insert(&mut self, id: &str) -> bool {
        if self.set.contains(id) {
            return false;
        }
        self.set.insert(id.to_string());
        self.order.push_back(id.to_string());
        while self.order.len() > 1000 {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Owner task: reconcile relay tasks against the store on every
/// registration change. Runs for the life of the process.
pub async fn run_pool(state: Arc<AppState>, dispatch_tx: mpsc::Sender<String>) {
    let seen = Arc::new(Mutex::new(SeenEvents::default()));
    let mut handles: HashMap<String, RelayHandle> = HashMap::new();

    loop {
        // Arm the notification before reconciling, so a registration
        // landing mid-reconcile is not lost.
        let changed = state.registrations_changed.notified();
        reconcile(&state, &dispatch_tx, &seen, &mut handles);
        changed.await;
    }
}

fn reconcile(
    state: &Arc<AppState>,
    dispatch_tx: &mpsc::Sender<String>,
    seen: &Arc<Mutex<SeenEvents>>,
    handles: &mut HashMap<String, RelayHandle>,
) {
    let mut desired = match state.store.relays_with_tags() {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!(error = %e, "relay reconcile query failed");
            return;
        }
    };
    // The default relay is always watched, even with nothing to watch
    // yet — the connection is warm when the first registration lands.
    desired.entry(state.config.default_relay.clone()).or_default();

    handles.retain(|url, handle| {
        if desired.contains_key(url) {
            true
        } else {
            handle.task.abort();
            false
        }
    });

    for (url, tags) in desired {
        match handles.get(&url) {
            Some(handle) => {
                handle.filters.send_if_modified(|current| {
                    if *current == tags {
                        false
                    } else {
                        *current = tags.clone();
                        true
                    }
                });
            }
            None => {
                let (filters, filters_rx) = watch::channel(tags);
                let task = tokio::spawn(run_relay(
                    url.clone(),
                    url == state.config.default_relay,
                    filters_rx,
                    dispatch_tx.clone(),
                    Arc::clone(seen),
                ));
                handles.insert(url, RelayHandle { filters, task });
            }
        }
    }
}

async fn run_relay(
    url: String,
    is_default: bool,
    mut filters: watch::Receiver<BTreeSet<String>>,
    dispatch_tx: mpsc::Sender<String>,
    seen: Arc<Mutex<SeenEvents>>,
) {
    let mut backoff_secs: u64 = 1;
    loop {
        // Nothing to watch: hold no socket, wait for tags. (Only the
        // default relay can be in this state — a third-party relay
        // with no tags is removed by the reconciler.)
        if filters.borrow().is_empty() {
            if filters.changed().await.is_err() {
                return;
            }
            continue;
        }

        // Registered relays are re-vetted at every connect, not just
        // at registration — a DNS rebind after registration must not
        // reach the internal network. The operator's own default relay
        // is config, not client input, and skips the check.
        if !is_default {
            if let Err(e) = ssrf::resolves_publicly(&url).await {
                tracing::warn!(error = %e, "relay failed the connect-time address check");
                backoff_secs = sleep_backoff(backoff_secs).await;
                continue;
            }
        }

        let ws = match tokio_tungstenite::connect_async(&url).await {
            Ok((ws, _)) => {
                backoff_secs = 1;
                ws
            }
            Err(e) => {
                tracing::debug!(error = %e, "relay connect failed");
                backoff_secs = sleep_backoff(backoff_secs).await;
                continue;
            }
        };
        let (mut sink, mut stream) = ws.split();

        let mut tags = filters.borrow().clone();
        if send_req(&mut sink, &tags).await.is_err() {
            backoff_secs = sleep_backoff(backoff_secs).await;
            continue;
        }
        tracing::debug!(tags = tags.len(), "relay subscribed");

        loop {
            tokio::select! {
                message = stream.next() => {
                    match message {
                        Some(Ok(Message::Text(text))) => {
                            handle_event(&text, &tags, &dispatch_tx, &seen).await;
                        }
                        Some(Ok(Message::Ping(data))) => {
                            let _ = sink.send(Message::Pong(data)).await;
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(e)) => {
                            tracing::debug!(error = %e, "relay stream error");
                            break;
                        }
                        _ => {}
                    }
                }
                changed = filters.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    tags = filters.borrow().clone();
                    if tags.is_empty() {
                        // Drop the socket; the outer loop parks until
                        // tags return.
                        break;
                    }
                    let _ = sink
                        .send(Message::Text(json!(["CLOSE", SUBSCRIPTION_ID]).to_string()))
                        .await;
                    if send_req(&mut sink, &tags).await.is_err() {
                        break;
                    }
                }
            }
        }
        backoff_secs = sleep_backoff(backoff_secs).await;
    }
}

async fn send_req<S>(sink: &mut S, tags: &BTreeSet<String>) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(60);
    let req = json!([
        "REQ",
        SUBSCRIPTION_ID,
        {
            "kinds": INBOX_KINDS,
            "#t": tags.iter().collect::<Vec<_>>(),
            "since": since,
        }
    ]);
    sink.send(Message::Text(req.to_string())).await.map_err(|_| ())
}

async fn handle_event(
    text: &str,
    tags: &BTreeSet<String>,
    dispatch_tx: &mpsc::Sender<String>,
    seen: &Arc<Mutex<SeenEvents>>,
) {
    let Ok(message) = serde_json::from_str::<Value>(text) else { return };
    let Some(parts) = message.as_array() else { return };
    if parts.len() < 3 || parts[0].as_str() != Some("EVENT") {
        return;
    }
    let event = &parts[2];
    let Some(event_id) = event.get("id").and_then(Value::as_str) else { return };
    if !seen.lock().unwrap().insert(event_id) {
        return;
    }
    let Some(event_tags) = event.get("tags").and_then(Value::as_array) else { return };
    let mut matched: BTreeSet<&str> = BTreeSet::new();
    for entry in event_tags {
        let Some(pair) = entry.as_array() else { continue };
        if pair.len() >= 2 && pair[0].as_str() == Some("t") {
            if let Some(value) = pair[1].as_str() {
                // Only tags this relay was asked about: a relay
                // answering outside its filter doesn't get to wake
                // arbitrary registered devices via another relay's tag.
                if tags.contains(value) {
                    matched.insert(value);
                }
            }
        }
    }
    for tag in matched {
        let _ = dispatch_tx.send(tag.to_string()).await;
    }
}

async fn sleep_backoff(current: u64) -> u64 {
    let jitter = rand::thread_rng().gen_range(0..1000);
    tokio::time::sleep(Duration::from_secs(current) + Duration::from_millis(jitter)).await;
    (current * 2).min(120)
}
