//! The relay pool: one outbound WebSocket per registered relay, each
//! watching the union of inbox tags registered for that relay.
//!
//! Ported from the stellar-mls pn-relay watcher and reshaped for many
//! relays: the pool owner reconciles tasks against the store whenever
//! a registration changes, and each relay task gets its tag set down a
//! `watch` channel instead of re-querying the database.
//!
//! Deliberate details:
//! - The REQ carries `since: now - 60` on a first connect, widened to
//!   cover the disconnect gap (capped at 10 minutes) on a reconnect.
//!   The Android client's own subscriptions replay backlog on connect; the
//!   watcher must not turn a reconnect's replay into a push storm. The
//!   residual: an outage longer than the 10-minute cap drops events
//!   older than the cap, silently.
//! - Event ids are deduplicated per relay connection, so a relay
//!   replaying an event does not re-wake devices. Deduplication is NOT
//!   shared across relays: dispatch is scoped to (tag, relay), and a
//!   shared LRU would let one relay's copy of a mirrored event
//!   suppress the wake owed to devices subscribed on another. The
//!   dispatcher's (device, tag) collapse is what keeps a mirrored
//!   event to one push per device.
//! - A slot in the dedupe LRU is consumed only by events that MATCH a
//!   watched tag — a relay streaming harvested event ids must not be
//!   able to evict the ids of real, matched events.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
/// Reconnect lookback cap: how far back `since` may reach after a
/// disconnect. Gaps longer than this are dropped rather than replayed
/// as a push storm.
const MAX_LOOKBACK_SECS: u64 = 600;
/// Client-side keepalive: ping cadence, and how long a silent
/// connection is trusted before it is torn down and redialed.
const PING_INTERVAL_SECS: u64 = 30;
const READ_TIMEOUT_SECS: u64 = 90;
/// Bound on each dial step (TCP connect, TLS + WebSocket handshake).
const CONNECT_TIMEOUT_SECS: u64 = 15;

struct RelayHandle {
    filters: watch::Sender<BTreeSet<String>>,
    task: tokio::task::JoinHandle<()>,
}

/// Per-relay event-id LRU: a relay replaying (or re-sending) an event
/// wakes nobody twice from this connection.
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
        // Sized against the 600s reconnect lookback, not against a
        // steady state: a reconnect can replay ten minutes of matched
        // events, and an LRU smaller than the replay would evict the
        // ids mid-replay and re-wake devices for events already seen.
        // 5000 ids (~64 hex chars each) is a few hundred KB per relay —
        // the tradeoff is memory per connection, spent deliberately.
        while self.order.len() > 5000 {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Owner task: reconcile relay tasks against the store on every
/// registration change. Runs for the life of the process.
pub async fn run_pool(state: Arc<AppState>, dispatch_tx: mpsc::Sender<(String, String)>) {
    let mut handles: HashMap<String, RelayHandle> = HashMap::new();

    loop {
        // Arm the notification before reconciling, so a registration
        // landing mid-reconcile is not lost. `notified()` alone does
        // not register interest until first polled — `enable()` is
        // what closes that window.
        let changed = state.registrations_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        reconcile(&state, &dispatch_tx, &mut handles);
        changed.await;
    }
}

fn reconcile(
    state: &Arc<AppState>,
    dispatch_tx: &mpsc::Sender<(String, String)>,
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
    dispatch_tx: mpsc::Sender<(String, String)>,
) {
    let seen = Arc::new(Mutex::new(SeenEvents::default()));
    let mut backoff_secs: u64 = 1;
    // Unix time of the moment coverage was last lost (disconnect,
    // failed dial). `since` on the next successful REQ reaches back to
    // it, capped at MAX_LOOKBACK_SECS, so a reconnect covers the gap
    // instead of silently dropping what the relay saw meanwhile.
    let mut coverage_lost_at: Option<u64> = None;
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
        // reach the internal network. The vetted addresses are the
        // ones dialed: re-resolving inside the connect would reopen
        // the rebind window the check just closed. The operator's own
        // default relay is config, not client input, and skips both.
        let ws = if is_default {
            match tokio::time::timeout(
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
                tokio_tungstenite::connect_async(&url),
            )
            .await
            {
                Ok(Ok((ws, _))) => ws,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "relay connect failed");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    backoff_secs = sleep_backoff(backoff_secs).await;
                    continue;
                }
                Err(_) => {
                    tracing::debug!("relay connect timed out");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    backoff_secs = sleep_backoff(backoff_secs).await;
                    continue;
                }
            }
        } else {
            let addrs = match ssrf::resolves_publicly(&url).await {
                Ok(addrs) => addrs,
                Err(e) => {
                    // Debug, not warn: the error names the relay's
                    // host, and registered relays stay out of logs at
                    // the default level like tags do.
                    tracing::debug!(error = %e, "relay failed the connect-time address check");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    backoff_secs = sleep_backoff(backoff_secs).await;
                    continue;
                }
            };
            match connect_vetted(&url, &addrs).await {
                Ok(ws) => ws,
                Err(e) => {
                    tracing::debug!(error = %e, "relay connect failed");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    backoff_secs = sleep_backoff(backoff_secs).await;
                    continue;
                }
            }
        };
        backoff_secs = 1;
        let (mut sink, mut stream) = ws.split();

        let mut tags = filters.borrow().clone();
        if send_req(&mut sink, &tags, since_for(coverage_lost_at)).await.is_err() {
            coverage_lost_at.get_or_insert_with(unix_now);
            backoff_secs = sleep_backoff(backoff_secs).await;
            continue;
        }
        // The REQ above reaches back over the gap; coverage is live.
        coverage_lost_at = None;
        tracing::debug!(tags = tags.len(), "relay subscribed");

        let mut ping = tokio::time::interval(Duration::from_secs(PING_INTERVAL_SECS));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_received = Instant::now();

        loop {
            tokio::select! {
                message = stream.next() => {
                    // Liveness credit only for frames the relay got
                    // right: parsed protocol text, and protocol-level
                    // ping/pong. A relay emitting garbage must not
                    // satisfy the read timeout forever on the strength
                    // of the garbage arriving.
                    match message {
                        Some(Ok(Message::Text(text))) => {
                            if handle_event(&text, &url, &tags, &dispatch_tx, &seen).await {
                                last_received = Instant::now();
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            last_received = Instant::now();
                            let _ = sink.send(Message::Pong(data)).await;
                        }
                        Some(Ok(Message::Pong(_))) => {
                            last_received = Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(e)) => {
                            tracing::debug!(error = %e, "relay stream error");
                            break;
                        }
                        _ => {}
                    }
                }
                _ = ping.tick() => {
                    // A connection that answers nothing for a read
                    // timeout is dead weight holding a warm-looking
                    // socket; tear it down and redial.
                    if last_received.elapsed() >= Duration::from_secs(READ_TIMEOUT_SECS) {
                        tracing::debug!("relay silent past the read timeout");
                        break;
                    }
                    if sink.send(Message::Ping(Vec::new())).await.is_err() {
                        break;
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
                    if send_req(&mut sink, &tags, since_for(None)).await.is_err() {
                        break;
                    }
                }
            }
        }
        coverage_lost_at.get_or_insert_with(unix_now);
        backoff_secs = sleep_backoff(backoff_secs).await;
    }
}

/// Dial one of the vetted addresses and complete TLS + WebSocket over
/// that exact socket. SNI and certificate verification still use the
/// URL's hostname.
async fn connect_vetted(
    url: &str,
    addrs: &[IpAddr],
) -> Result<
    tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    String,
> {
    let mut last_error = "no addresses to dial".to_string();
    for addr in addrs {
        let tcp = match tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            tokio::net::TcpStream::connect(SocketAddr::new(*addr, 443)),
        )
        .await
        {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(e)) => {
                last_error = format!("tcp connect: {e}");
                continue;
            }
            Err(_) => {
                last_error = "tcp connect timed out".to_string();
                continue;
            }
        };
        match tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            tokio_tungstenite::client_async_tls(url, tcp),
        )
        .await
        {
            Ok(Ok((ws, _))) => return Ok(ws),
            Ok(Err(e)) => last_error = format!("websocket handshake: {e}"),
            Err(_) => last_error = "websocket handshake timed out".to_string(),
        }
    }
    Err(last_error)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// `since` for the next REQ: 60 seconds back on a live path, widened
/// to the moment coverage was lost on a reconnect, never farther back
/// than MAX_LOOKBACK_SECS.
fn since_for(coverage_lost_at: Option<u64>) -> u64 {
    let now = unix_now();
    let mut since = now.saturating_sub(60);
    if let Some(lost_at) = coverage_lost_at {
        since = since.min(lost_at);
    }
    since.max(now.saturating_sub(MAX_LOOKBACK_SECS))
}

async fn send_req<S>(sink: &mut S, tags: &BTreeSet<String>, since: u64) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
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

/// Returns whether the frame parsed as a protocol message — the
/// caller's liveness credit — independent of whether it dispatched.
async fn handle_event(
    text: &str,
    relay_url: &str,
    tags: &BTreeSet<String>,
    dispatch_tx: &mpsc::Sender<(String, String)>,
    seen: &Arc<Mutex<SeenEvents>>,
) -> bool {
    let Ok(message) = serde_json::from_str::<Value>(text) else { return false };
    let Some(parts) = message.as_array() else { return false };
    if parts.len() < 3
        || parts[0].as_str() != Some("EVENT")
        || parts[1].as_str() != Some(SUBSCRIPTION_ID)
    {
        // EOSE, NOTICE, OK, and the rest of the protocol count as
        // live; they just dispatch nothing.
        return !parts.is_empty() && parts[0].as_str().is_some();
    }
    let event = &parts[2];
    let Some(event_id) = event.get("id").and_then(Value::as_str) else { return true };
    // The REQ filter asked for the inbox kinds, but the filter is a
    // request, not a guarantee — an event of any other kind must not
    // wake anyone, whatever the relay chose to send.
    let kind_matches = event
        .get("kind")
        .and_then(Value::as_u64)
        .is_some_and(|kind| u32::try_from(kind).is_ok_and(|k| INBOX_KINDS.contains(&k)));
    if !kind_matches {
        return true;
    }
    let Some(event_tags) = event.get("tags").and_then(Value::as_array) else { return true };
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
    if matched.is_empty() {
        return true;
    }
    // Dedupe AFTER matching: only a matched event may consume an LRU
    // slot, so a relay streaming harvested event ids cannot evict the
    // ids of real events and re-trigger their pushes.
    if !seen.lock().unwrap().insert(event_id) {
        return true;
    }
    for tag in matched {
        let _ = dispatch_tx.send((tag.to_string(), relay_url.to_string())).await;
    }
    true
}

async fn sleep_backoff(current: u64) -> u64 {
    let jitter = rand::thread_rng().gen_range(0..1000);
    tokio::time::sleep(Duration::from_secs(current) + Duration::from_millis(jitter)).await;
    (current * 2).min(120)
}
