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
//! - Event ids are deduplicated per relay task — the LRU lives for the
//!   task, surviving reconnects, which is strictly better than
//!   per-connection: a reconnect's lookback replay re-delivers events
//!   the previous connection already dispatched, and a per-connection
//!   LRU would wake every device again. Deduplication is NOT
//!   shared across relays: dispatch is scoped to (tag, relay), and a
//!   shared LRU would let one relay's copy of a mirrored event
//!   suppress the wake owed to devices subscribed on another. The
//!   dispatcher's (device, tag) collapse plus its (event, device)
//!   guard is what keeps a mirrored event to one push per device —
//!   which is why every dispatched wake carries the event id.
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
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

use crate::api::AppState;
use crate::ssrf;

/// Nostr kinds carrying sealed inbox envelopes: current and legacy.
const INBOX_KINDS: [u32; 2] = [34113, 24113];
/// Subscription ids are "push-0", "push-1", … — one per REQ chunk.
const SUBSCRIPTION_PREFIX: &str = "push-";
/// Tags per REQ filter. One filter carrying every tag registered for
/// the relay can exceed real relays' filter limits — implementations
/// cap the JSON size of a filter and the length of a `#t` list, and
/// some truncate silently instead of refusing — so the union is
/// chunked across several subscriptions. Twenty 16-hex-char tags is
/// ~400 bytes of tag data per filter, comfortably inside the limits
/// observed in the wild, while keeping the REQ count small.
const REQ_TAG_CHUNK: usize = 20;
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
/// Bound on every socket send. A sink send is feed-plus-flush, and the
/// flush parks forever when the peer stops reading TCP — wedging the
/// whole select! loop inside whichever arm sent, where the read
/// timeout can never fire and the pool's is_finished() health check
/// still sees a live task. On elapse the session is torn down through
/// the normal reconnect path, counting as a failed session for the
/// survival-gated backoff.
const SEND_TIMEOUT_SECS: u64 = 10;
/// A session must survive this long before its backoff resets: a
/// relay that completes the handshake and then immediately closes
/// must keep escalating, or the accept-then-close pattern becomes a
/// permanent ~1 dial/sec loop.
const BACKOFF_RESET_AFTER_SECS: u64 = 60;

/// Frame and message limits for every relay socket. tungstenite's
/// defaults (64 MiB message, 16 MiB frame, unbounded write buffer)
/// would let a client-registered relay exhaust this service's memory
/// by streaming huge frames; Nostr events on the watched kinds are a
/// few KiB, so 256 KiB is generous headroom, and the write side (a
/// REQ/CLOSE/pong at a time) is bounded tightly.
fn relay_ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(256 * 1024),
        max_frame_size: Some(256 * 1024),
        write_buffer_size: 128 * 1024,
        max_write_buffer_size: 512 * 1024,
        ..Default::default()
    }
}

struct RelayHandle {
    filters: watch::Sender<BTreeSet<String>>,
    task: tokio::task::JoinHandle<()>,
}

/// Per-relay-task event-id LRU: a relay replaying (or re-sending) an
/// event wakes nobody twice, across reconnects included — the LRU is
/// created once per task, not per connection.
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
pub async fn run_pool(state: Arc<AppState>, dispatch_tx: mpsc::Sender<(String, String, String)>) {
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
    dispatch_tx: &mpsc::Sender<(String, String, String)>,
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
        if !desired.contains_key(url) {
            handle.task.abort();
            return false;
        }
        // A finished task under a still-desired URL is a dead relay
        // wearing a live handle — run_relay never returns while its
        // filters sender exists, so finished means panicked. Dropping
        // the handle here makes the spawn loop below (which sees no
        // entry for the URL) respawn the watcher instead of leaving
        // the relay silently unwatched forever.
        if handle.task.is_finished() {
            tracing::warn!("relay task found dead; respawning");
            return false;
        }
        true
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
    dispatch_tx: mpsc::Sender<(String, String, String)>,
) {
    let seen = Arc::new(Mutex::new(SeenEvents::default()));
    let mut backoff_secs: u64 = 1;
    // Wakes dropped because the dispatch channel was full; counted
    // (never named) so the operator can see sustained pressure.
    let mut dropped_wakes: u64 = 0;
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
                tokio_tungstenite::connect_async_with_config(
                    &url,
                    Some(relay_ws_config()),
                    false,
                ),
            )
            .await
            {
                Ok(Ok((ws, _))) => ws,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "relay connect failed");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
                    continue;
                }
                Err(_) => {
                    tracing::debug!("relay connect timed out");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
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
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
                    continue;
                }
            };
            match connect_vetted(&url, &addrs).await {
                Ok(ws) => ws,
                Err(e) => {
                    tracing::debug!(error = %e, "relay connect failed");
                    coverage_lost_at.get_or_insert_with(unix_now);
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
                    continue;
                }
            }
        };
        // The backoff does NOT reset on a successful handshake: only a
        // session that survives BACKOFF_RESET_AFTER_SECS earns that
        // (judged at disconnect, below). Accept-then-immediately-close
        // keeps escalating like any other failure.
        let connected_at = Instant::now();
        let (mut sink, mut stream) = ws.split();

        let mut tags = filters.borrow().clone();
        let mut open_subs =
            match send_reqs(&mut sink, &tags, since_for(coverage_lost_at)).await {
                Ok(count) => count,
                Err(()) => {
                    coverage_lost_at.get_or_insert_with(unix_now);
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
                    continue;
                }
            };
        // The REQs above reach back over the gap; coverage is live.
        coverage_lost_at = None;
        tracing::debug!(tags = tags.len(), subscriptions = open_subs, "relay subscribed");

        let mut ping = tokio::time::interval(Duration::from_secs(PING_INTERVAL_SECS));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_received = Instant::now();
        // Every subscription generation must be confirmed: a relay
        // that never answers our REQs with EOSE is not serving us,
        // however chatty it is otherwise. Tracked per generation — the
        // refresh path re-arms the expectation.
        let mut eose_pending: HashSet<usize> = (0..open_subs).collect();
        let mut reqs_sent_at = Instant::now();

        loop {
            tokio::select! {
                message = stream.next() => {
                    // Liveness credit only for frames that prove the
                    // relay is doing its job: EVENTs on our
                    // subscriptions that parse, EOSE confirmations,
                    // and protocol-level ping/pong (a pong proves the
                    // peer's control plane). NOTICE spam and other
                    // well-formed junk earn nothing — a relay must not
                    // satisfy the read timeout forever on the strength
                    // of garbage arriving.
                    match message {
                        Some(Ok(Message::Text(text))) => {
                            match handle_event(&text, &url, &tags, open_subs, &dispatch_tx, &seen, &mut dropped_wakes) {
                                FrameCredit::Event => last_received = Instant::now(),
                                FrameCredit::Eose(index) => {
                                    last_received = Instant::now();
                                    eose_pending.remove(&index);
                                }
                                FrameCredit::None => {}
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            last_received = Instant::now();
                            if send_timed(&mut sink, Message::Pong(data)).await.is_err() {
                                break;
                            }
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
                    // A relay that never confirmed the current
                    // subscription generation with EOSE inside the
                    // read timeout is not serving us, whatever else it
                    // sends; reconnect rather than trust it.
                    if eose_overdue(&eose_pending, reqs_sent_at, Instant::now()) {
                        tracing::debug!("relay never confirmed the subscription with EOSE");
                        break;
                    }
                    if send_timed(&mut sink, Message::Ping(Vec::new())).await.is_err() {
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
                    if close_subscriptions(&mut sink, open_subs).await.is_err() {
                        break;
                    }
                    match send_reqs(&mut sink, &tags, since_for(None)).await {
                        Ok(count) => {
                            open_subs = count;
                            eose_pending = (0..count).collect();
                            reqs_sent_at = Instant::now();
                        }
                        Err(()) => break,
                    }
                }
            }
        }
        coverage_lost_at.get_or_insert_with(unix_now);
        let Some(next) =
            sleep_backoff(backoff_after_session(backoff_secs, connected_at.elapsed()), &mut filters)
                .await
        else {
            return;
        };
        backoff_secs = next;
    }
}

/// The backoff to continue from once a session ended: reset to 1 only
/// if the session survived long enough to prove the relay actually
/// works; a short-lived session keeps the escalation it inherited.
/// Pure, so the accept-then-close case is testable without a socket.
fn backoff_after_session(current: u64, session: Duration) -> u64 {
    if session >= Duration::from_secs(BACKOFF_RESET_AFTER_SECS) {
        1
    } else {
        current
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
            // Same message/frame/write-buffer limits as the default
            // relay dial: this is the client-supplied path, where the
            // limits matter most.
            tokio_tungstenite::client_async_tls_with_config(
                url,
                tcp,
                Some(relay_ws_config()),
                None,
            ),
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

/// One socket send, bounded by SEND_TIMEOUT_SECS. Err means the send
/// failed OR wedged; either way the caller tears the session down.
async fn send_timed<S>(sink: &mut S, message: Message) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    match tokio::time::timeout(Duration::from_secs(SEND_TIMEOUT_SECS), sink.send(message)).await
    {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

fn subscription_id(index: usize) -> String {
    format!("{SUBSCRIPTION_PREFIX}{index}")
}

/// Whether a frame's subscription id is one of the ids this generation
/// opened, and which: the prefix must match and the index must be
/// inside the open count — an id from a stale generation (or invented
/// by the relay) is nobody's.
fn our_subscription(id: &str, open_subs: usize) -> Option<usize> {
    let index = id.strip_prefix(SUBSCRIPTION_PREFIX)?.parse::<usize>().ok()?;
    (index < open_subs).then_some(index)
}

/// Whether the current subscription generation is unconfirmed past the
/// read timeout: REQs were sent, EOSE for at least one of them never
/// came. Pure, so the decision is testable without a socket.
fn eose_overdue(pending: &HashSet<usize>, reqs_sent_at: Instant, now: Instant) -> bool {
    !pending.is_empty()
        && now.duration_since(reqs_sent_at) >= Duration::from_secs(READ_TIMEOUT_SECS)
}

/// Send the subscription REQs for a tag set, chunked to REQ_TAG_CHUNK
/// tags per filter under ids "push-0", "push-1", …. Returns how many
/// subscriptions were opened, so a refresh can CLOSE them all.
async fn send_reqs<S>(sink: &mut S, tags: &BTreeSet<String>, since: u64) -> Result<usize, ()>
where
    S: SinkExt<Message> + Unpin,
{
    let all: Vec<&String> = tags.iter().collect();
    let mut opened = 0;
    for (index, chunk) in all.chunks(REQ_TAG_CHUNK).enumerate() {
        let req = json!([
            "REQ",
            subscription_id(index),
            {
                "kinds": INBOX_KINDS,
                "#t": chunk,
                "since": since,
            }
        ]);
        send_timed(sink, Message::Text(req.to_string())).await?;
        opened = index + 1;
    }
    Ok(opened)
}

/// CLOSE every subscription the previous generation opened.
async fn close_subscriptions<S>(sink: &mut S, open_subs: usize) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    for index in 0..open_subs {
        send_timed(sink, Message::Text(json!(["CLOSE", subscription_id(index)]).to_string()))
            .await?;
    }
    Ok(())
}

/// What a text frame earned toward liveness. Only frames that prove
/// the relay is serving us count: EOSE, NOTICE, OK and the rest used
/// to all earn credit, which let a relay stay "alive" forever on
/// NOTICE spam alone.
#[derive(Debug, PartialEq, Eq)]
enum FrameCredit {
    /// A parsed EVENT frame on one of our open subscriptions —
    /// dispatched or not; matching is a separate question.
    Event,
    /// EOSE confirming one of our open subscriptions (its index).
    Eose(usize),
    /// Everything else: NOTICE, OK, stale or foreign subscription
    /// ids, malformed frames. No credit.
    None,
}

/// Classify a text frame and dispatch what it carries; the returned
/// FrameCredit is the caller's liveness accounting.
fn handle_event(
    text: &str,
    relay_url: &str,
    tags: &BTreeSet<String>,
    open_subs: usize,
    dispatch_tx: &mpsc::Sender<(String, String, String)>,
    seen: &Arc<Mutex<SeenEvents>>,
    dropped_wakes: &mut u64,
) -> FrameCredit {
    let Ok(message) = serde_json::from_str::<Value>(text) else { return FrameCredit::None };
    let Some(parts) = message.as_array() else { return FrameCredit::None };
    match parts.first().and_then(Value::as_str) {
        Some("EOSE") => {
            let confirmed = parts
                .get(1)
                .and_then(Value::as_str)
                .and_then(|id| our_subscription(id, open_subs));
            return match confirmed {
                Some(index) => FrameCredit::Eose(index),
                None => FrameCredit::None,
            };
        }
        Some("EVENT") => {}
        _ => return FrameCredit::None,
    }
    if parts.len() < 3
        || parts[1].as_str().and_then(|id| our_subscription(id, open_subs)).is_none()
    {
        return FrameCredit::None;
    }
    let event = &parts[2];
    // From here on the frame is a well-formed EVENT on one of our
    // subscriptions carrying an identifiable event: the relay is
    // serving us, so it earns liveness credit whether or not the event
    // dispatches — a healthy relay is not obliged to send only matches.
    let Some(event_id) = event.get("id").and_then(Value::as_str) else {
        return FrameCredit::None;
    };
    // The REQ filter asked for the inbox kinds, but the filter is a
    // request, not a guarantee — an event of any other kind must not
    // wake anyone, whatever the relay chose to send.
    let kind_matches = event
        .get("kind")
        .and_then(Value::as_u64)
        .is_some_and(|kind| u32::try_from(kind).is_ok_and(|k| INBOX_KINDS.contains(&k)));
    if !kind_matches {
        return FrameCredit::Event;
    }
    let Some(event_tags) = event.get("tags").and_then(Value::as_array) else { return FrameCredit::Event };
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
        return FrameCredit::Event;
    }
    // Dedupe AFTER matching: only a matched event may consume an LRU
    // slot, so a relay streaming harvested event ids cannot evict the
    // ids of real events and re-trigger their pushes.
    if !seen.lock().unwrap().insert(event_id) {
        return FrameCredit::Event;
    }
    for tag in matched {
        // try_send, never an awaited send: a full dispatch channel
        // must not park this read loop and starve the ping arm into a
        // false-dead teardown. A dropped wake is re-covered by the
        // next event for the tag plus the dispatcher's collapse — the
        // signal is "look", not a queue of messages.
        if dispatch_tx
            .try_send((tag.to_string(), relay_url.to_string(), event_id.to_string()))
            .is_err()
        {
            *dropped_wakes += 1;
            if *dropped_wakes == 1 || dropped_wakes.is_multiple_of(100) {
                // Fixed line, count only: no tags, no URLs.
                tracing::warn!(dropped = *dropped_wakes, "dispatch queue full; wake dropped");
            }
        }
    }
    FrameCredit::Event
}

/// Sleep the backoff, escalating for the next round — but wake early
/// when the filter set changes mid-sleep: a relay deep in escalated
/// backoff must not ignore a registration change for up to 120s. An
/// early wake keeps the current escalation exactly as it was (neither
/// doubled nor reset): a filter change is no evidence the relay
/// recovered, and the next failure escalates as usual. `None` means
/// the filters channel closed and the task must exit.
async fn sleep_backoff(
    current: u64,
    filters: &mut watch::Receiver<BTreeSet<String>>,
) -> Option<u64> {
    let jitter = rand::thread_rng().gen_range(0..1000);
    let sleep = tokio::time::sleep(Duration::from_secs(current) + Duration::from_millis(jitter));
    tokio::pin!(sleep);
    tokio::select! {
        _ = &mut sleep => Some((current * 2).min(120)),
        changed = filters.changed() => {
            if changed.is_err() {
                None
            } else {
                // Re-dial now with the fresh tags (the outer loop
                // re-reads them; if they emptied, it parks).
                Some(current)
            }
        }
    }
}
