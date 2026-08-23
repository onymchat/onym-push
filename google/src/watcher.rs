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
//!   able to evict the ids of real, matched events. And a matched
//!   event consumes its slot only once EVERY matched tag was handed to
//!   the dispatcher: a wake dropped on a full dispatch channel leaves
//!   the event unremembered, so a relay replay retries it, while the
//!   dispatcher's (event, device, tag) guard keeps the tags that DID
//!   send from waking twice.
//! - Subscriptions per connection are bounded at SUBS_PER_CONNECTION.
//!   While the relay's tag union fits SUBS_PER_CONNECTION chunks of
//!   REQ_TAG_CHUNK tags, the REQs carry `#t` filters; past that the
//!   session switches to FIREHOSE mode — one kinds-only subscription,
//!   filtered locally against the watched set in handle_event (the
//!   same matched-tag check both modes go through). The trade, taken
//!   deliberately: bounded subscriptions cost bandwidth on a
//!   huge-union relay, which now streams every inbox-kind event. The
//!   side benefit: a firehose REQ stops disclosing the full
//!   registered-tag list to that relay.
//! - Liveness credit — what satisfies the read timeout — is earned
//!   only by frames that prove the relay is serving us: EVENTs on our
//!   open subscriptions whose kind is one of INBOX_KINDS, EOSE
//!   confirming the current generation, and protocol ping/pong.
//!   NOTICE, off-kind EVENTs, and junk earn none — every REQ is
//!   kinds-filtered, so off-kind traffic proves nothing, and post-EOSE
//!   it must not hold the socket open forever. A tag match is
//!   deliberately NOT required for credit: in firehose mode the REQ
//!   names no tags, so most legitimate events won't match ours.
//! - The socket sink lives in a dedicated writer task behind a bounded
//!   channel: every select! arm enqueues frames with try_send and can
//!   never be parked by a slow peer, so the read timeout keeps firing
//!   whatever the write side is doing. The writer applies the send
//!   timeout; when a send fails or wedges it exits, and the session
//!   arm watching its handle tears the connection down through the
//!   normal reconnect path.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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
/// Subscription ids are "push-g0-0", "push-g0-1", … — one per REQ
/// chunk, carrying the subscription GENERATION so a stale EOSE from a
/// generation the refresh already closed can never satisfy the current
/// generation's confirmation expectation.
const SUBSCRIPTION_PREFIX: &str = "push-g";
/// Tags per REQ filter. One filter carrying every tag registered for
/// the relay can exceed real relays' filter limits — implementations
/// cap the JSON size of a filter and the length of a `#t` list, and
/// some truncate silently instead of refusing — so the union is
/// chunked across several subscriptions. Twenty 16-hex-char tags is
/// ~400 bytes of tag data per filter, comfortably inside the limits
/// observed in the wild, while keeping the REQ count small.
const REQ_TAG_CHUNK: usize = 20;
/// Subscriptions per connection. Public relays cap concurrent
/// subscriptions per socket — commonly somewhere between 10 and 20
/// (strfry defaults to 20, many operators configure less) — and answer
/// the excess with CLOSED, a NOTICE, or a disconnect. A REQ the relay
/// refused never gets its EOSE, which would trip the per-generation
/// EOSE deadline and reconnect forever. Ten stays inside every limit
/// observed in the wild; a tag union too large for ten chunked REQs
/// switches the session to firehose mode instead (see the module doc).
const SUBS_PER_CONNECTION: usize = 10;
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
/// Bound on every socket send, applied inside the writer task. A sink
/// send is feed-plus-flush, and the flush parks forever when the peer
/// stops reading TCP. The select! loop never touches the sink — arms
/// only enqueue onto the writer's bounded channel — so a wedged peer
/// wedges the WRITER, whose exit the session notices and answers by
/// tearing the connection down through the normal reconnect path,
/// counting as a failed session for the survival-gated backoff.
const SEND_TIMEOUT_SECS: u64 = 10;
/// The writer task's inbox. A generation re-issue is at most
/// SUBS_PER_CONNECTION CLOSEs plus SUBS_PER_CONNECTION REQs plus a
/// pong and a ping in flight; 64 is comfortable headroom, and a
/// channel this deep filling up means the writer has been wedged past
/// its own timeout anyway.
const OUTBOX_CAPACITY: usize = 64;
/// How often the pool owner re-runs reconcile unprompted, so a relay
/// task that died is reaped and respawned even when no registration
/// ever changes on a quiet service.
const HEALTH_TICK_SECS: u64 = 60;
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
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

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
/// registration change — and on a steady health tick, so a dead relay
/// task is reaped and respawned even when the service is quiet and no
/// registration ever changes. Runs for the life of the process.
pub async fn run_pool(state: Arc<AppState>, dispatch_tx: mpsc::Sender<(String, String, String)>) {
    let mut handles: HashMap<String, RelayHandle> = HashMap::new();
    let mut health = tokio::time::interval(Duration::from_secs(HEALTH_TICK_SECS));
    // A missed tick is a reconcile that already happened late; there
    // is nothing to catch up on.
    health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Arm the notification before reconciling, so a registration
        // landing mid-reconcile is not lost. `notified()` alone does
        // not register interest until first polled — `enable()` is
        // what closes that window.
        let changed = state.registrations_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        reconcile(&state, &dispatch_tx, &mut handles);
        tokio::select! {
            _ = changed => {}
            _ = health.tick() => {}
        }
    }
}

fn reconcile(
    state: &Arc<AppState>,
    dispatch_tx: &mpsc::Sender<(String, String, String)>,
    handles: &mut HashMap<String, RelayHandle>,
) {
    // Through `util::blocking`, like every store touch in dispatch.rs:
    // reconcile runs on the pool's async task, and a slow disk under a
    // bare rusqlite call would stall the select that watches for
    // registration changes.
    let mut desired = match crate::util::blocking(|| state.store.relays_with_tags()) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!(error = %e, "relay reconcile query failed");
            return;
        }
    };
    // The default relay always has a task, even with nothing to watch
    // yet — the task parks on the empty filter set without dialing (a
    // subscription-less socket buys nothing) and dials the moment the
    // first registration lands.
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
    // Owned by this task alone — one relay task, one LRU, no sharing.
    let mut seen = SeenEvents::default();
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
        let (sink, mut stream) = ws.split();
        // The sink moves into its own writer task behind a bounded
        // channel: no select! arm below ever awaits the socket, so a
        // peer that stops reading TCP wedges the writer — never the
        // loop that must keep judging the read timeout.
        let (out, outbox) = mpsc::channel::<Message>(OUTBOX_CAPACITY);
        let mut writer = tokio::spawn(run_writer(sink, outbox));

        // Each (re)subscription within this session is a GENERATION:
        // ids carry it, EOSE accounting matches only the current one.
        let mut generation: u64 = 0;
        let mut tags = filters.borrow().clone();
        let mut open_subs =
            match send_reqs(&out, &tags, since_for(coverage_lost_at), generation) {
                Ok(count) => count,
                Err(()) => {
                    writer.abort();
                    coverage_lost_at.get_or_insert_with(unix_now);
                    let Some(next) = sleep_backoff(backoff_secs, &mut filters).await else {
                        return;
                    };
                    backoff_secs = next;
                    continue;
                }
            };
        // coverage_lost_at is NOT cleared here: the REQs above were
        // only ENQUEUED to the writer, which a wedged peer can stall
        // past its timeout — clearing now would discard the recorded
        // outage window without a confirmed subscription. It clears on
        // the first EOSE of the current generation (below), the
        // relay's own word that the subscription is live.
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
                    // subscriptions that parse AND carry an inbox
                    // kind, EOSE confirmations, and protocol-level
                    // ping/pong (a pong proves the peer's control
                    // plane). NOTICE spam, off-kind events, and other
                    // well-formed junk earn nothing — a relay must not
                    // satisfy the read timeout forever on the strength
                    // of garbage arriving.
                    match message {
                        Some(Ok(Message::Text(text))) => {
                            match handle_event(&text, &url, &tags, generation, open_subs, &dispatch_tx, &mut seen, &mut dropped_wakes) {
                                FrameCredit::Event => last_received = Instant::now(),
                                FrameCredit::Eose(index) => {
                                    last_received = Instant::now();
                                    eose_pending.remove(&index);
                                    // Subscription confirmed by the
                                    // relay: the REQs that reached back
                                    // over the gap are live, so
                                    // coverage is genuinely restored.
                                    // (The teardown below re-stamps.)
                                    coverage_lost_at = None;
                                }
                                FrameCredit::None => {}
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            last_received = Instant::now();
                            if enqueue_out(&out, Message::Pong(data)).is_err() {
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
                    if enqueue_out(&out, Message::Ping(Vec::new())).is_err() {
                        break;
                    }
                }
                changed = filters.changed() => {
                    if changed.is_err() {
                        writer.abort();
                        return;
                    }
                    tags = filters.borrow().clone();
                    if tags.is_empty() {
                        // Drop the socket; the outer loop parks until
                        // tags return.
                        break;
                    }
                    // A full re-issue on every registration change:
                    // the filters watch fires only on real
                    // modification, and the replay a fresh `since`
                    // invites is absorbed by the seen-LRU plus the
                    // dispatcher's wake guard.
                    if close_subscriptions(&out, generation, open_subs).is_err() {
                        break;
                    }
                    generation += 1;
                    // coverage_lost_at is usually None here (the prior
                    // generation's EOSE cleared it); when the refresh
                    // races an unconfirmed subscription it still holds
                    // the gap, and the new REQs must keep reaching back.
                    match send_reqs(&out, &tags, since_for(coverage_lost_at), generation) {
                        Ok(count) => {
                            open_subs = count;
                            eose_pending = (0..count).collect();
                            reqs_sent_at = Instant::now();
                        }
                        Err(()) => break,
                    }
                }
                // The writer exiting means a send failed or wedged
                // past its timeout: the connection is not writable,
                // whatever the read side still delivers.
                _ = &mut writer => {
                    tracing::debug!("relay writer ended; tearing the session down");
                    break;
                }
            }
        }
        writer.abort();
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
    since_for_at(coverage_lost_at, unix_now())
}

/// The arithmetic behind [`since_for`] with the clock injected, so the
/// test cannot straddle a second boundary between two readings.
fn since_for_at(coverage_lost_at: Option<u64>, now: u64) -> u64 {
    let mut since = now.saturating_sub(60);
    if let Some(lost_at) = coverage_lost_at {
        since = since.min(lost_at);
    }
    since.max(now.saturating_sub(MAX_LOOKBACK_SECS))
}

/// One socket send, bounded by SEND_TIMEOUT_SECS. Err means the send
/// failed OR wedged; either way the writer exits and the session ends.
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

/// The writer task: sole owner of the socket sink, draining the
/// session's outbox with the send timeout applied per frame. Exits on
/// the first failed or wedged send — dropping the outbox receiver, so
/// every enqueue thereafter fails — and the session loop, which also
/// watches this task's handle, tears the connection down.
async fn run_writer<S>(mut sink: S, mut outbox: mpsc::Receiver<Message>)
where
    S: SinkExt<Message> + Unpin,
{
    while let Some(message) = outbox.recv().await {
        if send_timed(&mut sink, message).await.is_err() {
            return;
        }
    }
}

/// Hand a frame to the writer without ever awaiting: the arms of the
/// session loop must stay responsive whatever the socket is doing. Err
/// (writer gone, or an outbox so deep the writer must be wedged) ends
/// the session.
fn enqueue_out(out: &mpsc::Sender<Message>, message: Message) -> Result<(), ()> {
    out.try_send(message).map_err(|_| ())
}

fn subscription_id(generation: u64, index: usize) -> String {
    format!("{SUBSCRIPTION_PREFIX}{generation}-{index}")
}

/// Whether a frame's subscription id is one of the ids the CURRENT
/// generation opened, and which: the prefix and generation must match
/// and the index must be inside the open count. An id from a stale
/// generation — a late EOSE for subscriptions a refresh already
/// closed — or invented by the relay is nobody's, and in particular
/// must never satisfy the re-armed EOSE expectation.
fn our_subscription(id: &str, generation: u64, open_subs: usize) -> Option<usize> {
    let rest = id.strip_prefix(SUBSCRIPTION_PREFIX)?;
    let (id_generation, index) = rest.split_once('-')?;
    if id_generation.parse::<u64>().ok()? != generation {
        return None;
    }
    let index = index.parse::<usize>().ok()?;
    (index < open_subs).then_some(index)
}

/// How a session subscribes, chosen from the size of the tag union at
/// (re)subscribe time.
#[derive(Debug, PartialEq, Eq)]
enum SubscriptionMode {
    /// Tag-filtered REQs, REQ_TAG_CHUNK tags each, at most
    /// SUBS_PER_CONNECTION of them.
    Chunked,
    /// One kinds-only REQ; tags are filtered locally in handle_event.
    Firehose,
}

fn subscription_mode(tag_count: usize) -> SubscriptionMode {
    if tag_count <= SUBS_PER_CONNECTION * REQ_TAG_CHUNK {
        SubscriptionMode::Chunked
    } else {
        SubscriptionMode::Firehose
    }
}

/// Whether the current subscription generation is unconfirmed past the
/// read timeout: REQs were sent, EOSE for at least one of them never
/// came. Pure, so the decision is testable without a socket.
fn eose_overdue(pending: &HashSet<usize>, reqs_sent_at: Instant, now: Instant) -> bool {
    !pending.is_empty()
        && now.duration_since(reqs_sent_at) >= Duration::from_secs(READ_TIMEOUT_SECS)
}

/// Enqueue the subscription REQs for a tag set. In chunked mode:
/// REQ_TAG_CHUNK tags per `#t` filter under ids "push-g{gen}-0",
/// "push-g{gen}-1", …, at most SUBS_PER_CONNECTION of them. In
/// firehose mode (the union too large for that): a single kinds-only
/// REQ, with the tag filtering done locally in handle_event. Returns
/// how many subscriptions were opened, so a refresh can CLOSE them all
/// and the session knows which EOSEs to expect.
fn send_reqs(
    out: &mpsc::Sender<Message>,
    tags: &BTreeSet<String>,
    since: u64,
    generation: u64,
) -> Result<usize, ()> {
    if subscription_mode(tags.len()) == SubscriptionMode::Firehose {
        let req = json!([
            "REQ",
            subscription_id(generation, 0),
            {
                "kinds": INBOX_KINDS,
                "since": since,
            }
        ]);
        enqueue_out(out, Message::Text(req.to_string()))?;
        return Ok(1);
    }
    let all: Vec<&String> = tags.iter().collect();
    let mut opened = 0;
    for (index, chunk) in all.chunks(REQ_TAG_CHUNK).enumerate() {
        let req = json!([
            "REQ",
            subscription_id(generation, index),
            {
                "kinds": INBOX_KINDS,
                "#t": chunk,
                "since": since,
            }
        ]);
        enqueue_out(out, Message::Text(req.to_string()))?;
        opened = index + 1;
    }
    Ok(opened)
}

/// CLOSE every subscription the given generation opened.
fn close_subscriptions(
    out: &mpsc::Sender<Message>,
    generation: u64,
    open_subs: usize,
) -> Result<(), ()> {
    for index in 0..open_subs {
        enqueue_out(
            out,
            Message::Text(json!(["CLOSE", subscription_id(generation, index)]).to_string()),
        )?;
    }
    Ok(())
}

/// What a text frame earned toward liveness. Only frames that prove
/// the relay is serving us count: EOSE, NOTICE, OK and the rest used
/// to all earn credit, which let a relay stay "alive" forever on
/// NOTICE spam alone.
#[derive(Debug, PartialEq, Eq)]
enum FrameCredit {
    /// A parsed EVENT frame on one of our open subscriptions whose
    /// kind is one of INBOX_KINDS — dispatched or not; TAG matching is
    /// a separate question (deliberately: in firehose mode the REQ
    /// names no tags, so an honest relay's frames mostly won't match
    /// ours).
    Event,
    /// EOSE confirming one of our open subscriptions (its index).
    Eose(usize),
    /// Everything else: NOTICE, OK, off-kind EVENTs, stale or foreign
    /// subscription ids, malformed frames. No credit — every REQ is
    /// kinds-filtered, so off-kind traffic proves nothing.
    None,
}

/// Classify a text frame and dispatch what it carries; the returned
/// FrameCredit is the caller's liveness accounting.
#[allow(clippy::too_many_arguments)]
fn handle_event(
    text: &str,
    relay_url: &str,
    tags: &BTreeSet<String>,
    generation: u64,
    open_subs: usize,
    dispatch_tx: &mpsc::Sender<(String, String, String)>,
    seen: &mut SeenEvents,
    dropped_wakes: &mut u64,
) -> FrameCredit {
    let Ok(message) = serde_json::from_str::<Value>(text) else { return FrameCredit::None };
    let Some(parts) = message.as_array() else { return FrameCredit::None };
    match parts.first().and_then(Value::as_str) {
        Some("EOSE") => {
            let confirmed = parts
                .get(1)
                .and_then(Value::as_str)
                .and_then(|id| our_subscription(id, generation, open_subs));
            return match confirmed {
                Some(index) => FrameCredit::Eose(index),
                None => FrameCredit::None,
            };
        }
        Some("EVENT") => {}
        _ => return FrameCredit::None,
    }
    if parts.len() < 3
        || parts[1]
            .as_str()
            .and_then(|id| our_subscription(id, generation, open_subs))
            .is_none()
    {
        return FrameCredit::None;
    }
    let event = &parts[2];
    let Some(event_id) = event.get("id").and_then(Value::as_str) else {
        return FrameCredit::None;
    };
    // The REQ filter asked for the inbox kinds, but the filter is a
    // request, not a guarantee — an event of any other kind must not
    // wake anyone, whatever the relay chose to send. Nor does it earn
    // liveness credit: every REQ this session sends is kinds-filtered,
    // so a relay honoring ANY of them delivers only inbox-kind events,
    // and one streaming other kinds is not serving us — post-EOSE it
    // must not hold the socket open forever on that junk. From the
    // kind check on, the event earns credit whether or not a TAG
    // matches: in firehose mode the REQ named no tags, so most
    // legitimate frames from an honest relay won't match ours.
    let kind_matches = event
        .get("kind")
        .and_then(Value::as_u64)
        .is_some_and(|kind| u32::try_from(kind).is_ok_and(|k| INBOX_KINDS.contains(&k)));
    if !kind_matches {
        return FrameCredit::None;
    }
    let Some(event_tags) = event.get("tags").and_then(Value::as_array) else { return FrameCredit::Event };
    let mut matched: BTreeSet<&str> = BTreeSet::new();
    for entry in event_tags {
        let Some(pair) = entry.as_array() else { continue };
        if pair.len() >= 2 && pair[0].as_str() == Some("t") {
            if let Some(value) = pair[1].as_str() {
                // Only tags in the watched set — this is the check
                // BOTH modes rest on. In chunked mode it stops a relay
                // answering outside its filter from waking arbitrary
                // registered devices via another relay's tag; in
                // firehose mode it IS the filter, since the REQ named
                // no tags at all.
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
    if seen.contains(event_id) {
        return FrameCredit::Event;
    }
    let mut all_sent = true;
    for tag in matched {
        // try_send, never an awaited send: a full dispatch channel
        // must not park this read loop and starve the ping arm into a
        // false-dead teardown. A dropped wake is re-covered by a relay
        // replay of the event (see below), by the next event for the
        // tag, and by the dispatcher's collapse — the signal is
        // "look", not a queue of messages.
        if dispatch_tx
            .try_send((tag.to_string(), relay_url.to_string(), event_id.to_string()))
            .is_err()
        {
            all_sent = false;
            *dropped_wakes += 1;
            // Not u64::is_multiple_of: that needs Rust ≥ 1.87, and the
            // crate pins no rust-version — plain modulo builds anywhere.
            #[allow(clippy::manual_is_multiple_of)]
            if *dropped_wakes == 1 || *dropped_wakes % 100 == 0 {
                // Fixed line, count only: no tags, no URLs.
                tracing::warn!(dropped = *dropped_wakes, "dispatch queue full; wake dropped");
            }
        }
    }
    // The composition that makes a dropped wake recoverable instead of
    // permanently deduped: the event is marked seen only once EVERY
    // matched tag was handed to the dispatcher. If any try_send
    // failed, the id stays out of the LRU, so a relay replay of the
    // same event retries it here — and the dispatcher's (event,
    // device, tag) guard suppresses the tags that DID send, so the
    // retry wakes only what the drop actually cost.
    if all_sent {
        seen.insert(event_id);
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

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures_util::Sink;

    use super::*;

    /// Drain every frame currently sitting in the writer's outbox.
    fn drain(outbox: &mut mpsc::Receiver<Message>) -> Vec<String> {
        let mut frames = Vec::new();
        while let Ok(message) = outbox.try_recv() {
            if let Message::Text(text) = message {
                frames.push(text);
            }
        }
        frames
    }

    fn outbox() -> (mpsc::Sender<Message>, mpsc::Receiver<Message>) {
        mpsc::channel(OUTBOX_CAPACITY)
    }

    #[tokio::test]
    async fn the_req_carries_kinds_tags_and_a_since_bound() {
        let (out, mut rx) = outbox();
        let tags: BTreeSet<String> = ["aa".to_string(), "bb".to_string()].into();
        assert_eq!(send_reqs(&out, &tags, since_for(None), 0).unwrap(), 1);

        let frames = drain(&mut rx);
        let sent: Value = serde_json::from_str(&frames[0]).unwrap();
        assert_eq!(sent[0], "REQ");
        assert_eq!(sent[1], "push-g0-0");
        let filter = &sent[2];
        assert_eq!(filter["kinds"], serde_json::json!([34113, 24113]));
        assert_eq!(filter["#t"], serde_json::json!(["aa", "bb"]));
        // `since` exists and is recent: the watcher must never turn a
        // reconnect's backlog replay into a push storm.
        let since = filter["since"].as_u64().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(now - since >= 55 && now - since <= 120, "since={since} now={now}");
    }

    /// More tags than one filter may carry are chunked across several
    /// REQs with distinct ids, each within the chunk bound, together
    /// covering the whole set — and a refresh CLOSEs every one.
    #[tokio::test]
    async fn a_large_tag_set_is_chunked_across_subscriptions() {
        let (out, mut rx) = outbox();
        let tags: BTreeSet<String> = (0..45).map(|i| format!("tag{i:02}")).collect();
        let opened = send_reqs(&out, &tags, since_for(None), 0).unwrap();
        assert_eq!(opened, 3);
        let frames = drain(&mut rx);
        assert_eq!(frames.len(), 3);

        let mut covered: BTreeSet<String> = BTreeSet::new();
        for (index, raw) in frames.iter().enumerate() {
            let sent: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(sent[0], "REQ");
            assert_eq!(sent[1], format!("push-g0-{index}").as_str());
            let chunk = sent[2]["#t"].as_array().unwrap();
            assert!(chunk.len() <= REQ_TAG_CHUNK, "chunk {index} has {}", chunk.len());
            for tag in chunk {
                covered.insert(tag.as_str().unwrap().to_string());
            }
        }
        assert_eq!(covered, tags, "the chunks together must cover every tag");

        // The refresh path CLOSEs everything the generation opened.
        let (close_out, mut close_rx) = outbox();
        close_subscriptions(&close_out, 0, opened).unwrap();
        let closed: Vec<Value> =
            drain(&mut close_rx).iter().map(|raw| serde_json::from_str(raw).unwrap()).collect();
        assert_eq!(closed.len(), 3);
        for (index, frame) in closed.iter().enumerate() {
            assert_eq!(frame[0], "CLOSE");
            assert_eq!(frame[1], format!("push-g0-{index}").as_str());
        }
    }

    /// The mode boundary: the largest union ten chunked REQs can carry
    /// stays chunked; one tag more goes firehose.
    #[test]
    fn the_subscription_mode_switches_at_the_chunk_capacity() {
        assert_eq!(subscription_mode(1), SubscriptionMode::Chunked);
        assert_eq!(
            subscription_mode(SUBS_PER_CONNECTION * REQ_TAG_CHUNK),
            SubscriptionMode::Chunked
        );
        assert_eq!(
            subscription_mode(SUBS_PER_CONNECTION * REQ_TAG_CHUNK + 1),
            SubscriptionMode::Firehose
        );
    }

    /// A tag union too large for the per-connection subscription cap
    /// becomes exactly ONE kinds-only subscription: no `#t` filter at
    /// all (the watched set is applied locally in handle_event), and
    /// so no disclosure of the registered-tag list to the relay.
    #[tokio::test]
    async fn a_huge_tag_set_becomes_one_firehose_subscription() {
        let (out, mut rx) = outbox();
        let tags: BTreeSet<String> =
            (0..SUBS_PER_CONNECTION * REQ_TAG_CHUNK + 1).map(|i| format!("tag{i:03}")).collect();
        let opened = send_reqs(&out, &tags, since_for(None), 2).unwrap();
        assert_eq!(opened, 1, "a firehose session holds a single subscription");
        let frames = drain(&mut rx);
        assert_eq!(frames.len(), 1);
        let sent: Value = serde_json::from_str(&frames[0]).unwrap();
        assert_eq!(sent[0], "REQ");
        assert_eq!(sent[1], "push-g2-0");
        let filter = &sent[2];
        assert_eq!(filter["kinds"], serde_json::json!([34113, 24113]));
        assert!(filter.get("#t").is_none(), "a firehose REQ must not name the tags");
        assert!(filter["since"].is_u64());
    }

    /// The subscription-id check: prefix, GENERATION, and an index
    /// inside the open count. A stale generation's ids — EOSE arriving
    /// late for subscriptions a refresh already closed — and invented
    /// ids are nobody's.
    #[test]
    fn only_the_current_generations_ids_are_ours() {
        assert_eq!(our_subscription("push-g0-0", 0, 1), Some(0));
        assert_eq!(our_subscription("push-g3-2", 3, 3), Some(2));
        assert_eq!(our_subscription("push-g0-1", 0, 1), None, "index outside the open count");
        assert_eq!(our_subscription("push-g0-0", 1, 1), None, "stale generation");
        assert_eq!(our_subscription("push-g2-0", 1, 1), None, "future generation");
        assert_eq!(our_subscription("push-g0", 0, 2), None);
        assert_eq!(our_subscription("push-g-0", 0, 2), None);
        assert_eq!(our_subscription("push-gx-0", 0, 2), None);
        assert_eq!(our_subscription("push-0", 0, 2), None, "the pre-generation id shape");
        assert_eq!(our_subscription("other-0", 0, 2), None);
    }

    /// A stale generation's EOSE must not clear the NEW generation's
    /// confirmation expectation: the pending set is re-armed at
    /// refresh, and only current-generation ids may drain it.
    #[test]
    fn a_stale_generation_eose_does_not_confirm_the_new_one() {
        // Generation 1 just re-issued two REQs; generation 0's late
        // EOSE arrives.
        let mut eose_pending: HashSet<usize> = (0..2).collect();
        if let Some(index) = our_subscription("push-g0-0", 1, 2) {
            eose_pending.remove(&index);
        }
        assert_eq!(eose_pending.len(), 2, "the stale EOSE cleared nothing");
        // The current generation's confirmations drain it.
        for id in ["push-g1-0", "push-g1-1"] {
            if let Some(index) = our_subscription(id, 1, 2) {
                eose_pending.remove(&index);
            }
        }
        assert!(eose_pending.is_empty());
    }

    /// A sink whose peer stopped reading: poll_ready parks forever, and
    /// without the send timeout the writer would wedge there.
    struct WedgedSink;

    impl Sink<Message> for WedgedSink {
        type Error = Infallible;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }
        fn start_send(self: Pin<&mut Self>, _: Message) -> Result<(), Infallible> {
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A wedged socket send trips the send timeout instead of parking
    /// the caller forever — the seam every writer send goes through.
    #[tokio::test(start_paused = true)]
    async fn a_wedged_socket_send_trips_the_send_timeout() {
        let mut sink = WedgedSink;
        let started = tokio::time::Instant::now();
        assert!(send_timed(&mut sink, Message::Ping(Vec::new())).await.is_err());
        assert!(started.elapsed() >= Duration::from_secs(SEND_TIMEOUT_SECS));
    }

    /// The writer's failure signal: a wedged send makes the writer
    /// exit, which closes the outbox — every later enqueue fails, and
    /// the session (which also watches the writer's handle) breaks to
    /// the reconnect path.
    #[tokio::test(start_paused = true)]
    async fn a_wedged_writer_closes_the_outbox() {
        let (out, rx) = outbox();
        let writer = tokio::spawn(run_writer(WedgedSink, rx));
        assert!(enqueue_out(&out, Message::Ping(Vec::new())).is_ok());
        // The send wedges; past the send timeout the writer exits.
        writer.await.unwrap();
        assert!(
            enqueue_out(&out, Message::Ping(Vec::new())).is_err(),
            "the dead writer's outbox must refuse further frames"
        );
    }

    /// Arms never await the socket: enqueueing onto a full outbox (a
    /// writer wedged deeper than its timeout) fails immediately instead
    /// of parking the caller — the read-timeout arm keeps its turn.
    #[test]
    fn enqueueing_onto_a_full_outbox_fails_immediately_instead_of_parking() {
        let (out, _rx) = mpsc::channel::<Message>(1);
        assert!(enqueue_out(&out, Message::Ping(Vec::new())).is_ok());
        assert!(enqueue_out(&out, Message::Ping(Vec::new())).is_err());
    }

    /// The EOSE-expectation decision: a generation with unconfirmed
    /// subscriptions past the read timeout means the relay is not
    /// serving us; a confirmed generation may idle indefinitely.
    #[test]
    fn an_unconfirmed_generation_is_overdue_only_past_the_window() {
        let sent = Instant::now();
        let window = Duration::from_secs(READ_TIMEOUT_SECS);
        let pending: HashSet<usize> = [0].into();
        let empty: HashSet<usize> = HashSet::new();
        assert!(!eose_overdue(&pending, sent, sent + window - Duration::from_secs(1)));
        assert!(eose_overdue(&pending, sent, sent + window));
        // Confirmed: never overdue, however long the idle.
        assert!(!eose_overdue(&empty, sent, sent + window * 100));
    }

    /// A reconnect's `since` reaches back to when coverage was lost —
    /// the backoff must never outrun the replay window — but no
    /// farther back than the lookback cap.
    #[test]
    fn since_covers_the_disconnect_gap_up_to_the_cap() {
        // One injected clock reading: two live unix_now() calls could
        // straddle a second boundary and put the arithmetic off by one.
        let now = unix_now();
        // Live path: one minute back.
        assert_eq!(since_for_at(None, now), now - 60);
        // Short gap: reach back to the disconnect.
        assert_eq!(since_for_at(Some(now - 300), now), now - 300);
        // A gap longer than the cap is truncated, not replayed.
        assert_eq!(since_for_at(Some(now - 100_000), now), now - MAX_LOOKBACK_SECS);
    }

    fn event(id: &str, tags: &[&str]) -> String {
        let tag_arrays: Vec<Value> =
            tags.iter().map(|t| serde_json::json!(["t", t])).collect();
        serde_json::json!(["EVENT", "push-g0-0", {
            "id": id,
            "kind": 34113,
            "tags": tag_arrays,
            "content": "irrelevant"
        }])
        .to_string()
    }

    const RELAY: &str = "wss://relay.example.com";

    #[tokio::test]
    async fn only_watched_tags_dispatch_and_only_once_per_event() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();

        // A tag outside the filter set must not wake anyone — a relay
        // answering outside its filter doesn't get to use another
        // relay's tags.
        handle_event(&event("e1", &["zz", "aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(rx.recv().await.unwrap(), ("aa".to_string(), RELAY.to_string(), "e1".to_string()));
        assert!(rx.try_recv().is_err());

        // The same event id again (a replay on this connection) is a
        // no-op.
        handle_event(&event("e1", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert!(rx.try_recv().is_err());

        // A fresh event dispatches again.
        handle_event(&event("e2", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(rx.recv().await.unwrap(), ("aa".to_string(), RELAY.to_string(), "e2".to_string()));
    }

    /// The local tag filter is what a FIREHOSE session rests on: its
    /// kinds-only REQ named no tags, so an unwatched tag arriving in
    /// the stream must dispatch nothing, and a watched one must — the
    /// same handle_event check chunked mode uses against out-of-filter
    /// answers.
    #[tokio::test]
    async fn a_firehose_stream_dispatches_only_locally_watched_tags() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> =
            (0..SUBS_PER_CONNECTION * REQ_TAG_CHUNK + 1).map(|i| format!("tag{i:03}")).collect();
        assert_eq!(subscription_mode(watched.len()), SubscriptionMode::Firehose);

        // An inbox-kind event on an unwatched tag: local filtering
        // drops it (liveness credit only).
        assert_eq!(
            handle_event(&event("f1", &["unwatched"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
            FrameCredit::Event
        );
        assert!(rx.try_recv().is_err(), "an unwatched tag must not dispatch in firehose mode");

        // A watched tag dispatches exactly as in chunked mode.
        handle_event(&event("f2", &["tag007"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(
            rx.recv().await.unwrap(),
            ("tag007".to_string(), RELAY.to_string(), "f2".to_string())
        );
    }

    /// An unmatched event must not consume a dedupe slot: a relay
    /// streaming harvested event ids with foreign tags cannot inoculate
    /// this watcher against the real events carrying those ids.
    #[tokio::test]
    async fn an_unmatched_event_does_not_consume_a_seen_slot() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();

        // Same id, no matching tag: ignored AND unremembered.
        handle_event(&event("e1", &["zz"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert!(rx.try_recv().is_err());

        // The real event with that id still dispatches.
        handle_event(&event("e1", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(rx.recv().await.unwrap(), ("aa".to_string(), RELAY.to_string(), "e1".to_string()));
    }

    #[tokio::test]
    async fn non_event_messages_are_ignored() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();
        for junk in [
            r#"["EOSE","push-g0-0"]"#,
            r#"["NOTICE","hello"]"#,
            r#"{"not":"an array"}"#,
            "not json",
            r#"["EVENT","push-g0-0"]"#,
            // Wrong subscription id: not this watcher's stream.
            r#"["EVENT","other",{"id":"e9","tags":[["t","aa"]]}]"#,
        ] {
            handle_event(junk, RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        }
        assert!(rx.try_recv().is_err());
    }

    /// Liveness credit goes only to frames that prove the relay is
    /// serving us. NOTICE spam, off-kind EVENTs, and every other
    /// well-formed non-answer earn nothing — a relay must not satisfy
    /// the read timeout forever on garbage; inbox-kind EVENTs on our
    /// subscriptions and EOSE confirmations earn credit whether or not
    /// a tag matches (in firehose mode most honest frames won't).
    #[tokio::test]
    async fn liveness_credit_is_earned_only_by_meaningful_frames() {
        let (tx, _rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();

        // Earns credit: a matched EVENT, an unmatched-but-parsed EVENT
        // on our subscription, and EOSE confirming our subscription.
        assert_eq!(
            handle_event(&event("e1", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
            FrameCredit::Event
        );
        assert_eq!(
            handle_event(&event("e2", &["zz"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
            FrameCredit::Event
        );
        assert_eq!(
            handle_event(r#"["EOSE","push-g0-0"]"#, RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
            FrameCredit::Eose(0)
        );

        // Earns nothing: NOTICE, OK, junk, foreign or stale ids,
        // malformed EVENT frames.
        for none in [
            r#"["NOTICE","server is angry"]"#,
            r#"["OK","e1",true,""]"#,
            r#"["AUTH","challenge"]"#,
            "not json",
            r#"{"not":"an array"}"#,
            "[]",
            r#"["EOSE","push-g0-1"]"#,
            r#"["EOSE","push-g1-0"]"#,
            r#"["EOSE","push-0"]"#,
            r#"["EOSE","other"]"#,
            r#"["EVENT","other",{"id":"e9","kind":34113,"tags":[["t","aa"]]}]"#,
            r#"["EVENT","push-g1-0",{"id":"e9","kind":34113,"tags":[["t","aa"]]}]"#,
            r#"["EVENT","push-g0-0"]"#,
            r#"["EVENT","push-g0-0",{"kind":34113,"tags":[["t","aa"]]}]"#,
            // Off-kind EVENTs on our subscription: every REQ is
            // kinds-filtered, so these prove nothing — post-EOSE a
            // relay must not hold the socket open forever on them.
            r#"["EVENT","push-g0-0",{"id":"k1","kind":1,"tags":[["t","aa"]]}]"#,
            r#"["EVENT","push-g0-0",{"id":"k2","tags":[["t","aa"]]}]"#,
        ] {
            assert_eq!(
                handle_event(none, RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
                FrameCredit::None,
                "{none}"
            );
        }
    }

    /// The REQ filter asks for the inbox kinds, but the filter is a
    /// request, not a guarantee: an event of any other kind must not
    /// dispatch, however well its tags match — and earns no liveness
    /// credit either, since a kinds-filtered REQ honestly served never
    /// yields one.
    #[tokio::test]
    async fn a_wrong_kind_event_does_not_dispatch() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();
        for wrong in [
            r#"["EVENT","push-g0-0",{"id":"w1","kind":1,"tags":[["t","aa"]]}]"#,
            r#"["EVENT","push-g0-0",{"id":"w2","kind":30023,"tags":[["t","aa"]]}]"#,
            r#"["EVENT","push-g0-0",{"id":"w3","tags":[["t","aa"]]}]"#, // no kind at all
        ] {
            assert_eq!(
                handle_event(wrong, RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops),
                FrameCredit::None,
                "{wrong}"
            );
        }
        assert!(rx.try_recv().is_err());
        // The same tag on a real inbox kind still dispatches — and the
        // wrong-kind events above consumed no dedupe slot.
        handle_event(&event("w1", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(rx.recv().await.unwrap(), ("aa".to_string(), RELAY.to_string(), "w1".to_string()));
    }

    /// A full dispatch channel drops the wake (counted) instead of
    /// parking the read loop — and the dropped event is NOT marked
    /// seen, so a relay replay can retry it.
    #[test]
    fn a_full_dispatch_channel_drops_and_counts_instead_of_blocking() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string()].into();
        handle_event(&event("e1", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(drops, 0);
        // The channel (capacity 1) is now full: the next matched event
        // returns immediately, counting a drop — and stays
        // unremembered, so the relay's replay is its retry.
        handle_event(&event("e2", &["aa"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(drops, 1);
        assert!(seen.contains("e1"));
        assert!(!seen.contains("e2"), "a dropped wake must not be permanently deduped");
        assert_eq!(rx.try_recv().unwrap(), ("aa".to_string(), RELAY.to_string(), "e1".to_string()));
        assert!(rx.try_recv().is_err());
    }

    /// The drop-and-replay composition, on a multi-tag event: one tag's
    /// wake fits the channel, the second is dropped — the event stays
    /// out of the seen-LRU, the replay dispatches BOTH tags (the one
    /// that already sent is suppressed downstream by the dispatcher's
    /// (event, device, tag) guard), and only then is the event
    /// remembered.
    #[test]
    fn a_partially_dropped_event_is_retried_whole_by_a_replay() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut seen = SeenEvents::default();
        let mut drops: u64 = 0;
        let watched: BTreeSet<String> = ["aa".to_string(), "bb".to_string()].into();

        // Both tags match; capacity 1 takes "aa" and drops "bb".
        handle_event(&event("e1", &["aa", "bb"]), RELAY, &watched, 0, 1, &tx, &mut seen, &mut drops);
        assert_eq!(drops, 1);
        assert_eq!(rx.try_recv().unwrap(), ("aa".to_string(), RELAY.to_string(), "e1".to_string()));
        assert!(!seen.contains("e1"), "a partially dropped event stays retryable");

        // The relay replays the event with room in the channel: both
        // tags dispatch (aa's duplicate is the dispatcher guard's
        // problem, and its key is tag-scoped exactly so bb still
        // wakes), and the event is now remembered.
        let (tx_roomy, mut rx_roomy) = mpsc::channel(4);
        handle_event(&event("e1", &["aa", "bb"]), RELAY, &watched, 0, 1, &tx_roomy, &mut seen, &mut drops);
        assert_eq!(drops, 1, "no further drops");
        assert_eq!(rx_roomy.try_recv().unwrap(), ("aa".to_string(), RELAY.to_string(), "e1".to_string()));
        assert_eq!(rx_roomy.try_recv().unwrap(), ("bb".to_string(), RELAY.to_string(), "e1".to_string()));
        assert!(seen.contains("e1"));
        // And a further replay is now a no-op.
        handle_event(&event("e1", &["aa", "bb"]), RELAY, &watched, 0, 1, &tx_roomy, &mut seen, &mut drops);
        assert!(rx_roomy.try_recv().is_err());
        assert!(rx.try_recv().is_err());
    }

    /// The backoff resets only after a session that survived: a relay
    /// accepting the handshake and immediately closing keeps
    /// escalating instead of earning a ~1 dial/sec loop.
    #[test]
    fn backoff_resets_only_after_a_surviving_session() {
        assert_eq!(backoff_after_session(64, Duration::from_secs(0)), 64);
        assert_eq!(
            backoff_after_session(64, Duration::from_secs(BACKOFF_RESET_AFTER_SECS - 1)),
            64
        );
        assert_eq!(
            backoff_after_session(64, Duration::from_secs(BACKOFF_RESET_AFTER_SECS)),
            1
        );
        assert_eq!(backoff_after_session(1, Duration::from_secs(3600)), 1);
    }

    /// A relay task that died (panicked) must not keep wearing a
    /// live-looking handle: reconcile reaps the finished handle and
    /// respawns a watcher for the still-desired relay. The pool owner
    /// runs this reconcile on the health tick as well as on
    /// registration changes, so the reap needs no registration to ever
    /// change.
    #[tokio::test]
    async fn reconcile_respawns_a_finished_relay_task() {
        let state = crate::testutil::make_state(crate::testutil::test_config());
        let (tx, _rx) = mpsc::channel(16);
        let mut handles: HashMap<String, RelayHandle> = HashMap::new();
        let url = state.config.default_relay.clone();
        let (filters, _stale_rx) = watch::channel(BTreeSet::new());
        let dead = tokio::spawn(async {});
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(dead.is_finished());
        handles.insert(url.clone(), RelayHandle { filters, task: dead });

        reconcile(&state, &tx, &mut handles);
        let handle = handles.get(&url).expect("the default relay stays desired");
        // The dead handle was dropped and a fresh task spawned in its
        // place (it parks on the empty filter set, holding no socket).
        assert!(!handle.task.is_finished(), "a fresh task must replace the dead one");
    }

    #[test]
    fn the_event_id_lru_is_bounded() {
        let mut seen = SeenEvents::default();
        for i in 0..5100 {
            assert!(seen.insert(&format!("e{i}")));
        }
        // Sized against the 600s reconnect lookback, so a replayed gap
        // cannot evict its own ids mid-replay.
        assert_eq!(seen.set.len(), 5000);
        // The oldest ids fell out and are treated as fresh again —
        // bounded memory beats perfect dedup for a wake signal.
        assert!(seen.insert("e0"));
    }
}
