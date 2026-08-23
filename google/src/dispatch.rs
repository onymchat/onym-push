//! The jitter/collapse dispatcher: the stage between "a relay saw an
//! event for this tag" and "Google was asked to wake a device".
//!
//! Two properties are enforced here, and they are the privacy design,
//! not an optimization:
//!
//! - **Collapse**: at most one pending push per (device, tag), with a
//!   floor of `PUSH_MIN_INTERVAL_SECS` between send attempts. Honest
//!   about what that buys: the floor bounds how finely per-conversation
//!   activity resolves at normal cadence — bursts inside the floor are
//!   one push. It does NOT hide the timing of messages spaced wider
//!   than the floor; each of those is its own (jittered) push. That is
//!   why the default floor is 30s rather than a token few seconds.
//! - **Jitter**: each push fires after an independent uniform random
//!   delay up to `PUSH_JITTER_MAX_SECS`. Two members of one group are
//!   woken up to twice that apart, which is what blurs co-membership
//!   inference from fan-out timing.
//!
//! Dispatch is scoped to the (tag, relay) an event arrived on: a relay
//! may only wake devices that registered it for the tag, never devices
//! subscribed to the same tag on other relays. The collapse key stays
//! (device, tag), so an event mirrored across a device's relays is
//! still a single push — and the (event, device, tag) guard
//! (`RecentWakes`) extends that across time: a copy of the same event
//! arriving via a different relay AFTER the push fired (reconnect
//! replay reaches back up to ten minutes) re-wakes nobody for the tag
//! already served.
//!
//! Structure of the loop: three `select!` arms that never block each
//! other. Matched events drain continuously; an expired queue entry
//! spawns its send into a `JoinSet` gated by a semaphore whose permit
//! is acquired INSIDE the spawned task; completions come back through
//! `join_next` and do all Store bookkeeping on the main task. A
//! (device, tag) key stays in `pending` from enqueue until its send
//! COMPLETES — releasing it at expiry would let an event arriving
//! during the up-to-15s send window fire a second push inside the
//! min-interval floor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::time::DelayQueue;

use crate::api::AppState;
use crate::crypto;
use crate::fcm::{FcmClient, PushResult};

/// FCM sends in flight at once. One slow request must not serialize
/// the whole dispatcher behind its timeout.
const MAX_IN_FLIGHT: usize = 16;

/// See `util::blocking` — every store touch on the dispatcher's async
/// loop routes through it so rusqlite cannot stall the select's other
/// arms.
use crate::util::blocking;

/// How long an (event_id, device_id, tag) wake record is retained. The
/// watcher's reconnect lookback (`MAX_LOOKBACK_SECS`, 600s) is the
/// horizon inside which another relay can replay an already-dispatched
/// event; 900s is that horizon plus margin, so within the entire
/// window a cross-relay duplicate can occur, the record is still held.
const WAKE_GUARD_TTL: Duration = Duration::from_secs(900);

/// Memory backstop on the guard: a flood of distinct events across a
/// large device pool must not grow the set without bound. At ~120
/// bytes a record (the key grew a 16-char tag when the guard went
/// tag-scoped) this caps the guard around 12 MB; evicting the oldest
/// record early merely degrades that record to the min-interval floor.
const WAKE_GUARD_MAX: usize = 100_000;

/// Time-bounded set of (event_id, device_id, tag) triples already
/// enqueued for a wake — the cross-relay duplicate guard.
///
/// Why this granularity and not a shared event-id LRU across relay
/// tasks: dispatch is (tag, relay)-scoped, and a shared per-event LRU
/// would let relay A's copy of a mirrored event suppress the wake owed
/// to a device subscribed ONLY via relay B (a review-round correctness
/// fix keeps the watcher LRUs per relay task for exactly that reason).
/// And why the TAG is in the key: one event can match two of a
/// device's tags, and each (device, tag) pair owns its own collapse
/// key and its own push — an (event, device) key would let the first
/// tag's enqueue swallow the second tag's wake outright. Keying by
/// (event, device, tag) suppresses only what is genuinely a duplicate:
/// this device was already enqueued for this exact event AND tag,
/// whichever relay carried it — the mirrored-relay same-tag case the
/// guard exists for.
///
/// Records are made at ENQUEUE time, not at send time: the pending
/// (device, tag) collapse already absorbs multiples that arrive before
/// the push fires; what it cannot stop is a RE-enqueue after the push
/// fired, when another relay replays the same event more than the
/// min-interval floor later (reconnect lookback reaches back up to 10
/// minutes). With TTL ≥ that lookback horizon, a cross-relay duplicate
/// is structurally impossible within the whole window it can occur.
/// TTL expiry or cap eviction degrades gracefully: any residual
/// duplicate is still bounded by the min-interval floor.
#[derive(Default)]
struct RecentWakes {
    /// Insertion-ordered records with their enqueue instants
    /// (tokio::time::Instant, so paused-time tests exercise the TTL);
    /// expired entries are pruned from the front on each touch.
    order: VecDeque<(tokio::time::Instant, (String, String, String))>,
    set: HashSet<(String, String, String)>,
}

impl RecentWakes {
    /// True if this (event, device, tag) triple is fresh — recorded
    /// now, wake it. False if the triple is already held: the device
    /// was already enqueued for this event and tag via some relay;
    /// skip it.
    fn check_and_record(&mut self, event_id: &str, device_id: &str, tag: &str) -> bool {
        let now = tokio::time::Instant::now();
        // Prune expired records from the front (insertion order is
        // time order), then enforce the hard cap.
        while let Some((at, _)) = self.order.front() {
            if now.duration_since(*at) >= WAKE_GUARD_TTL || self.order.len() >= WAKE_GUARD_MAX {
                let (_, key) = self.order.pop_front().expect("front exists");
                self.set.remove(&key);
            } else {
                break;
            }
        }
        let key = (event_id.to_string(), device_id.to_string(), tag.to_string());
        if self.set.contains(&key) {
            return false;
        }
        self.set.insert(key.clone());
        self.order.push_back((now, key));
        true
    }
}

/// A queued wake: which device, for which tag, seen on which relay,
/// and whether this is already the one permitted retry.
struct PendingPush {
    device_id: String,
    tag: String,
    relay_url: String,
    is_retry: bool,
}

/// The one effect the dispatcher has on the world, as a seam: the
/// production sink is the FCM client, tests record instead of sending.
/// `fcm_token` is the registration token STRING — FCM addresses
/// devices by the token string itself, unlike APNs' hex-encoded bytes,
/// so the stored token bytes are decoded back to UTF-8 at fire time.
pub trait WakeSink: Send + Sync + 'static {
    fn send_wake(
        &self,
        fcm_token: &str,
        collapse_id: &str,
    ) -> impl std::future::Future<Output = PushResult> + Send;
}

impl WakeSink for FcmClient {
    async fn send_wake(&self, fcm_token: &str, collapse_id: &str) -> PushResult {
        FcmClient::send_wake(self, fcm_token, collapse_id).await
    }
}

/// What a completed send task reports back to the main loop, which
/// owns all Store bookkeeping.
struct Completed {
    push: PendingPush,
    result: PushResult,
}

pub struct Dispatcher<S: WakeSink> {
    state: Arc<AppState>,
    fcm: Option<Arc<S>>,
    /// The storage key, HKDF-extracted once at construction; collapse
    /// ids are per-(device, tag) expansions of it. The raw AEAD key is
    /// never reused directly across primitives.
    collapse_kdf: Hkdf<Sha256>,
}

impl<S: WakeSink> Dispatcher<S> {
    pub fn new(state: Arc<AppState>, fcm: Option<S>) -> Self {
        let collapse_kdf = Hkdf::<Sha256>::new(Some(b"onym-push"), &state.storage_key);
        Self { state, fcm: fcm.map(Arc::new), collapse_kdf }
    }

    /// Consume matched (tag, relay, event id) triples from the watcher
    /// and turn them into delayed, collapsed pushes. Runs for the life
    /// of the process.
    pub async fn run(self, mut matched: tokio::sync::mpsc::Receiver<(String, String, String)>) {
        let this = Arc::new(self);
        let mut queue: DelayQueue<PendingPush> = DelayQueue::new();
        let mut pending: HashSet<(String, String)> = HashSet::new();
        let mut recent_wakes = RecentWakes::default();
        let mut in_flight: JoinSet<Completed> = JoinSet::new();
        // Maps a spawned task back to its pending key, so even a task
        // that panics (JoinError carries no payload) cannot leak its
        // key into `pending` and permanently mute the (device, tag).
        let mut task_keys: HashMap<tokio::task::Id, (String, String)> = HashMap::new();
        let semaphore = Arc::new(Semaphore::new(MAX_IN_FLIGHT));

        loop {
            tokio::select! {
                item = matched.recv() => {
                    let Some((tag, relay_url, event_id)) = item else { return };
                    this.enqueue(
                        &tag,
                        &relay_url,
                        &event_id,
                        &mut queue,
                        &mut pending,
                        &mut recent_wakes,
                    );
                }
                Some(expired) = futures_util::StreamExt::next(&mut queue),
                    if !pending.is_empty() =>
                {
                    // The key stays in `pending` until the send task
                    // completes (see the module doc); only a push with
                    // nothing to send releases it here.
                    let push = expired.into_inner();
                    match this.prepare(&push) {
                        None => {
                            pending.remove(&(push.device_id.clone(), push.tag.clone()));
                        }
                        Some((fcm, token, collapse_id)) => {
                            let key = (push.device_id.clone(), push.tag.clone());
                            let semaphore = Arc::clone(&semaphore);
                            let handle = in_flight.spawn(async move {
                                // The permit is acquired inside the
                                // task: at the concurrency cap the
                                // TASK waits, never this loop.
                                let _permit = semaphore
                                    .acquire_owned()
                                    .await
                                    .expect("dispatcher semaphore is never closed");
                                let result = fcm.send_wake(&token, &collapse_id).await;
                                Completed { push, result }
                            });
                            task_keys.insert(handle.id(), key);
                        }
                    }
                }
                Some(done) = in_flight.join_next_with_id(), if !in_flight.is_empty() => {
                    match done {
                        Ok((id, completed)) => {
                            if let Some(key) = task_keys.remove(&id) {
                                pending.remove(&key);
                            }
                            this.settle(completed, &mut queue, &mut pending);
                        }
                        Err(e) => {
                            if let Some(key) = task_keys.remove(&e.id()) {
                                pending.remove(&key);
                            }
                            tracing::warn!(error = %e, "push send task failed");
                        }
                    }
                }
            }
        }
    }

    /// Store bookkeeping for a completed send, on the main task. A
    /// transient refusal earns one retry, routed through the SAME
    /// floor-and-jitter scheduling as a fresh event — a flat retry
    /// delay would re-synchronize devices onto one tick and undo the
    /// jitter.
    fn settle(
        &self,
        completed: Completed,
        queue: &mut DelayQueue<PendingPush>,
        pending: &mut HashSet<(String, String)>,
    ) {
        let push = completed.push;
        // Every outcome that reached the provider stamps the attempt
        // time — set_last_pushed records the last ATTEMPT, not the
        // last success. A token FCM refuses without naming it dead
        // (a plain 400 INVALID_ARGUMENT, say) must not sit at floor
        // zero forever and earn one outbound request per relay event;
        // the floor meters
        // attempts. Gone skips the stamp only because the registration
        // is deleted just below.
        if !matches!(completed.result, PushResult::Gone) {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            if let Err(e) =
                blocking(|| self.state.store.set_last_pushed(&push.device_id, &push.tag, now))
            {
                tracing::warn!(error = %e, "push bookkeeping failed");
            }
        }
        match completed.result {
            PushResult::Success => {}
            PushResult::Gone => {
                // The token is dead at Google; the registration is dead
                // weight here. Delete and let the pool shrink.
                match blocking(|| self.state.store.delete_device(&push.device_id)) {
                    Ok(true) => self.state.registrations_changed.notify_waiters(),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "gone-device delete failed"),
                }
            }
            PushResult::Retry(e, retry_after) if !push.is_retry => {
                tracing::warn!(error = %e, "push deferred for one retry");
                self.enqueue_device(
                    push.device_id,
                    push.tag,
                    push.relay_url,
                    true,
                    retry_after,
                    queue,
                    pending,
                );
            }
            PushResult::Retry(e, _) => {
                tracing::warn!(error = %e, "push failed on its retry");
            }
            PushResult::Error(e) => {
                tracing::warn!(error = %e, "push failed");
            }
        }
    }

    fn enqueue(
        &self,
        tag: &str,
        relay_url: &str,
        event_id: &str,
        queue: &mut DelayQueue<PendingPush>,
        pending: &mut HashSet<(String, String)>,
        recent_wakes: &mut RecentWakes,
    ) {
        // No push sink configured: nothing downstream could ever send,
        // so spend nothing here — no store query, no guard record, no
        // pending key, no queue entry. The one warn at boot already
        // said the service is watch-only; per-event logging would
        // repeat it forever.
        if self.fcm.is_none() {
            return;
        }
        let devices = match blocking(|| self.state.store.devices_for_tag_on_relay(tag, relay_url))
        {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "device lookup failed");
                return;
            }
        };
        for (device_id, _) in devices {
            // The cross-relay guard: a device already enqueued for
            // this exact (event, tag) — via ANY relay — is not
            // enqueued again. See RecentWakes for why the key is
            // (event, device, tag) and why recording happens here, at
            // the enqueue decision point.
            if !recent_wakes.check_and_record(event_id, &device_id, tag) {
                continue;
            }
            self.enqueue_device(
                device_id,
                tag.to_string(),
                relay_url.to_string(),
                false,
                None,
                queue,
                pending,
            );
        }
    }

    /// Schedule one (device, tag) wake: min-interval floor from the
    /// store, plus a fresh uniform jitter — and, for a retry, no
    /// earlier than the provider's Retry-After. The single scheduling
    /// path for fresh events and retries alike.
    #[allow(clippy::too_many_arguments)]
    fn enqueue_device(
        &self,
        device_id: String,
        tag: String,
        relay_url: String,
        is_retry: bool,
        retry_after: Option<Duration>,
        queue: &mut DelayQueue<PendingPush>,
        pending: &mut HashSet<(String, String)>,
    ) {
        let key = (device_id.clone(), tag.clone());
        // Already queued or in flight: that push covers this event too.
        if pending.contains(&key) {
            return;
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // A failed floor read must fail toward silence, like everything
        // else here: treating it as floor zero would grant per-message
        // resolution exactly when the store is unhappy. Assuming a
        // just-stamped attempt costs at most one delayed wake.
        let mut last = match blocking(|| self.state.store.last_pushed_at(&device_id, &tag)) {
            Ok(last) => last,
            Err(e) => {
                tracing::warn!(error = %e, "push floor read failed; assuming a fresh attempt");
                now
            }
        };
        if is_retry {
            // settle() stamped the failed attempt already; this max is
            // belt-and-braces against that write having failed — a
            // refusal must never buy a device a faster second knock.
            last = last.max(now);
        }
        let floor = (last + self.state.config.min_interval_secs as i64 - now).max(0) as u64;
        let jitter = rand::thread_rng().gen_range(0..=self.state.config.jitter_max_secs);
        pending.insert(key);
        queue.insert(
            PendingPush { device_id, tag, relay_url, is_retry },
            retry_delay(Duration::from_secs(floor + jitter), retry_after),
        );
    }

    /// Everything a send needs, gathered on the main task so the
    /// spawned task touches no Store. Re-reads the registration at
    /// fire time, through the same (tag, relay)-scoped query that
    /// enqueued it: an unregister during the delay means no push, not
    /// a push to a deleted registration. `None` means nothing to send.
    fn prepare(&self, push: &PendingPush) -> Option<(Arc<S>, String, String)> {
        let fcm = self.fcm.as_ref()?;
        let devices = match blocking(|| {
            self.state.store.devices_for_tag_on_relay(&push.tag, &push.relay_url)
        }) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "device lookup failed");
                return None;
            }
        };
        let (_, encrypted_token) =
            devices.into_iter().find(|(id, _)| *id == push.device_id)?;
        let token = match crypto::decrypt_from_storage(&encrypted_token, &self.state.storage_key)
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "stored token undecryptable");
                return None;
            }
        };
        // FCM addresses devices by the token STRING; the registration
        // path already refused non-UTF-8 token bytes, so a failure
        // here means a corrupted row, not a client mistake.
        let token = match String::from_utf8(token) {
            Ok(t) => t,
            Err(_) => {
                tracing::warn!("stored token is not UTF-8");
                return None;
            }
        };
        Some((
            Arc::clone(fcm),
            token,
            self.collapse_id(&push.device_id, &push.tag, collapse_epoch(now_unix())),
        ))
    }

    /// Stable per-(device, tag) WITHIN one epoch, opaque to Google.
    /// HKDF-Expand as a PRF: the storage key was extracted once (salt
    /// "onym-push") at construction, and each (device, tag, epoch)
    /// gets its own expansion under a domain-separating info — the raw
    /// AEAD key never doubles as a MAC key. device_id (64 hex chars)
    /// and tag (16 hex chars) are fixed-length and the epoch is a
    /// fixed 8 bytes, so the concatenation is injective.
    ///
    /// The epoch (a day counter) is mixed in because a permanently
    /// stable collapse key would hand Google a durable
    /// per-conversation identifier: every push for one (device, tag),
    /// forever, under one label. Rotating daily bounds that linkage to
    /// a day-sized window. The trade, taken deliberately: an
    /// undelivered push straddling an epoch boundary no longer
    /// collapses with the next day's — at most one extra notification
    /// per conversation per day. The epoch is a parameter so tests can
    /// pin it.
    fn collapse_id(&self, device_id: &str, tag: &str, epoch: u64) -> String {
        let mut info = Vec::with_capacity(19 + device_id.len() + tag.len());
        info.extend_from_slice(b"collapse-id");
        info.extend_from_slice(device_id.as_bytes());
        info.extend_from_slice(tag.as_bytes());
        info.extend_from_slice(&epoch.to_be_bytes());
        let mut out = [0u8; 32];
        self.collapse_kdf
            .expand(&info, &mut out)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        hex::encode(out)[..16].to_string()
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cap on how long a provider's Retry-After may defer the one retry:
/// past five minutes the wake is stale anyway (the push itself expires
/// at ten), and an hour-long header must not park a (device, tag) key.
const RETRY_AFTER_CAP: Duration = Duration::from_secs(300);

/// The delay for a scheduled push: the provider's Retry-After (capped)
/// may only LENGTHEN the normal floor-plus-jitter, never shorten it —
/// the floor is privacy, not politeness, and a small Retry-After must
/// not override it.
fn retry_delay(floor_and_jitter: Duration, retry_after: Option<Duration>) -> Duration {
    match retry_after {
        Some(after) => floor_and_jitter.max(after.min(RETRY_AFTER_CAP)),
        None => floor_and_jitter,
    }
}

/// The coarse epoch mixed into collapse-key derivation: a day counter.
fn collapse_epoch(unix_now: u64) -> u64 {
    unix_now / 86_400
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;
    use crate::testutil;

    const RELAY_A: &str = "wss://nostr.onym.app";
    const RELAY_B: &str = "wss://relay.example.com";

    /// The watcher-side of the dispatch channel: (tag, relay, event id).
    type WakeTx = tokio::sync::mpsc::Sender<(String, String, String)>;
    /// What setup_gated hands a test: state, the wake channel, the
    /// recorded wakes, and the gate holding sends in flight.
    type GatedSetup =
        (Arc<crate::api::AppState>, WakeTx, Arc<Mutex<Vec<Wake>>>, Arc<tokio::sync::Semaphore>);

    struct Wake {
        token: String,
        collapse_id: String,
        at: tokio::time::Instant,
    }

    /// Records wakes instead of sending them; answers from a script,
    /// then Success forever. An optional gate holds each send in
    /// flight (recorded, unanswered) until the test releases a permit
    /// — the seam for exercising the send window.
    struct RecordingSink {
        wakes: Arc<Mutex<Vec<Wake>>>,
        answers: Mutex<VecDeque<PushResult>>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl WakeSink for RecordingSink {
        async fn send_wake(&self, fcm_token: &str, collapse_id: &str) -> PushResult {
            self.wakes.lock().unwrap().push(Wake {
                token: fcm_token.to_string(),
                collapse_id: collapse_id.to_string(),
                at: tokio::time::Instant::now(),
            });
            if let Some(gate) = &self.gate {
                gate.acquire().await.expect("gate never closed").forget();
            }
            self.answers.lock().unwrap().pop_front().unwrap_or(PushResult::Success)
        }
    }

    fn setup(
        answers: Vec<PushResult>,
    ) -> (Arc<crate::api::AppState>, WakeTx, Arc<Mutex<Vec<Wake>>>) {
        let (state, tx, wakes, _) = setup_gated(answers, false);
        (state, tx, wakes)
    }

    fn setup_gated(answers: Vec<PushResult>, gated: bool) -> GatedSetup {
        let state = testutil::make_state(testutil::test_config());
        // The stored token is the UTF-8 bytes of the FCM token string.
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-1", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev1",
                &encrypted,
                &[("tag-a".to_string(), RELAY_A.to_string())],
                100,
            )
            .unwrap();
        let wakes = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let sink = RecordingSink {
            wakes: Arc::clone(&wakes),
            answers: Mutex::new(answers.into()),
            gate: gated.then(|| Arc::clone(&gate)),
        };
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(Dispatcher::new(Arc::clone(&state), Some(sink)).run(rx));
        (state, tx, wakes, gate)
    }

    /// Send a wake for a FRESH event: each call mints a unique event
    /// id, so these exercise collapse/floor/retry behavior without the
    /// (event, device) guard intervening.
    async fn send(tx: &WakeTx, tag: &str, relay: &str) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_EVENT: AtomicU64 = AtomicU64::new(0);
        let event_id = format!("evt-{}", NEXT_EVENT.fetch_add(1, Ordering::Relaxed));
        send_event(tx, tag, relay, &event_id).await;
    }

    /// Send a wake for a NAMED event — the seam for exercising the
    /// cross-relay (event, device) guard with the same id twice.
    async fn send_event(tx: &WakeTx, tag: &str, relay: &str, event_id: &str) {
        tx.send((tag.to_string(), relay.to_string(), event_id.to_string())).await.unwrap();
    }

    /// A burst of matched events while a push is pending collapses to
    /// one wake — per-message resolution never reaches Google.
    #[tokio::test(start_paused = true)]
    async fn a_burst_collapses_to_one_wake() {
        let (_state, tx, wakes) = setup(vec![]);
        for _ in 0..5 {
            send(&tx, "tag-a", RELAY_A).await;
        }
        // Past the maximum jitter (15s) plus slack.
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        // The wake carries the token STRING (decoded from the stored
        // bytes) and an opaque 16-char collapse id — nothing else.
        assert_eq!(recorded[0].token, "fcm-token-1");
        assert_eq!(recorded[0].collapse_id.len(), 16);
        assert!(recorded[0].collapse_id.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    /// After the pending push fires, a new event is a new wake — the
    /// collapse window is per pending push, not forever.
    #[tokio::test(start_paused = true)]
    async fn a_later_event_wakes_again() {
        let (_state, tx, wakes) = setup(vec![]);
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        send(&tx, "tag-a", RELAY_A).await;
        // Min interval (5s) + jitter (≤15s) + slack.
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        assert_eq!(wakes.lock().unwrap().len(), 2);
    }

    /// An event arriving while the previous send is still IN FLIGHT
    /// (fired from the queue but not yet answered) does not fire a
    /// second push inside the min-interval floor: the (device, tag)
    /// key is held pending until the send completes, and the next
    /// wake respects the floor measured from the completed send.
    #[tokio::test(start_paused = true)]
    async fn an_event_during_the_send_window_does_not_double_fire() {
        let (state, tx, wakes, gate) = setup_gated(vec![], true);
        send(&tx, "tag-a", RELAY_A).await;
        // Past max jitter: the send is now in flight, held by the gate.
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);

        // A second event lands mid-send. It must be absorbed by the
        // still-pending key, not queued as a fresh push.
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1, "no push may fire during the send window");

        // Release the gate; the send completes and stamps
        // last_pushed_at.
        let completed_at = tokio::time::Instant::now();
        gate.add_permits(1);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        // The next event's wake respects the floor from the completed
        // send.
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let min_interval = state.config.min_interval_secs;
        assert!(
            recorded[1].at.duration_since(completed_at)
                >= std::time::Duration::from_secs(min_interval),
            "the wake after a completed send must sit behind the floor"
        );
    }

    /// Dispatch is scoped to the relay the event arrived on: an event
    /// seen on relay A wakes nobody whose only subscription for the
    /// tag names relay B — a registered relay is not an oracle over
    /// other relays' devices.
    #[tokio::test(start_paused = true)]
    async fn an_event_on_one_relay_does_not_wake_another_relays_device() {
        let (state, tx, wakes) = setup(vec![]);
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-2", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev2",
                &encrypted,
                &[("tag-a".to_string(), RELAY_B.to_string())],
                100,
            )
            .unwrap();
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        {
            let recorded = wakes.lock().unwrap();
            // dev1 (subscribed via relay A) woke; dev2 (relay B only)
            // did not.
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].token, "fcm-token-1");
        }
        // The same event arriving via relay B wakes dev2.
        send(&tx, "tag-a", RELAY_B).await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[1].token, "fcm-token-2");
    }

    /// FCM's UNREGISTERED means the token is dead: the registration is
    /// deleted and no further wakes go to it.
    #[tokio::test(start_paused = true)]
    async fn gone_deletes_the_registration() {
        let (state, tx, wakes) = setup(vec![PushResult::Gone]);
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);
        assert!(state.store.devices_for_tag_on_relay("tag-a", RELAY_A).unwrap().is_empty());
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);
    }

    /// A transient FCM refusal (429/5xx/401/403) earns exactly one
    /// retry — a second refusal is final, never a loop — and the retry
    /// goes through the same floor-and-jitter scheduling as a fresh
    /// event: it lands no earlier than min_interval after the failed
    /// attempt, never on a flat synchronized tick.
    #[tokio::test(start_paused = true)]
    async fn a_transient_refusal_earns_exactly_one_jittered_retry() {
        let (state, tx, wakes) = setup(vec![
            PushResult::Retry("FCM 503".into(), None),
            PushResult::Retry("FCM 503 again".into(), None),
        ]);
        send(&tx, "tag-a", RELAY_A).await;
        // First attempt within jitter (≤15s). The retry may ALSO have
        // fired by now — with a small first jitter, floor (5s) + retry
        // jitter can land inside this window — so this checkpoint
        // asserts only that the first attempt happened; the exact
        // count and spacing are judged at the final checkpoint.
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert!(!wakes.lock().unwrap().is_empty());
        // …its one retry lands within floor (5s) + jitter (≤15s)…
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        {
            let recorded = wakes.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            let min_interval = state.config.min_interval_secs;
            assert!(
                recorded[1].at.duration_since(recorded[0].at)
                    >= std::time::Duration::from_secs(min_interval),
                "the retry must respect the floor measured from the failed attempt"
            );
        }
        // …and the second refusal earns nothing further.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        assert_eq!(wakes.lock().unwrap().len(), 2);
    }

    /// A FINAL failure (an FCM 400 for a bad-but-not-dead token, say)
    /// stamps the attempt time like a success would: the next event
    /// for that (device, tag) sits behind the floor instead of firing
    /// one outbound request per relay event forever.
    #[tokio::test(start_paused = true)]
    async fn a_failed_attempt_still_arms_the_floor() {
        let (state, tx, wakes) =
            setup(vec![PushResult::Error("FCM 400: INVALID_ARGUMENT".into())]);
        send(&tx, "tag-a", RELAY_A).await;
        // Past max jitter: the failing attempt has fired (and settled).
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);
        let failed_at = wakes.lock().unwrap()[0].at;

        // The next event must wait out the floor measured from the
        // FAILED attempt — an Error outcome is still an attempt.
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let min_interval = state.config.min_interval_secs;
        assert!(
            recorded[1].at.duration_since(failed_at)
                >= std::time::Duration::from_secs(min_interval),
            "the attempt after a failure must sit behind the floor"
        );
    }

    /// A Retry-After longer than the normal floor-plus-jitter defers
    /// the one retry to the server's ask; the cap and the
    /// floor-preserving direction live in the pure helper below.
    #[tokio::test(start_paused = true)]
    async fn retry_after_defers_the_retry_beyond_the_normal_schedule() {
        let (_state, tx, wakes) = setup(vec![PushResult::Retry(
            "FCM 429".into(),
            Some(std::time::Duration::from_secs(60)),
        )]);
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);
        let refused_at = wakes.lock().unwrap()[0].at;

        // Well past the normal floor (5s) + jitter (≤15s), still
        // inside the server's 60s ask: no retry yet.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1, "the retry must honor Retry-After");

        tokio::time::sleep(std::time::Duration::from_secs(40)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(
            recorded[1].at.duration_since(refused_at) >= std::time::Duration::from_secs(60),
            "the retry lands no earlier than the server asked"
        );
    }

    /// The scheduling decision: Retry-After may only lengthen the
    /// normal delay, never shorten it below the privacy floor, and an
    /// hour-long header is capped rather than obeyed.
    #[test]
    fn retry_after_lengthens_but_never_shortens_and_is_capped() {
        let normal = Duration::from_secs(12);
        assert_eq!(retry_delay(normal, None), normal);
        // Shorter than the schedule: the floor wins.
        assert_eq!(retry_delay(normal, Some(Duration::from_secs(1))), normal);
        // Longer: the server's ask wins.
        assert_eq!(
            retry_delay(normal, Some(Duration::from_secs(60))),
            Duration::from_secs(60)
        );
        // Absurd: capped at five minutes.
        assert_eq!(retry_delay(normal, Some(Duration::from_secs(3600))), RETRY_AFTER_CAP);
        // A capped ask still never undercuts a longer schedule.
        assert_eq!(
            retry_delay(Duration::from_secs(400), Some(Duration::from_secs(3600))),
            Duration::from_secs(400)
        );
    }


    /// The collapse key is stable within an epoch (collapse must work
    /// across a day of undelivered pushes) and rotates across epochs
    /// (Google must not get a permanent per-conversation label). Pinned
    /// epochs, so the test is deterministic.
    #[test]
    fn collapse_keys_are_stable_within_an_epoch_and_rotate_across() {
        let state = testutil::make_state(testutil::test_config());
        let dispatcher: Dispatcher<RecordingSink> = Dispatcher::new(state, None);
        let today = dispatcher.collapse_id("dev1", "tag-a", 20_000);
        assert_eq!(today, dispatcher.collapse_id("dev1", "tag-a", 20_000));
        assert_eq!(today.len(), 16);
        // A new epoch is a new label; so is a different conversation.
        assert_ne!(today, dispatcher.collapse_id("dev1", "tag-a", 20_001));
        assert_ne!(today, dispatcher.collapse_id("dev2", "tag-a", 20_000));
        assert_ne!(today, dispatcher.collapse_id("dev1", "tag-b", 20_000));
    }

    /// The epoch is a day counter: linkage across pushes is bounded to
    /// a day-sized window.
    #[test]
    fn the_collapse_epoch_is_a_day() {
        assert_eq!(collapse_epoch(0), 0);
        assert_eq!(collapse_epoch(86_399), 0);
        assert_eq!(collapse_epoch(86_400), 1);
        assert_eq!(collapse_epoch(1_755_000_000), 1_755_000_000 / 86_400);
    }

    /// The cross-relay guard's headline case: a device subscribed to
    /// one tag via TWO relays. The event arrives via relay A and wakes
    /// the device once; when relay B replays the SAME event well past
    /// the min-interval floor (a reconnect lookback can reach back ten
    /// minutes), the (event, device) guard suppresses the re-wake. A
    /// genuinely new event via relay B still wakes — the guard is
    /// per event, never per-relay suppression.
    #[tokio::test(start_paused = true)]
    async fn the_same_event_via_a_second_relay_does_not_wake_twice() {
        let (state, tx, wakes) = setup(vec![]);
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-1", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev1",
                &encrypted,
                &[
                    ("tag-a".to_string(), RELAY_A.to_string()),
                    ("tag-a".to_string(), RELAY_B.to_string()),
                ],
                100,
            )
            .unwrap();
        send_event(&tx, "tag-a", RELAY_A, "evt-mirrored").await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);

        // Well past the floor (5s) and the push itself, well inside
        // the 900s guard window: relay B delivers its copy.
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        send_event(&tx, "tag-a", RELAY_B, "evt-mirrored").await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        assert_eq!(
            wakes.lock().unwrap().len(),
            1,
            "the same event via another relay must not wake the device twice"
        );

        // A NEW event via relay B wakes: the guard keys on the event,
        // not on the relay.
        send_event(&tx, "tag-a", RELAY_B, "evt-genuinely-new").await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        assert_eq!(wakes.lock().unwrap().len(), 2);
    }

    /// The correctness counter-case that rules out a shared per-event
    /// LRU: two devices on the same tag, each subscribed via a
    /// DIFFERENT relay. The event via relay A wakes only relay A's
    /// device (relay-scoped dispatch); the same event via relay B must
    /// still wake relay B's device — its (event, device) pair is
    /// fresh, and relay A's copy owes it nothing.
    #[tokio::test(start_paused = true)]
    async fn a_relay_b_only_device_is_never_suppressed_by_relay_as_copy() {
        let (state, tx, wakes) = setup(vec![]);
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-2", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev2",
                &encrypted,
                &[("tag-a".to_string(), RELAY_B.to_string())],
                100,
            )
            .unwrap();
        send_event(&tx, "tag-a", RELAY_A, "evt-mirrored").await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        {
            let recorded = wakes.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].token, "fcm-token-1", "only relay A's device wakes via relay A");
        }
        send_event(&tx, "tag-a", RELAY_B, "evt-mirrored").await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        let recorded = wakes.lock().unwrap();
        assert_eq!(recorded.len(), 2, "relay B's device is owed its wake");
        assert_eq!(recorded[1].token, "fcm-token-2");
    }

    /// Past the guard's TTL the record is gone and the replayed event
    /// wakes again — the residual duplicate beyond the 900s horizon is
    /// accepted and bounded by the min-interval floor. (Inside the
    /// horizon the guard makes the duplicate impossible; the watcher's
    /// lookback cannot replay anything older than 600s anyway.)
    #[tokio::test(start_paused = true)]
    async fn the_guard_expires_after_the_ttl() {
        let (state, tx, wakes) = setup(vec![]);
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-1", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev1",
                &encrypted,
                &[
                    ("tag-a".to_string(), RELAY_A.to_string()),
                    ("tag-a".to_string(), RELAY_B.to_string()),
                ],
                100,
            )
            .unwrap();
        send_event(&tx, "tag-a", RELAY_A, "evt-ancient").await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert_eq!(wakes.lock().unwrap().len(), 1);

        // Past the 900s retention: the (event, device) record has
        // expired.
        tokio::time::sleep(std::time::Duration::from_secs(901)).await;
        send_event(&tx, "tag-a", RELAY_B, "evt-ancient").await;
        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
        assert_eq!(
            wakes.lock().unwrap().len(),
            2,
            "past the TTL the guard no longer suppresses; the floor bounds the residual"
        );
    }

    /// An unregister during the jitter delay means silence, not a push
    /// to a deleted registration.
    #[tokio::test(start_paused = true)]
    async fn unregistering_mid_delay_cancels_the_wake() {
        let (state, tx, wakes) = setup(vec![]);
        // Pin a nonzero floor: a freshly stamped attempt makes the
        // wake wait min_interval (5s), so a zero-jitter draw cannot
        // fire the push before the delete below runs. Without this
        // the test raced the jitter and failed one run in sixteen.
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        state.store.set_last_pushed("dev1", "tag-a", now).unwrap();
        send(&tx, "tag-a", RELAY_A).await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        state.store.delete_device("dev1").unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        assert!(wakes.lock().unwrap().is_empty());
    }

    /// Why the wake guard's key carries the TAG: one event can match
    /// two of a device's conversations, and each (device, tag) owns
    /// its own push. An (event, device) key would let the first tag's
    /// enqueue swallow the second tag's wake outright; the tag-scoped
    /// key gives both their push — while the mirrored-relay same-tag
    /// case (the guard's headline, proven above) stays suppressed.
    #[tokio::test(start_paused = true)]
    async fn one_event_matching_two_tags_wakes_each_tag() {
        let (state, tx, wakes) = setup(vec![]);
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-1", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev1",
                &encrypted,
                &[
                    ("tag-a".to_string(), RELAY_A.to_string()),
                    ("tag-b".to_string(), RELAY_A.to_string()),
                ],
                100,
            )
            .unwrap();
        // The watcher matched both tags on ONE event and dispatched a
        // wake per tag.
        send_event(&tx, "tag-a", RELAY_A, "evt-two-tags").await;
        send_event(&tx, "tag-b", RELAY_A, "evt-two-tags").await;
        // Floor (5s) + jitter (≤15s) per key, plus slack.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        assert_eq!(
            wakes.lock().unwrap().len(),
            2,
            "each (device, tag) is owed its own push for the one event"
        );
    }

    /// With no push sink configured the dispatcher refuses at the
    /// door: no store query, no guard record, no pending key, no
    /// queue entry — the boot-time warning said it all once.
    #[tokio::test]
    async fn an_unconfigured_sink_short_circuits_enqueue() {
        let state = testutil::make_state(testutil::test_config());
        let encrypted =
            crypto::encrypt_for_storage(b"fcm-token-1", &testutil::STORAGE_KEY).unwrap();
        state
            .store
            .seed_registration(
                "dev1",
                &encrypted,
                &[("tag-a".to_string(), RELAY_A.to_string())],
                100,
            )
            .unwrap();

        let dispatcher: Dispatcher<RecordingSink> = Dispatcher::new(Arc::clone(&state), None);
        let mut queue: DelayQueue<PendingPush> = DelayQueue::new();
        let mut pending: HashSet<(String, String)> = HashSet::new();
        let mut recent_wakes = RecentWakes::default();
        dispatcher.enqueue("tag-a", RELAY_A, "evt-1", &mut queue, &mut pending, &mut recent_wakes);
        assert!(pending.is_empty(), "no pending key may be spent on an unsendable wake");
        assert!(queue.is_empty(), "nothing may sit in the delay queue");
        assert!(recent_wakes.set.is_empty(), "not even a guard record is spent");

        // The same enqueue WITH a sink does all of that — proving the
        // seeding above is what a configured dispatcher acts on.
        let sink = RecordingSink {
            wakes: Arc::new(Mutex::new(Vec::new())),
            answers: Mutex::new(VecDeque::new()),
            gate: None,
        };
        let configured = Dispatcher::new(state, Some(sink));
        configured.enqueue("tag-a", RELAY_A, "evt-1", &mut queue, &mut pending, &mut recent_wakes);
        assert_eq!(pending.len(), 1);
        assert_eq!(queue.len(), 1);
        assert_eq!(recent_wakes.set.len(), 1);
    }
}
