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

/// rusqlite calls block the thread they run on; on the dispatcher's
/// async loop that stalls every other arm of the select. Production
/// runs a multi-thread runtime, where `block_in_place` hands the
/// blocked slot to another worker; the current-thread runtime the
/// tests use forbids `block_in_place`, so there the call runs inline
/// (which is also harmless: the tests' in-memory store never waits).
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::current().runtime_flavor()
        == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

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
