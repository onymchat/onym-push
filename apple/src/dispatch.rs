//! The jitter/collapse dispatcher: the stage between "a relay saw an
//! event for this tag" and "Apple was asked to wake a device".
//!
//! Two properties are enforced here, and they are the privacy design,
//! not an optimization:
//!
//! - **Collapse**: at most one pending push per (device, tag), with a
//!   floor of `PUSH_MIN_INTERVAL_SECS` between sends. The operator and
//!   Apple never get per-message resolution on a conversation.
//! - **Jitter**: each push fires after an independent uniform random
//!   delay up to `PUSH_JITTER_MAX_SECS`. Two members of one group are
//!   woken up to twice that apart, which is what blurs co-membership
//!   inference from fan-out timing.
//!
//! Dispatch is scoped to the (tag, relay) an event arrived on: a relay
//! may only wake devices that registered it for the tag, never devices
//! subscribed to the same tag on other relays. The collapse key stays
//! (device, tag), so an event mirrored across a device's relays is
//! still a single push.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use tokio::task::JoinSet;
use tokio_util::time::DelayQueue;

use crate::api::AppState;
use crate::apns::{ApnsClient, PushResult};
use crate::crypto;

/// APNs sends in flight at once. One slow request must not serialize
/// the whole dispatcher behind its timeout.
const MAX_IN_FLIGHT: usize = 16;
/// Delay before the single retry a transient APNs refusal earns.
const RETRY_DELAY_SECS: u64 = 30;

/// A queued wake: which device, for which tag, seen on which relay,
/// and whether this is already the one permitted retry.
struct PendingPush {
    device_id: String,
    tag: String,
    relay_url: String,
    is_retry: bool,
}

pub struct Dispatcher {
    state: Arc<AppState>,
    apns: Option<Arc<ApnsClient>>,
}

impl Dispatcher {
    pub fn new(state: Arc<AppState>, apns: Option<ApnsClient>) -> Self {
        Self { state, apns: apns.map(Arc::new) }
    }

    /// Consume matched (tag, relay) pairs from the watcher and turn
    /// them into delayed, collapsed pushes. Runs for the life of the
    /// process.
    pub async fn run(self, mut matched: tokio::sync::mpsc::Receiver<(String, String)>) {
        let this = Arc::new(self);
        let mut queue: DelayQueue<PendingPush> = DelayQueue::new();
        let mut pending: HashSet<(String, String)> = HashSet::new();
        let mut in_flight: JoinSet<Option<PendingPush>> = JoinSet::new();

        loop {
            tokio::select! {
                item = matched.recv() => {
                    let Some((tag, relay_url)) = item else { return };
                    this.enqueue(&tag, &relay_url, &mut queue, &mut pending);
                }
                Some(expired) = futures_util::StreamExt::next(&mut queue),
                    if !pending.is_empty() =>
                {
                    let push = expired.into_inner();
                    pending.remove(&(push.device_id.clone(), push.tag.clone()));
                    // At the concurrency cap, wait for a send to
                    // finish before firing the next.
                    while in_flight.len() >= MAX_IN_FLIGHT {
                        match in_flight.join_next().await {
                            Some(done) => {
                                Self::note_completion(done, &mut queue, &mut pending)
                            }
                            None => break,
                        }
                    }
                    let sender = Arc::clone(&this);
                    in_flight.spawn(async move { sender.fire(push).await });
                }
                Some(done) = in_flight.join_next(), if !in_flight.is_empty() => {
                    Self::note_completion(done, &mut queue, &mut pending);
                }
            }
        }
    }

    /// A completed send that asked for a retry is re-queued once, with
    /// the same (device, tag) collapse as any other pending push.
    fn note_completion(
        done: Result<Option<PendingPush>, tokio::task::JoinError>,
        queue: &mut DelayQueue<PendingPush>,
        pending: &mut HashSet<(String, String)>,
    ) {
        let retry = match done {
            Ok(retry) => retry,
            Err(e) => {
                tracing::warn!(error = %e, "push send task failed");
                return;
            }
        };
        if let Some(push) = retry {
            let key = (push.device_id.clone(), push.tag.clone());
            if pending.contains(&key) {
                return;
            }
            pending.insert(key);
            queue.insert(push, Duration::from_secs(RETRY_DELAY_SECS));
        }
    }

    fn enqueue(
        &self,
        tag: &str,
        relay_url: &str,
        queue: &mut DelayQueue<PendingPush>,
        pending: &mut HashSet<(String, String)>,
    ) {
        let devices = match self.state.store.devices_for_tag_on_relay(tag, relay_url) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "device lookup failed");
                return;
            }
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        for (device_id, _) in devices {
            let key = (device_id.clone(), tag.to_string());
            // Already queued: the pending push covers this event too.
            if pending.contains(&key) {
                continue;
            }
            let last = self.state.store.last_pushed_at(&device_id, tag).unwrap_or(0);
            let floor =
                (last + self.state.config.min_interval_secs as i64 - now).max(0) as u64;
            let jitter =
                rand::thread_rng().gen_range(0..=self.state.config.jitter_max_secs);
            pending.insert(key);
            queue.insert(
                PendingPush {
                    device_id,
                    tag: tag.to_string(),
                    relay_url: relay_url.to_string(),
                    is_retry: false,
                },
                Duration::from_secs(floor + jitter),
            );
        }
    }

    /// Send one wake. Returns the push to re-queue when APNs asked for
    /// a retry and this attempt was not already the retry.
    async fn fire(&self, push: PendingPush) -> Option<PendingPush> {
        let Some(apns) = &self.apns else { return None };
        // Re-read at fire time, through the same (tag, relay)-scoped
        // query that enqueued it: an unregister during the delay means
        // no push, not a push to a deleted registration.
        let devices = match self
            .state
            .store
            .devices_for_tag_on_relay(&push.tag, &push.relay_url)
        {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "device lookup failed");
                return None;
            }
        };
        let Some((_, encrypted_token)) =
            devices.iter().find(|(id, _)| *id == push.device_id)
        else {
            return None;
        };
        let token = match crypto::decrypt_from_storage(encrypted_token, &self.state.storage_key)
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "stored token undecryptable");
                return None;
            }
        };
        let result = apns
            .send_wake(&hex::encode(token), &self.collapse_id(&push.device_id, &push.tag))
            .await;
        match result {
            PushResult::Success => {
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                if let Err(e) =
                    self.state.store.set_last_pushed(&push.device_id, &push.tag, now)
                {
                    tracing::warn!(error = %e, "push bookkeeping failed");
                }
                None
            }
            PushResult::Gone => {
                // The token is dead at Apple; the registration is dead
                // weight here. Delete and let the pool shrink.
                match self.state.store.delete_device(&push.device_id) {
                    Ok(true) => self.state.registrations_changed.notify_waiters(),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "gone-device delete failed"),
                }
                None
            }
            PushResult::Retry(e) if !push.is_retry => {
                tracing::warn!(error = %e, "push deferred for one retry");
                Some(PendingPush { is_retry: true, ..push })
            }
            PushResult::Retry(e) => {
                tracing::warn!(error = %e, "push failed on its retry");
                None
            }
            PushResult::Error(e) => {
                tracing::warn!(error = %e, "push failed");
                None
            }
        }
    }

    /// Stable per-(device, tag), opaque to Apple: keyed on the storage
    /// key, so the collapse id discloses nothing about tag or token.
    fn collapse_id(&self, device_id: &str, tag: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.state.storage_key)
            .expect("HMAC accepts any key length");
        mac.update(device_id.as_bytes());
        mac.update(tag.as_bytes());
        hex::encode(mac.finalize().into_bytes())[..16].to_string()
    }
}
