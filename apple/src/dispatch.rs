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

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use tokio_util::time::DelayQueue;

use crate::api::AppState;
use crate::apns::{ApnsClient, PushResult};
use crate::crypto;

pub struct Dispatcher {
    state: Arc<AppState>,
    apns: Option<ApnsClient>,
}

impl Dispatcher {
    pub fn new(state: Arc<AppState>, apns: Option<ApnsClient>) -> Self {
        Self { state, apns }
    }

    /// Consume matched tags from the watcher and turn them into
    /// delayed, collapsed pushes. Runs for the life of the process.
    pub async fn run(self, mut matched_tags: tokio::sync::mpsc::Receiver<String>) {
        let mut queue: DelayQueue<(String, String)> = DelayQueue::new();
        let mut pending: HashSet<(String, String)> = HashSet::new();

        loop {
            tokio::select! {
                tag = matched_tags.recv() => {
                    let Some(tag) = tag else { return };
                    self.enqueue(&tag, &mut queue, &mut pending);
                }
                Some(expired) = futures_util::StreamExt::next(&mut queue),
                    if !pending.is_empty() =>
                {
                    let key = expired.into_inner();
                    pending.remove(&key);
                    let (device_id, tag) = key;
                    self.fire(&device_id, &tag).await;
                }
            }
        }
    }

    fn enqueue(
        &self,
        tag: &str,
        queue: &mut DelayQueue<(String, String)>,
        pending: &mut HashSet<(String, String)>,
    ) {
        let devices = match self.state.store.devices_for_tag(tag) {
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
            pending.insert(key.clone());
            queue.insert(key, Duration::from_secs(floor + jitter));
        }
    }

    async fn fire(&self, device_id: &str, tag: &str) {
        let Some(apns) = &self.apns else { return };
        let devices = match self.state.store.devices_for_tag(tag) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "device lookup failed");
                return;
            }
        };
        // Re-read at fire time: an unregister during the delay means no
        // push, not a push to a deleted registration.
        let Some((_, encrypted_token)) = devices.iter().find(|(id, _)| id == device_id)
        else {
            return;
        };
        let token = match crypto::decrypt_from_storage(encrypted_token, &self.state.storage_key)
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "stored token undecryptable");
                return;
            }
        };
        let result = apns
            .send_wake(&hex::encode(token), &self.collapse_id(device_id, tag))
            .await;
        match result {
            PushResult::Success => {
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                if let Err(e) = self.state.store.set_last_pushed(device_id, tag, now) {
                    tracing::warn!(error = %e, "push bookkeeping failed");
                }
            }
            PushResult::Gone => {
                // The token is dead at Apple; the registration is dead
                // weight here. Delete and let the pool shrink.
                match self.state.store.delete_device(device_id) {
                    Ok(true) => self.state.registrations_changed.notify_waiters(),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "gone-device delete failed"),
                }
            }
            PushResult::Error(e) => tracing::warn!(error = %e, "push failed"),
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
