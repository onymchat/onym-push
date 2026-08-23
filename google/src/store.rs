//! Durable state: devices, their tag/relay subscriptions, per-(device,
//! tag) push bookkeeping, the single-use session signature table, and
//! the single-use challenge table.
//!
//! SQLite, because a single droplet serves every registered device and
//! the whole dataset is small. Deliberately NOT stored: user keys,
//! identity linkage, request IPs, or anything finer than the
//! registration and push timestamps the expiry and collapse logic
//! need.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, Transaction};

use crate::error::Error;

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Take the connection, recovering from a poisoned mutex. A panic
    /// in one request must not turn into a 500 for every request after
    /// it: SQLite rolls an open transaction back when its guard drops,
    /// so the connection behind a poisoned lock is still consistent —
    /// the poison flag records that a panic happened, not that the
    /// data is suspect.
    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn open(path: &str) -> Result<Self, Error> {
        let conn = Connection::open(path)
            .map_err(|e| Error::Internal(format!("open store at {path}: {e}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| Error::Internal(format!("set WAL: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| Error::Internal(format!("set busy_timeout: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "ON").ok();
        let store = Self { conn: Mutex::new(conn) };
        store.migrate()?;
        Ok(store)
    }

    #[cfg(test)]
    pub fn in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()
            .map_err(|e| Error::Internal(format!("open in-memory store: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "ON").ok();
        let store = Self { conn: Mutex::new(conn) };
        store.migrate()?;
        Ok(store)
    }

    /// Create the schema, then bring an existing store up to it.
    ///
    /// `CREATE TABLE IF NOT EXISTS` is a no-op against a table that
    /// already exists, so any column added to a definition below must
    /// ALSO be added additively down here (`ALTER TABLE ... ADD
    /// COLUMN`), or it never reaches a store an earlier build created —
    /// the moderation backend's README documents how that kills a
    /// deployment.
    fn migrate(&self) -> Result<(), Error> {
        let conn = self.lock();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS devices (
                device_id       TEXT PRIMARY KEY,
                encrypted_token BLOB NOT NULL,
                created_at      INTEGER NOT NULL,
                refreshed_at    INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS subscriptions (
                device_id  TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
                tag        TEXT NOT NULL,
                relay_url  TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (device_id, tag, relay_url)
            );
            CREATE INDEX IF NOT EXISTS idx_subs_relay_tag ON subscriptions(relay_url, tag);
            CREATE INDEX IF NOT EXISTS idx_subs_tag ON subscriptions(tag);

            CREATE TABLE IF NOT EXISTS push_state (
                device_id      TEXT NOT NULL,
                tag            TEXT NOT NULL,
                last_pushed_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (device_id, tag)
            );

            CREATE TABLE IF NOT EXISTS seen_signatures (
                signature TEXT PRIMARY KEY,
                seen_at   INTEGER NOT NULL
            );

            -- Backend-issued challenges, folded into the signed payload
            -- and Play Integrity's requestHash. Single-use: the claim
            -- happens inside the register/unregister transaction, so a
            -- rollback (capacity) un-claims the challenge with the
            -- signature. Without them a client-chosen timestamp would
            -- be the only freshness bound on an integrity token, and
            -- the requestHash would bind nothing the server chose.
            CREATE TABLE IF NOT EXISTS challenges (
                challenge TEXT PRIMARY KEY,
                purpose   TEXT NOT NULL,
                issued_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    // ─── Challenges ──────────────────────────────────────────────────

    /// Record a freshly issued challenge. Expired rows are swept on the
    /// way in, so the table stays bounded by rate × TTL.
    pub fn issue_challenge(
        &self,
        challenge: &str,
        purpose: &str,
        now: i64,
        expire_before: i64,
    ) -> Result<(), Error> {
        let conn = self.lock();
        conn.execute("DELETE FROM challenges WHERE issued_at < ?1", params![expire_before])?;
        conn.execute(
            "INSERT INTO challenges (challenge, purpose, issued_at) VALUES (?1, ?2, ?3)",
            params![challenge, purpose, now],
        )?;
        Ok(())
    }

    /// Unexpired challenges on hand — the issue path's overflow guard.
    pub fn outstanding_challenges(&self, issued_after: i64) -> Result<i64, Error> {
        let conn = self.lock();
        let count = conn.query_row(
            "SELECT COUNT(*) FROM challenges WHERE issued_at >= ?1",
            params![issued_after],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Whether a challenge exists, is unexpired, and was issued for
    /// this purpose — WITHOUT claiming it. The claim happens inside the
    /// register/unregister transaction; this pre-check exists so the
    /// expensive steps behind it (Play Integrity, relay resolution)
    /// are not spent on a request that would be refused anyway.
    pub fn challenge_is_usable(
        &self,
        challenge: &str,
        purpose: &str,
        issued_after: i64,
    ) -> Result<bool, Error> {
        let conn = self.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM challenges
                 WHERE challenge = ?1 AND purpose = ?2 AND issued_at >= ?3",
                params![challenge, purpose, issued_after],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Claim the session signature and the challenge inside an open
    /// transaction: both-or-neither, and a later rollback un-claims
    /// both. Deleting the challenge row is the claim — concurrent
    /// presenters of the same challenge serialize on the row, and the
    /// loser deletes nothing.
    fn claim_session_in_tx(
        tx: &Transaction,
        signature: &str,
        now: i64,
        signature_retain_before: i64,
        challenge: &str,
        challenge_purpose: &str,
        challenge_issued_after: i64,
    ) -> Result<(), Error> {
        tx.execute(
            "DELETE FROM seen_signatures WHERE seen_at < ?1",
            params![signature_retain_before],
        )?;
        let claimed = tx.execute(
            "INSERT OR IGNORE INTO seen_signatures (signature, seen_at) VALUES (?1, ?2)",
            params![signature, now],
        )?;
        if claimed != 1 {
            return Err(Error::SignatureInvalid("session signature already used".into()));
        }
        let consumed = tx.execute(
            "DELETE FROM challenges
             WHERE challenge = ?1 AND purpose = ?2 AND issued_at >= ?3",
            params![challenge, challenge_purpose, challenge_issued_after],
        )?;
        if consumed != 1 {
            return Err(Error::SignatureInvalid(
                "challenge is unknown, expired, already used, or for a different purpose; \
                 fetch a fresh one"
                    .into(),
            ));
        }
        Ok(())
    }

    // ─── Registration ────────────────────────────────────────────────

    /// Replace-all upsert: the client always sends its full desired
    /// subscription set, so tag rotation, identity deletion, and relay
    /// changes are all this one idempotent call. An empty `subs` keeps
    /// the device row (push stays enabled) with nothing watched.
    ///
    /// The GLOBAL relay cap is enforced HERE, inside the transaction —
    /// a check outside it would race a concurrent registration into
    /// the pool. It counts distinct URLs, because the watcher spawns
    /// one task and one WebSocket per URL — a host-denominated global
    /// cap would claim to bound the pool while letting one host's
    /// fifty paths hold fifty sockets. This is the real bound on
    /// outbound WebSockets. (The per-device caps — hosts per device,
    /// URLs per host per device — are deterministic from the request
    /// alone and live in the handler, before any network call.)
    ///
    /// The cap grandfathers a device the rest of the pool grew around:
    /// the upsert is refused only if it would leave the pool BOTH over
    /// the cap AND larger than it already was. A pure refresh, a
    /// shrink, or a swap that does not net-grow an over-cap pool
    /// always succeeds — a well-behaved device's periodic replace-all
    /// refresh must never be starved into `delete_stale` by what other
    /// devices did meanwhile. The invariant: an over-cap pool can only
    /// shrink or hold, never grow.
    ///
    /// The count is taken over the pool the upsert would leave behind
    /// (this device's old rows replaced by its new set), so a rotation
    /// {A,B}→{C,D} near capacity is measured against what it actually
    /// costs, not charged for relays it is giving up. `exempt_relay`
    /// (the operator's default relay URL, normalized) never counts —
    /// the exact URL, not its whole host.
    ///
    /// The single-use session claim — signature AND challenge — also
    /// happens in this transaction: a capacity rollback un-claims both,
    /// so the client's retry of the identical body stays valid.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_registration(
        &self,
        device_id: &str,
        encrypted_token: &[u8],
        subs: &[(String, String)],
        now: i64,
        signature: &str,
        signature_retain_before: i64,
        challenge: &str,
        challenge_purpose: &str,
        challenge_issued_after: i64,
        max_relays_global: usize,
        exempt_relay: &str,
    ) -> Result<(), Error> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        Self::claim_session_in_tx(
            &tx,
            signature,
            now,
            signature_retain_before,
            challenge,
            challenge_purpose,
            challenge_issued_after,
        )?;
        tx.execute(
            "INSERT INTO devices (device_id, encrypted_token, created_at, refreshed_at)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(device_id) DO UPDATE SET
                 encrypted_token = excluded.encrypted_token,
                 refreshed_at = excluded.refreshed_at",
            params![device_id, encrypted_token, now],
        )?;
        // The pool as it stands, this device's old rows included —
        // the baseline the grandfather clause compares against.
        let mut pool_before: BTreeSet<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT relay_url FROM subscriptions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        pool_before.remove(exempt_relay);
        tx.execute("DELETE FROM subscriptions WHERE device_id = ?1", params![device_id])?;
        // The pool this upsert would leave behind, by URL: everyone
        // else's relays (this device's old rows are gone) plus the new
        // set. URLs, because each distinct URL is one watcher task
        // holding one WebSocket — this count IS the socket count.
        let mut pool_after: BTreeSet<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT relay_url FROM subscriptions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for (_, relay_url) in subs {
            pool_after.insert(relay_url.clone());
        }
        pool_after.remove(exempt_relay);
        // Refuse only what would leave the pool over the cap AND
        // larger than it already was. Growth into a full pool is what
        // the cap exists to stop; a refresh, shrink, or even swap of
        // an already-over-cap pool must succeed, or a device the pool
        // grew around starves until delete_stale kills it. Invariant:
        // an over-cap pool can only shrink or hold, never grow.
        if pool_after.len() > max_relays_global && pool_after.len() > pool_before.len() {
            // Dropping the transaction rolls everything back, the
            // signature and challenge claims included.
            return Err(Error::Capacity(format!(
                "the service watches at most {max_relays_global} third-party relay URLs and is full"
            )));
        }
        for (tag, relay_url) in subs {
            tx.execute(
                "INSERT OR IGNORE INTO subscriptions (device_id, tag, relay_url, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![device_id, tag, relay_url, now],
            )?;
        }
        // Bookkeeping for tags this device no longer watches is dead
        // weight; sweep it inside the same transaction.
        tx.execute(
            "DELETE FROM push_state WHERE device_id = ?1
             AND tag NOT IN (SELECT tag FROM subscriptions WHERE device_id = ?1)",
            params![device_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The unregister transaction: claim the signature and challenge,
    /// then delete the device — all-or-nothing, so a claim refusal
    /// deletes nothing and a rollback un-claims. Returns whether the
    /// device existed (deletion of an unknown device is a success at
    /// the API layer; idempotency is the caller's contract).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_session_and_delete(
        &self,
        device_id: &str,
        now: i64,
        signature: &str,
        signature_retain_before: i64,
        challenge: &str,
        challenge_purpose: &str,
        challenge_issued_after: i64,
    ) -> Result<bool, Error> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        Self::claim_session_in_tx(
            &tx,
            signature,
            now,
            signature_retain_before,
            challenge,
            challenge_purpose,
            challenge_issued_after,
        )?;
        tx.execute("DELETE FROM push_state WHERE device_id = ?1", params![device_id])?;
        // Explicit, though CASCADE also covers it: the foreign_keys
        // pragma is applied best-effort at open, so the cascade is
        // belt-and-braces rather than the only mechanism.
        tx.execute("DELETE FROM subscriptions WHERE device_id = ?1", params![device_id])?;
        let deleted = tx.execute("DELETE FROM devices WHERE device_id = ?1", params![device_id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Returns whether the device existed. The sessionless delete —
    /// the dispatcher's Gone handling and the stale sweep use it.
    pub fn delete_device(&self, device_id: &str) -> Result<bool, Error> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM push_state WHERE device_id = ?1", params![device_id])?;
        tx.execute("DELETE FROM subscriptions WHERE device_id = ?1", params![device_id])?;
        let deleted = tx.execute("DELETE FROM devices WHERE device_id = ?1", params![device_id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    // ─── Watcher queries ─────────────────────────────────────────────

    /// Every relay with at least one registered tag, with the tag set
    /// to watch on it. Drives the relay pool.
    pub fn relays_with_tags(&self) -> Result<BTreeMap<String, BTreeSet<String>>, Error> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT relay_url, tag FROM subscriptions")?;
        let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (relay, tag) = row?;
            map.entry(relay).or_default().insert(tag);
        }
        Ok(map)
    }

    /// Devices subscribed to a tag ON THIS RELAY: `(device_id,
    /// encrypted_token)`. Dispatch is scoped to the (tag, relay) the
    /// event actually arrived on — a relay may only wake devices that
    /// asked it to be watched, never devices subscribed to the same
    /// tag elsewhere. The dispatcher's (device, tag) collapse is what
    /// keeps a cross-relay mirrored event to one notification.
    pub fn devices_for_tag_on_relay(
        &self,
        tag: &str,
        relay_url: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT d.device_id, d.encrypted_token
             FROM subscriptions s JOIN devices d ON d.device_id = s.device_id
             WHERE s.tag = ?1 AND s.relay_url = ?2",
        )?;
        let rows = stmt.query_map(params![tag, relay_url], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // ─── Push bookkeeping ────────────────────────────────────────────
    //
    // Naming note: `last_pushed_at` (column and methods) records the
    // last push ATTEMPT that reached the provider — success, refusal,
    // or error alike — not the last delivered push. The min-interval
    // floor meters attempts: a token the provider keeps refusing
    // without naming it dead must not sit at floor zero and earn one outbound
    // request per relay event. (The column name predates that
    // semantic; renaming it would ripple through the schema created on
    // the registration branch, so the comment carries the truth.)

    pub fn last_pushed_at(&self, device_id: &str, tag: &str) -> Result<i64, Error> {
        let conn = self.lock();
        let value = conn
            .query_row(
                "SELECT last_pushed_at FROM push_state WHERE device_id = ?1 AND tag = ?2",
                params![device_id, tag],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or(0))
    }

    pub fn set_last_pushed(&self, device_id: &str, tag: &str, now: i64) -> Result<(), Error> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO push_state (device_id, tag, last_pushed_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(device_id, tag) DO UPDATE SET last_pushed_at = excluded.last_pushed_at",
            params![device_id, tag, now],
        )?;
        Ok(())
    }

    // ─── Hygiene ─────────────────────────────────────────────────────

    /// Drop devices not refreshed since the cutoff. The client
    /// re-registers periodically while push is enabled, so anything
    /// this old is an uninstalled app or a rotated token.
    pub fn delete_stale(&self, refreshed_before: i64) -> Result<usize, Error> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM push_state WHERE device_id IN
             (SELECT device_id FROM devices WHERE refreshed_at < ?1)",
            params![refreshed_before],
        )?;
        // Explicit for the same reason as in delete_device: CASCADE is
        // belt-and-braces, not the only mechanism.
        tx.execute(
            "DELETE FROM subscriptions WHERE device_id IN
             (SELECT device_id FROM devices WHERE refreshed_at < ?1)",
            params![refreshed_before],
        )?;
        let deleted =
            tx.execute("DELETE FROM devices WHERE refreshed_at < ?1", params![refreshed_before])?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Distinct relays currently watched. The cap itself is enforced
    /// inside `upsert_registration`'s transaction; this query remains
    /// for tests asserting the pool's exact content.
    #[cfg(test)]
    pub fn distinct_relays(&self) -> Result<BTreeSet<String>, Error> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT DISTINCT relay_url FROM subscriptions")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut set = BTreeSet::new();
        for row in rows {
            set.insert(row?);
        }
        Ok(set)
    }

    /// Test-only seeding: the full upsert with a fresh throwaway
    /// signature and challenge, an unbounded global cap, and no exempt
    /// relay — for tests exercising something other than the caps or
    /// the claims.
    #[cfg(test)]
    pub fn seed_registration(
        &self,
        device_id: &str,
        encrypted_token: &[u8],
        subs: &[(String, String)],
        now: i64,
    ) -> Result<(), Error> {
        let challenge = uuid::Uuid::new_v4().to_string();
        self.issue_challenge(&challenge, "register", now, i64::MIN)?;
        self.upsert_registration(
            device_id,
            encrypted_token,
            subs,
            now,
            &uuid::Uuid::new_v4().to_string(),
            i64::MIN,
            &challenge,
            "register",
            i64::MIN,
            usize::MAX,
            "",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries.iter().map(|(t, r)| (t.to_string(), r.to_string())).collect()
    }

    /// A challenge issued now, never expiring within the test.
    fn challenge(store: &Store, purpose: &str) -> String {
        let value = uuid::Uuid::new_v4().to_string();
        store.issue_challenge(&value, purpose, 100, i64::MIN).unwrap();
        value
    }

    #[test]
    fn registration_is_a_replace_all_upsert() {
        let store = Store::in_memory().unwrap();
        store
            .seed_registration("dev1", b"enc1", &pairs(&[("tag-a", "wss://r1"), ("tag-b", "wss://r1")]), 100)
            .unwrap();
        // Rotation: a later registration with a different tag set fully
        // replaces the earlier one — no stale tags survive.
        store
            .seed_registration("dev1", b"enc2", &pairs(&[("tag-c", "wss://r2")]), 200)
            .unwrap();

        let map = store.relays_with_tags().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["wss://r2"].iter().collect::<Vec<_>>(), ["tag-c"]);
        assert!(store.devices_for_tag_on_relay("tag-a", "wss://r1").unwrap().is_empty());
        let devices = store.devices_for_tag_on_relay("tag-c", "wss://r2").unwrap();
        assert_eq!(devices, vec![("dev1".to_string(), b"enc2".to_vec())]);
    }

    #[test]
    fn empty_subscriptions_keep_the_device_but_watch_nothing() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"enc", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store.seed_registration("dev1", b"enc", &[], 200).unwrap();
        assert!(store.relays_with_tags().unwrap().is_empty());
        // The device row survives, so a later registration is an
        // update, not a new device.
        assert!(store.delete_device("dev1").unwrap());
    }

    #[test]
    fn deletion_cascades_and_is_idempotent() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"enc", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store.set_last_pushed("dev1", "tag-a", 150).unwrap();
        assert!(store.delete_device("dev1").unwrap());
        assert!(!store.delete_device("dev1").unwrap());
        assert!(store.devices_for_tag_on_relay("tag-a", "wss://r1").unwrap().is_empty());
        assert_eq!(store.last_pushed_at("dev1", "tag-a").unwrap(), 0);
    }

    #[test]
    fn dropped_tags_lose_their_push_bookkeeping() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"enc", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store.set_last_pushed("dev1", "tag-a", 150).unwrap();
        store.seed_registration("dev1", b"enc", &pairs(&[("tag-b", "wss://r1")]), 200).unwrap();
        assert_eq!(store.last_pushed_at("dev1", "tag-a").unwrap(), 0);
    }

    /// The dispatch lookup answers only devices whose subscription
    /// names BOTH the tag and the relay the event arrived on.
    #[test]
    fn device_lookup_is_scoped_to_the_relay() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"e1", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store.seed_registration("dev2", b"e2", &pairs(&[("tag-a", "wss://r2")]), 100).unwrap();
        assert_eq!(
            store.devices_for_tag_on_relay("tag-a", "wss://r1").unwrap(),
            vec![("dev1".to_string(), b"e1".to_vec())]
        );
        assert_eq!(
            store.devices_for_tag_on_relay("tag-a", "wss://r2").unwrap(),
            vec![("dev2".to_string(), b"e2".to_vec())]
        );
        assert!(store.devices_for_tag_on_relay("tag-a", "wss://r3").unwrap().is_empty());
    }

    #[test]
    fn relays_union_their_tags_across_devices() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"e1", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store
            .seed_registration("dev2", b"e2", &pairs(&[("tag-b", "wss://r1"), ("tag-b", "wss://r2")]), 100)
            .unwrap();
        let map = store.relays_with_tags().unwrap();
        assert_eq!(map["wss://r1"].len(), 2);
        assert_eq!(map["wss://r2"].len(), 1);
        assert_eq!(
            store.distinct_relays().unwrap().into_iter().collect::<Vec<_>>(),
            ["wss://r1", "wss://r2"]
        );
    }

    #[test]
    fn stale_devices_are_swept_and_refreshes_protect_them() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("old", b"e1", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        store.seed_registration("live", b"e2", &pairs(&[("tag-b", "wss://r1")]), 100).unwrap();
        // A re-registration bumps refreshed_at, which is the liveness
        // signal the sweep keys on.
        store.seed_registration("live", b"e2", &pairs(&[("tag-b", "wss://r1")]), 500).unwrap();
        assert_eq!(store.delete_stale(400).unwrap(), 1);
        assert!(store.devices_for_tag_on_relay("tag-a", "wss://r1").unwrap().is_empty());
        assert_eq!(store.devices_for_tag_on_relay("tag-b", "wss://r1").unwrap().len(), 1);
    }

    /// The global cap measures the pool an upsert would LEAVE, not the
    /// union with what the device is giving up: a device rotating all
    /// its relays near capacity is not charged for the old set.
    #[test]
    fn rotation_near_the_global_cap_succeeds() {
        let store = Store::in_memory().unwrap();
        // Cap 2, no exempt relay. devA fills the pool with X and Y.
        let c1 = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://x"), ("tag-a", "wss://y")]),
                100,
                "sig-1",
                0,
                &c1,
                "register",
                0,
                2,
                "",
            )
            .unwrap();
        // Rotating to Z and W stays within the cap: the pool after is
        // {Z, W}, not {X, Y, Z, W}.
        let c2 = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://z"), ("tag-a", "wss://w")]),
                200,
                "sig-2",
                0,
                &c2,
                "register",
                0,
                2,
                "",
            )
            .unwrap();
        assert_eq!(
            store.distinct_relays().unwrap().into_iter().collect::<Vec<_>>(),
            vec!["wss://w".to_string(), "wss://z".to_string()]
        );
    }

    /// An over-cap upsert rolls back COMPLETELY: no device row, no
    /// partial subscriptions, and — because the session claims live in
    /// the same transaction — BOTH the signature and the challenge
    /// stay unclaimed, so the identical retry succeeds once room
    /// exists.
    #[test]
    fn an_over_cap_upsert_leaves_no_partial_rows_and_unclaims_the_session() {
        let store = Store::in_memory().unwrap();
        let ca = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://x")]),
                100,
                "sig-a",
                0,
                &ca,
                "register",
                0,
                1,
                "",
            )
            .unwrap();
        let cb = challenge(&store, "register");
        let refused = store.upsert_registration(
            "devB",
            b"e2",
            &pairs(&[("tag-b", "wss://y"), ("tag-b", "wss://z")]),
            100,
            "sig-b",
            0,
            &cb,
            "register",
            0,
            1,
            "",
        );
        assert!(matches!(refused, Err(Error::Capacity(_))));
        // The store is exactly as it was before the refusal.
        assert_eq!(
            store.distinct_relays().unwrap().into_iter().collect::<Vec<_>>(),
            vec!["wss://x".to_string()]
        );
        assert!(store.devices_for_tag_on_relay("tag-b", "wss://y").unwrap().is_empty());
        assert!(!store.delete_device("devB").unwrap(), "no devB row may exist");
        // The rolled-back challenge is still usable.
        assert!(store.challenge_is_usable(&cb, "register", 0).unwrap());
        // devA leaves; the identical retry — same signature, same
        // challenge — succeeds, proving the rollback un-claimed both.
        assert!(store.delete_device("devA").unwrap());
        store
            .upsert_registration(
                "devB",
                b"e2",
                &pairs(&[("tag-b", "wss://y"), ("tag-b", "wss://z")]),
                100,
                "sig-b",
                0,
                &cb,
                "register",
                0,
                2,
                "",
            )
            .unwrap();
    }

    /// The exempt (default) relay never counts against the global cap,
    /// and a replayed signature is refused by the same transaction.
    #[test]
    fn the_exempt_relay_is_free_and_signatures_claim_once() {
        let store = Store::in_memory().unwrap();
        let c1 = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://default")]),
                100,
                "sig-a",
                0,
                &c1,
                "register",
                0,
                0,
                "wss://default",
            )
            .unwrap();
        let c2 = challenge(&store, "register");
        let replay = store.upsert_registration(
            "devA",
            b"e1",
            &pairs(&[("tag-a", "wss://default")]),
            100,
            "sig-a",
            0,
            &c2,
            "register",
            0,
            0,
            "wss://default",
        );
        assert!(matches!(replay, Err(Error::SignatureInvalid(_))));
        // The refusal happened at the signature, before the challenge
        // claim — c2 is still usable.
        assert!(store.challenge_is_usable(&c2, "register", 0).unwrap());
    }

    /// A challenge is single-use: a second registration presenting the
    /// same challenge (fresh signature) is refused, and the refusal
    /// rolls the second registration back entirely.
    #[test]
    fn a_challenge_claims_once() {
        let store = Store::in_memory().unwrap();
        let c = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://x")]),
                100,
                "sig-a",
                0,
                &c,
                "register",
                0,
                usize::MAX,
                "",
            )
            .unwrap();
        let reused = store.upsert_registration(
            "devB",
            b"e2",
            &pairs(&[("tag-b", "wss://y")]),
            100,
            "sig-b",
            0,
            &c,
            "register",
            0,
            usize::MAX,
            "",
        );
        assert!(matches!(reused, Err(Error::SignatureInvalid(_))));
        assert!(!store.delete_device("devB").unwrap(), "no devB row may exist");
    }

    /// Expiry and purpose scoping: an expired challenge and a
    /// wrong-purpose challenge are both unusable and unclaimable.
    #[test]
    fn challenges_expire_and_are_purpose_scoped() {
        let store = Store::in_memory().unwrap();
        store.issue_challenge("old", "register", 100, i64::MIN).unwrap();
        store.issue_challenge("fresh", "unregister", 200, i64::MIN).unwrap();
        // Expired: issued at 100, cutoff 150.
        assert!(!store.challenge_is_usable("old", "register", 150).unwrap());
        // Wrong purpose.
        assert!(!store.challenge_is_usable("fresh", "register", 0).unwrap());
        assert!(store.challenge_is_usable("fresh", "unregister", 0).unwrap());
        // The claim inside a transaction obeys the same bounds.
        let expired = store.upsert_registration(
            "dev",
            b"e",
            &pairs(&[("tag-a", "wss://x")]),
            200,
            "sig-x",
            0,
            "old",
            "register",
            150,
            usize::MAX,
            "",
        );
        assert!(matches!(expired, Err(Error::SignatureInvalid(_))));
    }

    /// Issuing sweeps expired rows, so the table stays bounded, and
    /// the outstanding count sees only unexpired challenges.
    #[test]
    fn issuing_sweeps_expired_challenges() {
        let store = Store::in_memory().unwrap();
        store.issue_challenge("a", "register", 100, i64::MIN).unwrap();
        store.issue_challenge("b", "register", 200, 150).unwrap();
        assert_eq!(store.outstanding_challenges(0).unwrap(), 1);
        assert!(!store.challenge_is_usable("a", "register", 0).unwrap(), "swept");
        assert!(store.challenge_is_usable("b", "register", 0).unwrap());
    }

    /// The unregister transaction: claims and delete are all-or-
    /// nothing, and a spent session refuses without deleting.
    #[test]
    fn claim_session_and_delete_is_atomic() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"e1", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        let c = challenge(&store, "unregister");
        assert!(store
            .claim_session_and_delete("dev1", 200, "sig-u", 0, &c, "unregister", 0)
            .unwrap());
        assert!(store.devices_for_tag_on_relay("tag-a", "wss://r1").unwrap().is_empty());
        // The same session replayed: refused on the signature, even
        // though the device is already gone.
        let replay = store.claim_session_and_delete("dev1", 201, "sig-u", 0, &c, "unregister", 0);
        assert!(matches!(replay, Err(Error::SignatureInvalid(_))));
        // A fresh session against a missing device succeeds with
        // existed=false — idempotency lives at the API layer.
        let c2 = challenge(&store, "unregister");
        assert!(!store
            .claim_session_and_delete("dev1", 202, "sig-u2", 0, &c2, "unregister", 0)
            .unwrap());
    }

    /// One device's paths on a host do not bar another device from the
    /// same host: the per-host URL cap is per DEVICE (enforced in the
    /// handler), so the store accepts a second device's URL on a host
    /// someone else already filled — only the global URL budget can
    /// refuse it. This is what makes four fabricated registrations
    /// unable to block a popular relay host for everyone.
    #[test]
    fn another_devices_paths_do_not_block_a_host() {
        let store = Store::in_memory().unwrap();
        let four_paths: Vec<(String, String)> = (1..=4)
            .map(|i| ("tag-a".to_string(), format!("wss://relay.example.com/{i}")))
            .collect();
        let c1 = challenge(&store, "register");
        store
            .upsert_registration(
                "devA", b"e1", &four_paths, 100, "sig-a", 0, &c1, "register", 0, 50, "",
            )
            .unwrap();
        // All four URLs are watched: paths are genuinely different
        // endpoints, each holding a socket.
        assert_eq!(store.distinct_relays().unwrap().len(), 4);
        // A fifth URL on the same host, from a DIFFERENT device: fine.
        let fifth = pairs(&[("tag-b", "wss://relay.example.com/5")]);
        let c2 = challenge(&store, "register");
        store
            .upsert_registration(
                "devB", b"e2", &fifth, 100, "sig-b", 0, &c2, "register", 0, 50, "",
            )
            .unwrap();
        assert_eq!(store.distinct_relays().unwrap().len(), 5);
    }

    /// The grandfather clause. A pool can exceed the cap only from the
    /// outside — the operator lowering it — and the devices inside
    /// must not be starved for it: a refresh that leaves the pool no
    /// larger always succeeds, a shrink succeeds, and only net growth
    /// is refused. The invariant: an over-cap pool can only shrink or
    /// hold, never grow.
    #[test]
    fn an_over_cap_pool_can_hold_or_shrink_but_never_grow() {
        let store = Store::in_memory().unwrap();
        let three = pairs(&[
            ("tag-a", "wss://x"),
            ("tag-a", "wss://y"),
            ("tag-a", "wss://z"),
        ]);
        // devA registers three relays under a generous cap; the
        // operator then lowers the cap to 2 (modeled by passing 2
        // below). The pool is now over cap through no fault of devA's.
        let c1 = challenge(&store, "register");
        store
            .upsert_registration("devA", b"e1", &three, 100, "sig-1", 0, &c1, "register", 0, 50, "")
            .unwrap();

        // A pure refresh — the identical set — succeeds under the
        // lowered cap: the pool holds at 3.
        let c2 = challenge(&store, "register");
        store
            .upsert_registration("devA", b"e1", &three, 200, "sig-2", 0, &c2, "register", 0, 2, "")
            .unwrap();
        assert_eq!(store.distinct_relays().unwrap().len(), 3);

        // A swap that does not net-grow (still three URLs) succeeds.
        let swapped = pairs(&[
            ("tag-a", "wss://x"),
            ("tag-a", "wss://y"),
            ("tag-a", "wss://w"),
        ]);
        let c3 = challenge(&store, "register");
        store
            .upsert_registration("devA", b"e1", &swapped, 300, "sig-3", 0, &c3, "register", 0, 2, "")
            .unwrap();
        assert_eq!(store.distinct_relays().unwrap().len(), 3);

        // Net growth is refused — for devA itself and for a stranger —
        // and the refusal claims neither the signature nor the
        // challenge.
        let four = pairs(&[
            ("tag-a", "wss://x"),
            ("tag-a", "wss://y"),
            ("tag-a", "wss://w"),
            ("tag-a", "wss://v"),
        ]);
        let c4 = challenge(&store, "register");
        let refused = store
            .upsert_registration("devA", b"e1", &four, 400, "sig-4", 0, &c4, "register", 0, 2, "");
        assert!(matches!(refused, Err(Error::Capacity(_))));
        let stranger = pairs(&[("tag-b", "wss://v")]);
        let c5 = challenge(&store, "register");
        let refused = store
            .upsert_registration("devB", b"e2", &stranger, 400, "sig-5", 0, &c5, "register", 0, 2, "");
        assert!(matches!(refused, Err(Error::Capacity(_))));
        assert_eq!(store.distinct_relays().unwrap().len(), 3);
        assert!(!store.delete_device("devB").unwrap(), "no devB row may exist");
        assert!(store.challenge_is_usable(&c5, "register", 0).unwrap());
        // The refused session stays claimable: the same signature and
        // challenge succeed once the pool has room.
        store.delete_device("devA").unwrap();
        store
            .upsert_registration("devB", b"e2", &stranger, 500, "sig-5", 0, &c5, "register", 0, 2, "")
            .unwrap();

        // A shrink from over cap succeeds even while still over it.
        let store = Store::in_memory().unwrap();
        let c6 = challenge(&store, "register");
        store
            .upsert_registration("devC", b"e3", &three, 100, "sig-6", 0, &c6, "register", 0, 50, "")
            .unwrap();
        let two = pairs(&[("tag-a", "wss://x"), ("tag-a", "wss://y")]);
        let c7 = challenge(&store, "register");
        store
            .upsert_registration("devC", b"e3", &two, 200, "sig-7", 0, &c7, "register", 0, 1, "")
            .unwrap();
        assert_eq!(store.distinct_relays().unwrap().len(), 2);
    }

    /// A panic while the store lock is held must not poison every
    /// later request: the lock helper recovers the connection (an open
    /// transaction would have rolled back when its guard dropped), and
    /// ordinary operations keep working.
    #[test]
    fn a_poisoned_lock_recovers_instead_of_bricking_the_store() {
        let store = Store::in_memory().unwrap();
        store.seed_registration("dev1", b"e1", &pairs(&[("tag-a", "wss://r1")]), 100).unwrap();
        let result = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = store.lock();
                    panic!("a request panics while holding the store");
                })
                .join()
        });
        assert!(result.is_err(), "the panic must have happened");
        // The mutex is now poisoned; every operation still works.
        assert_eq!(store.relays_with_tags().unwrap().len(), 1);
        store.seed_registration("dev2", b"e2", &pairs(&[("tag-b", "wss://r2")]), 200).unwrap();
        assert_eq!(store.distinct_relays().unwrap().len(), 2);
        assert!(store.delete_device("dev1").unwrap());
    }

    /// The global cap is URL-denominated, because sockets are per URL:
    /// two paths on one host are two of the pool, not one.
    #[test]
    fn the_global_cap_counts_urls_not_hosts() {
        let store = Store::in_memory().unwrap();
        let two_paths = pairs(&[
            ("tag-a", "wss://relay.example.com/1"),
            ("tag-a", "wss://relay.example.com/2"),
        ]);
        let c = challenge(&store, "register");
        let refused = store.upsert_registration(
            "devA", b"e1", &two_paths, 100, "sig-a", 0, &c, "register", 0, 1, "",
        );
        assert!(matches!(refused, Err(Error::Capacity(_))));
        store
            .upsert_registration(
                "devA", b"e1", &two_paths, 100, "sig-a", 0, &c, "register", 0, 2, "",
            )
            .unwrap();
    }

    /// The default relay is exempt by exact URL: the configured URL
    /// costs nothing, but a path variant on the same host is an
    /// ordinary URL that counts against every cap.
    #[test]
    fn the_exempt_relay_is_exempt_by_url_not_host() {
        let store = Store::in_memory().unwrap();
        // The exact default URL fits a zero-size pool.
        let c1 = challenge(&store, "register");
        store
            .upsert_registration(
                "devA",
                b"e1",
                &pairs(&[("tag-a", "wss://default")]),
                100,
                "sig-a",
                0,
                &c1,
                "register",
                0,
                0,
                "wss://default",
            )
            .unwrap();
        // A path variant does not: it is one more socket to hold, and
        // exempting the whole host would let paths on the default host
        // bypass the pool bound entirely.
        let c2 = challenge(&store, "register");
        let refused = store.upsert_registration(
            "devB",
            b"e2",
            &pairs(&[("tag-a", "wss://default/sub")]),
            100,
            "sig-b",
            0,
            &c2,
            "register",
            0,
            0,
            "wss://default",
        );
        assert!(matches!(refused, Err(Error::Capacity(_))));
    }
}
