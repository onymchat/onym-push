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

    /// Create the schema, then bring an existing store up to it.
    ///
    /// `CREATE TABLE IF NOT EXISTS` is a no-op against a table that
    /// already exists, so any column added to a definition below must
    /// ALSO be added additively down here (`ALTER TABLE ... ADD
    /// COLUMN`), or it never reaches a store an earlier build created —
    /// the moderation backend's README documents how that kills a
    /// deployment.
    fn migrate(&self) -> Result<(), Error> {
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM challenges WHERE issued_at < ?1", params![expire_before])?;
        conn.execute(
            "INSERT INTO challenges (challenge, purpose, issued_at) VALUES (?1, ?2, ?3)",
            params![challenge, purpose, now],
        )?;
        Ok(())
    }

    /// Unexpired challenges on hand — the issue path's overflow guard.
    pub fn outstanding_challenges(&self, issued_after: i64) -> Result<i64, Error> {
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
    /// The relay caps are enforced HERE, inside the transaction — a
    /// check outside it would race a concurrent registration into the
    /// pool. Three caps, each denominated in the unit it actually
    /// bounds:
    ///
    /// - `max_relays_global` counts distinct URLs, because the watcher
    ///   spawns one task and one WebSocket per URL — a host-denominated
    ///   global cap would claim to bound the pool while letting one
    ///   host's fifty paths hold fifty sockets. This is the real bound
    ///   on outbound WebSockets.
    /// - `max_relays_per_host` counts distinct URLs per host, across
    ///   all devices: paths ARE genuinely different endpoints to dial,
    ///   but no host may amplify itself across the pool budget by
    ///   minting paths. This is what answers path amplification.
    /// - `max_relays_per_device` counts distinct HOSTS one device may
    ///   name (hygiene plus a bound on what one registration can add).
    ///
    /// The global and per-host counts are taken after this device's
    /// own rows are deleted, so a rotation {A,B}→{C,D} near capacity is
    /// measured against the pool it would actually leave behind, not
    /// charged for relays it is giving up. `exempt_relay` (the
    /// operator's default relay URL, normalized) never counts toward
    /// any cap — the exact URL, not its whole host.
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
        max_relays_per_device: usize,
        max_relays_per_host: usize,
        max_relays_global: usize,
        exempt_relay: &str,
    ) -> Result<(), Error> {
        // This device's own ask, by host, before touching the pool:
        // refusing it early keeps the message specific to the device.
        let device_hosts: BTreeSet<&str> = subs
            .iter()
            .filter(|(_, relay_url)| relay_url != exempt_relay)
            .map(|(_, relay_url)| crate::ssrf::relay_host(relay_url))
            .collect();
        if device_hosts.len() > max_relays_per_device {
            return Err(Error::Capacity(format!(
                "at most {max_relays_per_device} distinct third-party relay hosts per device"
            )));
        }
        let mut conn = self.conn.lock().unwrap();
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
        tx.execute("DELETE FROM subscriptions WHERE device_id = ?1", params![device_id])?;
        // The pool this upsert would leave behind, by URL: everyone
        // else's relays (this device's old rows are gone) plus the new
        // set. URLs, because each distinct URL is one watcher task
        // holding one WebSocket — this count IS the socket count.
        let mut pool: BTreeSet<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT relay_url FROM subscriptions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for (_, relay_url) in subs {
            pool.insert(relay_url.clone());
        }
        pool.remove(exempt_relay);
        if pool.len() > max_relays_global {
            // Dropping the transaction rolls everything back, the
            // signature and challenge claims included.
            return Err(Error::Capacity(format!(
                "the service watches at most {max_relays_global} third-party relay URLs and is full"
            )));
        }
        // Per-host, over the same post-upsert pool: no host may
        // accumulate more distinct URLs than the per-host cap, however
        // many devices contributed them. This is the path-amplification
        // bound — without it, one host's paths could fill the whole
        // URL-denominated global budget.
        let mut per_host: BTreeMap<&str, usize> = BTreeMap::new();
        for url in &pool {
            *per_host.entry(crate::ssrf::relay_host(url)).or_default() += 1;
        }
        if per_host.values().any(|&count| count > max_relays_per_host) {
            return Err(Error::Capacity(format!(
                "at most {max_relays_per_host} distinct relay URLs per host"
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
        let mut conn = self.conn.lock().unwrap();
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
        let mut conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
        let mut conn = self.conn.lock().unwrap();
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
}
