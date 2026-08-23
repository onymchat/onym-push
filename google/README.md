# onym-push google

FCM backend for onym-android. See the repo root README for the design;
this file covers what is specific to running the service. It is the
Android sibling of `apple/` — same relay watcher, same content-free
wakes, same registration shape — with FCM in place of APNs and Play
Integrity (challenge + `requestHash`) in place of DeviceCheck.

## What it holds, and what it refuses to hold

One table maps `device_id` (a hash of the FCM registration token) to
the token encrypted at rest, plus the inbox tags and relay URLs the
device asked to watch. The user key that signs a registration is
verified and discarded. No IPs, no identities, no message content —
and tags appear in logs only at debug level. Refused requests log only
their error code; the detail (which quotes the client's own strings —
tags, relay URLs, challenge purposes) goes to the response body alone.

## Endpoints

- `GET /healthz`
- `GET /v1/registration-key` — the X25519 key clients encrypt their
  FCM token to (`x25519-aes-256-gcm-v1`, HKDF salt
  `onym-push-token-v1` — the same salt as the Apple service on
  purpose: identical purpose, and separation is per-server-key and
  per-context). Be precise about what this envelope defends against:
  passive capture — a proxy buffer, a request log, a disk the TLS
  terminator writes — never sees the bare token. It does NOT defend
  against an active adversary who terminates TLS and serves a key of
  their own: this endpoint is unauthenticated by design, so a client
  cannot tell the operator's key from an interceptor's. That bound is
  accepted — the envelope is defense in depth behind TLS, not a
  substitute for it.
- `POST /v1/challenge` — body `{"purpose":"register"|"unregister"}`,
  answers `{"challenge","expiresAt"}`: base64 of 32 random bytes,
  single-use, valid `PUSH_CHALLENGE_TTL_SECS`. Unauthenticated by
  design (a challenge authorizes nothing by itself) and throttled: a
  fixed-window rate limit (`PUSH_CHALLENGE_RATE_LIMIT_PER_MIN`,
  default 600) and an outstanding-rows ceiling (the tighter bound in
  practice) both answer 429 with the `capacity` error code — retry
  shortly.
- `POST /v1/register` — replace-all upsert of a device's subscription
  set. Authenticated by a single-use Ed25519 session signature over a
  challenge-bearing payload (context `onym-push-android-register-v1`;
  the Kotlin client pins the fixtures in `fixtures/`), plus a fresh
  Play Integrity token when configured. The integrity token binds to
  the same payload through `requestHash` — Google echoes the hash the
  app passed to `setRequestHash`, and this service recomputes it from
  the transmitted fields. With Play Integrity configured, a request
  without an `integrityToken` is refused unless the operator sets
  `PUSH_ALLOW_NO_INTEGRITY=true`. The signature AND the challenge are
  claimed single-use only inside the final store transaction, after
  every other check passes, so a transient refusal (capacity, relay
  resolution) leaves the request resubmittable as-is.
- `POST /v1/unregister` — idempotent delete, same session shape
  (context `onym-push-android-unregister-v1`, challenge purpose
  `unregister`), no Play Integrity required: proving control of the
  token is enough authority to delete, and deletion is the harmless
  direction.

Errors are `{"error","message"}` with codes `bad_request`,
`signature_invalid`, `relay_invalid`, `capacity`, `internal_error`.
Bodies are camelCase, binary fields base64, timestamps RFC 3339 UTC at
second precision. Request bodies are capped at 64 KiB.

Registered relay URLs are an SSRF surface (the watcher opens outbound
WebSockets to them): `wss` only, FQDN hosts on port 443, and every
resolved address must be globally routable — re-checked at every
connect, not just at registration.

Relay capacity is three nested caps, each in the unit it actually
bounds. The global pool cap (`PUSH_MAX_RELAYS_GLOBAL`, default 50)
counts distinct **URLs** — the watcher holds one outbound WebSocket
per URL, so this cap is the socket bound. The per-device host cap
(`PUSH_MAX_RELAYS_PER_DEVICE`, default 8, boot-validated to fit inside
the global cap) counts distinct **hosts** one device may name. The
per-host cap (`PUSH_MAX_RELAYS_PER_HOST`, default 4) bounds the
distinct URLs **one device** may register per host — per device, not
pool-wide, deliberately: a pool-wide count would let four fabricated
registrations block every honest device from a popular host forever,
while cross-device path amplification stays bounded by the global URL
cap either way. One device therefore holds at most 8 hosts × 4
URLs/host = 32 URLs inside the 50-URL pool. The configured default
relay URL is exempt from all of them.

Both per-device caps are deterministic from the request alone and are
checked before the request is allowed to cost anything upstream (Play
Integrity, DNS). The global cap is checked inside the store
transaction — the only raceless place — and grandfathers devices the
pool grew around: an upsert is refused only if it would leave the pool
both over the cap and larger than it already was, so a well-behaved
device's periodic replace-all refresh (or a shrink, or a no-net-growth
swap) always succeeds. The invariant: an over-cap pool can only shrink
or hold, never grow.

Like `/v1/challenge`, the whole register/unregister surface sits
behind a process-wide fixed-window rate limit
(`PUSH_REGISTER_RATE_LIMIT_PER_MIN`, default 60; HTTP 429, code
`capacity`) — before it, an anonymous caller could use each request to
trigger an outbound Play Integrity call plus DNS lookups. The limiter
is global, not per-IP, on purpose: this service never reads or keeps a
client address, so per-source limiting belongs at the operator's edge
(Caddy), not here. See the root README for why the per-device cap
exists.

## The Play Integrity classifier

Five prerequisites, all required: fresh `timestampMillis` (within
`PUSH_PLAY_TOKEN_MAX_AGE_SECS`) with the expected `requestPackageName`
and a `requestHash` matching the recomputed payload hash;
`PLAY_RECOGNIZED` with the expected package; a signing-certificate
digest in `PUSH_PLAY_CERT_SHA256_DIGESTS`; `LICENSED`; and
`MEETS_DEVICE_INTEGRITY` — device integrity is the genuineness bound
the registration abuse-resistance story rests on; without it an
emulator farm passes every app-level check. Deliberately absent:
everything deviceRecall only (this service reads no device marks and
writes none). A token Google rejects (4xx from `decodeIntegrityToken`)
is refused as `signature_invalid`, never treated as valid.

Be honest about what the fifth prerequisite costs: a rooted device, a
custom ROM, or any device whose attestation is degraded below
`MEETS_DEVICE_INTEGRITY` is refused registration and gets no push.
That device is not cut off from messages — push is a wake, not the
transport; the client's own relay subscription replays everything on
app open — it just isn't woken. An operator who prefers
signature-only registration over that refusal has
`PUSH_ALLOW_NO_INTEGRITY`.

## The FCM wake

Data-only and content-free: `{"data":{"wake":"1"}}` with
`priority: high`, `ttl: 600s`, and a per-(device, tag) HKDF-derived
`collapse_key`. The client renders locally from its own relay
subscription; nothing else is handed to Google. A 404, an error body
carrying FCM's `UNREGISTERED` errorCode, or a client-error status
whose body names `UNREGISTERED`/`NOT_FOUND` deletes the registration
— on 429 and 5xx the raw-substring check is deliberately not trusted
(a load-balancer error page saying `NOT_FOUND` is not a verdict on
the token); those statuses earn one jittered retry, deferred further
when the response
carries a Retry-After (seconds form, capped at five minutes); 401/403
discard the cached OAuth bearer before the retry.

## Configuration

Run with no environment for the full usage text, or see
`Config::usage()` in `src/config.rs`. Everything is `PUSH_*`. ONE
Google service-account key (`PUSH_GOOGLE_SA_KEY_PATH` or `_JSON`)
serves both clients — FCM mints `firebase.messaging`-scoped bearers
from it and Play Integrity mints `playintegrity`-scoped ones — the way
one Apple .p8 can carry both the APNs and DeviceCheck capabilities.
Degraded modes are deliberate and lean toward silence: no FCM
credentials means register-only (no push is ever sent); no Play
credentials means registrations are accepted on the session signature
alone. A configured `PUSH_GOOGLE_SA_KEY_PATH` that does not exist
warns and falls through to the inline JSON rather than crash-looping a
deployment that intended to run keyless.

## Schema discipline

`Store::migrate` creates tables with `CREATE TABLE IF NOT EXISTS` —
a no-op against an existing store. A column added to a definition
there must also be added additively (`ALTER TABLE ... ADD COLUMN`), or
it never reaches a deployment created by an earlier build.
