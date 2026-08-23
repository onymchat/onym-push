# onym-push apple

APNs backend for onym-ios. See the repo root README for the design;
this file covers what is specific to running the service.

## What it holds, and what it refuses to hold

One table maps `device_id` (a hash of the APNs token) to the token
encrypted at rest, plus the inbox tags and relay URLs the device asked
to watch. The user key that signs a registration is verified and
discarded. No IPs, no identities, no message content — and tags appear
in logs only at debug level. Refused requests log only their error
code; the detail (which quotes the client's own strings — tags, relay
URLs) goes to the response body alone.

## Endpoints

- `GET /healthz`
- `GET /v1/registration-key` — the X25519 key clients encrypt their
  APNs token to (`x25519-aes-256-gcm-v1`, HKDF salt
  `onym-push-token-v1`).
- `POST /v1/register` — replace-all upsert of a device's subscription
  set. Authenticated by a single-use Ed25519 session signature
  (context `onym-push-register-v1`, mirrored byte-for-byte by
  `PushRegistrationPayload.swift`) plus a fresh DeviceCheck token when
  configured. With DeviceCheck configured, a request without a
  `deviceToken` is refused unless `PUSH_DEVICECHECK_ENV=development`
  (simulators cannot mint a token) or the operator sets
  `PUSH_ALLOW_NO_DEVICECHECK=true`. The signature is claimed
  single-use only after every other check passes, so a transient
  refusal (capacity, relay resolution) leaves the request
  resubmittable as-is.
- `POST /v1/unregister` — idempotent delete, same session shape
  (context `onym-push-unregister-v1`), no DeviceCheck required.

Registered relay URLs are an SSRF surface (the watcher opens outbound
WebSockets to them): `wss` only, FQDN hosts on port 443, and every
resolved address must be globally routable — re-checked at every
connect, not just at registration.

Relay capacity is counted by distinct **host**: the global pool cap
(`PUSH_MAX_RELAYS_GLOBAL`) and the per-device cap
(`PUSH_MAX_RELAYS_PER_DEVICE`, boot-validated to fit inside the global
cap) both ignore URL paths, so one host with many paths is one host of
budget. The default relay's host is exempt from both. See the root
README for why the per-device cap exists.

## Configuration

Run with no environment for the full usage text, or see
`Config::usage()` in `src/config.rs`. Everything is `PUSH_*`; the APNs
and DeviceCheck `.p8` keys arrive as a path or inline `\n`-escaped PEM,
exactly like the moderation backend.

## Schema discipline

`Store::migrate` creates tables with `CREATE TABLE IF NOT EXISTS` —
a no-op against an existing store. A column added to a definition
there must also be added additively (`ALTER TABLE ... ADD COLUMN`), or
it never reaches a deployment created by an earlier build.
