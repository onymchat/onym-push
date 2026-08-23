# onym-push

Privacy-first push notification backends for Onym clients. One folder per
platform, mirroring `onym-moderation`:

- `apple/` — APNs backend for onym-ios (Rust, axum). Live.
- `google/` — FCM backend for onym-android. Not yet implemented.

## Design: relay watcher, not topics

Onym messages are recipient-addressed: the sender seals a copy per member and
publishes a kind-34113 Nostr event tagged with each recipient's *inbox tag*
(first 8 bytes hex of `SHA256("sep-inbox-v1" || inboxPublicKey)`). The group id
never appears on the wire. This service keeps that shape instead of inventing a
group-level topic table:

1. A device registers: its inbox tags, the relay URLs to watch for them, and
   its push token (encrypted in transit to this service's X25519 key, and at
   rest under a local storage key).
2. The service holds one WebSocket per registered relay and watches for events
   matching registered tags.
3. On a match it sends a **content-free** push — a fixed "New message" alert —
   after a random per-recipient jitter, with per-(device, tag) collapse.
   Message content, sender, and group never pass through this service or the
   platform push channel.

Senders never contact this service. Registration is authenticated the way the
moderation backend authenticates sessions: a fresh platform device attestation
(DeviceCheck on Apple) plus a single-use Ed25519 signature over a
domain-separated, length-prefixed payload. When attestation is configured, a
registration without one is refused — except in the development environment
(simulators cannot mint an attestation) or under an explicit operator opt-out
(`PUSH_ALLOW_NO_DEVICECHECK`). The signing key is verified and
then **discarded** — it is never stored, so registrations are not linkable to
identities.

## What the operator can and cannot learn

Cannot: message content, sender identity, group membership tables, user keys.

Can (residual, documented deliberately): the inbox-tag ↔ push-token mapping
(that is the service's one table); which relays a device registered; coarse
per-tag traffic timing, blurred by jitter and collapse. Be precise about the
blur: bursts inside the per-(device, tag) floor (`PUSH_MIN_INTERVAL_SECS`,
default 30s) collapse to one push, but messages spaced wider than the floor
each earn their own jittered push — the floor bounds resolution at normal
conversation cadence, it does not hide per-message timing below it. No request
IPs and no tags are written to logs at the default level.

Residual risk, accepted deliberately: registration abuse of the bounded global
relay pool. Be precise about what bounds it. A "device" here is
`sha256(apns_token)`, and nothing binds that token to the attested device — a
single genuine Apple device can mint unlimited fabricated tokens, each a fresh
device as far as the per-device caps can see. The per-device caps are therefore
hygiene against buggy clients, **not** a security bound — with one exception:
the per-device distinct-relay cap (`PUSH_MAX_RELAYS_PER_DEVICE`, default 8,
validated at boot to never exceed the global cap) does bound what any *single*
registration can add to the pool, so filling it takes many fabricated devices
rather than one request. Each cap is denominated in the unit it actually
bounds: the global cap (`PUSH_MAX_RELAYS_GLOBAL`, default 50) counts distinct
**URLs**, because the watcher holds one WebSocket per URL — it is the real
socket bound; the per-host cap (`PUSH_MAX_RELAYS_PER_HOST`, default 4) bounds
how many distinct URLs **one device** may register per host, so a device
cannot mint paths to multiply its own footprint — per device rather than
pool-wide, because a pool-wide count would let a handful of fabricated
registrations block every honest device from a popular host forever, while
cross-device path amplification stays bounded by the URL-denominated global
cap either way; the per-device cap counts distinct **hosts**. The arithmetic
nests: one device ≤ 8 hosts × ≤ 4 URLs/host = ≤ 32 URLs, inside a global pool
of ≤ 50 URLs. The actual
security bound remains the global relay cap plus required attestation: filling
the pool takes at least one genuine Apple device, and the pool can never exceed
its configured size. A
determined attested abuser can still fill the third-party-relay pool for
everyone. The degraded state is "no third-party relays for anyone" — service on
the default relay is unaffected. A capacity refusal consumes nothing: the
session signature stays unclaimed, so a legitimate retry of the identical
request succeeds once room exists. And a device the pool grew around is
grandfathered rather than starved: the global cap refuses an upsert only if it
would leave the pool both over the cap and larger than it already was, so a
pure refresh, a shrink, or a no-net-growth swap always succeeds — an over-cap
pool can only shrink or hold, never grow. The unauthenticated registration
surface itself sits behind a process-wide fixed-window rate limit
(`PUSH_REGISTER_RATE_LIMIT_PER_MIN`) — global rather than per-IP, because
these services never read or keep a client address; per-source limits belong
at the operator's edge.
