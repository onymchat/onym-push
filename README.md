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
per-tag traffic timing, blurred by jitter and collapse. No request IPs and no
tags are written to logs at the default level.

Residual risk, accepted deliberately: registration abuse — a device spending
its per-device caps to crowd the bounded global relay pool — is bounded by
DeviceCheck (each abuser must be a genuine Apple device) and by the caps
themselves, not eliminated. A capacity refusal consumes nothing: the session
signature stays unclaimed, so a legitimate retry of the identical request
succeeds once room exists.
