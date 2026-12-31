# Relay transport contract

## Status and scope

The implementation on the current `main` branch is an experimental, single-node, store-and-forward transport service. It accepts opaque binary envelopes created by clients and does not parse, decrypt, transform, or authenticate their contents.

This is transport infrastructure, not an end-to-end messaging protocol. It does not define user or device identity, key exchange, session establishment, a ratchet, forward secrecy, post-compromise security, MLS group state, or media transport. Transport sequence numbers are allocated by the relay; they are not client cryptographic counters and must not be used as evidence of protocol state.

## Trust boundaries

The service separates three bearer secrets:

- administrator token: create and revoke mailboxes;
- writer token: submit envelopes to one mailbox;
- reader token: poll and acknowledge messages in one mailbox.

A capability is a bearer secret. Possession grants the operation associated with that capability; it is not proof of a human identity or device identity. The relay stores SHA-256 digests of mailbox capabilities, not their original values. Writer and reader capabilities are independent, are generated from the operating system's cryptographic random source, and are returned only when the mailbox is created. The client must store them securely.

The administrator token is supplied through `SIRM_RELAY_ADMIN_TOKEN` and held in process memory. Use a randomly generated 43-character URL-safe token. It is not written to the relay database.

## HTTP API

All endpoints are under `/v1`. The service uses HTTP/1.1 and JSON for control responses. Message uploads use `application/octet-stream`. Clients must use origin-form request targets; non-origin request targets, fragments, oversized query strings, and query parameters on control routes are rejected. Only the polling endpoint accepts the documented `after` and `limit` query parameters.

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /v1/health` | none | Local process and SQLite health check |
| `GET /v1/capabilities` | none | API version and configured limits |
| `POST /v1/mailboxes` | administrator | Create mailbox and return one-time writer/reader tokens |
| `DELETE /v1/mailboxes/{mailbox_id}` | administrator | Revoke mailbox and delete queued records |
| `POST /v1/mailboxes/{mailbox_id}/messages` | writer | Submit one opaque envelope |
| `GET /v1/mailboxes/{mailbox_id}/messages?after=N&limit=N` | reader | Poll unacknowledged messages by relay sequence |
| `DELETE /v1/mailboxes/{mailbox_id}/messages/{sequence}` | reader | Acknowledge and remove stored envelope bytes |

Mailbox IDs are 128-bit lowercase hexadecimal values. Writer and reader tokens are 256-bit URL-safe random values. Each mailbox's credentials are independent.

### Create mailbox

Send an administrator-authenticated JSON request with an empty object:

    POST /v1/mailboxes
    Authorization: Bearer <administrator-token>
    Content-Type: application/json

    {}

The response contains the mailbox ID and the writer and reader tokens. The service does not provide a token-recovery endpoint. If credentials are lost or suspected to be exposed, revoke the mailbox and create a new one.

### Submit envelope

    POST /v1/mailboxes/{mailbox_id}/messages
    Authorization: Bearer <writer-token>
    Content-Type: application/octet-stream
    Idempotency-Key: <32 lowercase hexadecimal characters>

    <opaque binary envelope>

The writer capability is checked before the server reads the upload body. The body must be non-empty and no larger than the configured maximum envelope size. A new accepted envelope receives a monotonically increasing relay sequence and returns HTTP 202. An identical retry with the same idempotency key and bytes returns the original sequence. Reusing the key for different bytes returns HTTP 409.

The sequence number orders acceptance by this relay instance. It does not establish sender ordering, authenticity, freshness, or cryptographic replay protection.

### Poll and acknowledge

Polling returns only unacknowledged, unexpired messages after the supplied sequence. Envelopes are Base64-encoded in the JSON response. Acknowledgement removes the envelope bytes but preserves a bounded idempotency record until its TTL expires. Repeating an acknowledgement is harmless from the client's perspective; a message that is already acknowledged returns not found.

A command-line and HTTP operating guide, including mailbox creation, submission, polling, acknowledgement, revocation, storage, and deployment requirements, is available in [Operations Guide](OPERATIONS.md).

## Default resource limits

| Limit | Default |
|---|---:|
| Maximum binary envelope | 256 KiB |
| Maximum message records per mailbox | 1,000 |
| Maximum unacknowledged envelope bytes per mailbox | 64 MiB |
| Maximum global message records | 100,000 |
| Maximum global unacknowledged envelope bytes | 1 GiB |
| Maximum mailboxes | 10,000 |
| Message and idempotency-record TTL | 7 days |
| Mailbox TTL | 30 days |
| Maximum poll page | 100 records |
| Maximum query string | 2,048 characters |
| Concurrent HTTP request handlers | 32 |
| Maximum idle wait while reading a request body | 10 seconds |
| Maximum total request-body receive duration | 30 seconds |

Acknowledged idempotency records count toward record quotas until expiry, preventing unlimited tombstone growth. They no longer count toward pending envelope-byte quotas. Limits are code defaults in this experimental increment; there is no remote public configuration API.

## Storage and deployment

SQLite is configured for WAL journaling, full synchronous commits, foreign-key enforcement, secure deletion, and a bounded journal size. The database uses SQLite user_version 1; startup rejects unsupported future schema versions instead of opening the file with an incompatible schema. On POSIX systems, the database file must be mode `0600` and its parent directory must be mode `0700`; startup fails closed if an existing parent directory is accessible to group or other users. SQLite WAL/SHM sidecars inherit the protected database-directory boundary. Database files, WAL/SHM sidecars, filesystem snapshots, and backups contain sensitive routing and ciphertext metadata and must be protected and expired under an operational retention policy.

The service binds to loopback by default. It does not provide TLS termination, a public rate-limiting layer, a multi-node deployment mode, replication, or availability guarantees. A non-loopback deployment requires an independently configured TLS-terminating reverse proxy, network restrictions, request rate limits, secure logging, monitoring, and protected backups. Do not expose the development server directly to the public Internet.

## Explicit non-claims

The relay does not provide or claim:

- end-to-end encryption, authenticated encryption, or client key management;
- sender/device identity, account authentication, or access recovery;
- session key agreement, a ratchet, forward secrecy, or post-compromise security;
- message authenticity, cryptographic anti-replay, or protection against a malicious relay;
- group messaging, MLS, file transfer, or real-time audio/video transport;
- formal verification, independent security audit, production readiness, or certification.

The relay operator can observe mailbox identifiers, message sizes, timing, sequence metadata, and network addresses. The operator can delay, reorder, reject, or delete traffic. Client-side cryptography and independently reviewed session protocol design are prerequisites for sensitive communications.

## Version boundary

This code is the experimental relay transport included in the published `v0.2.0` release. The exact release snapshot is identified by the `v0.2.0` Git tag and archived under [Zenodo version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). It is not part of the `v0.1.0` Git tag or its Zenodo version archive; the published `v0.1.0` snapshot and its DOI remain unchanged. The current `main` branch may contain post-release maintenance beyond the tagged archive.
