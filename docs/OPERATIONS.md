# Relay Operations Guide

## Scope

This guide applies to the experimental, single-node relay included in the unreleased 0.2.0 development line. It documents how to run and exercise the transport service. It does not configure a client cryptographic protocol or make this relay suitable for sensitive or production communications.

The service stores opaque binary envelopes created by clients. It does not encrypt, decrypt, authenticate, or interpret their contents.

## Requirements

- Python 3.11 or later.
- A supported operating system with SQLite from the Python standard library.
- A locally installed project package.
- An administrator token generated from a cryptographically secure random source.

The relay package has no third-party runtime dependencies. Build tooling is required only when installing from source.

## Install

From a checked-out source tree:

    python -m pip install .

Verify the command entry point:

    sirm-relay --help

## Generate and provide the administrator token

Generate a 256-bit URL-safe random token:

    python -c "import secrets; print(secrets.token_urlsafe(32))"

For a local shell-only test session, the following creates a fresh token directly in the environment without echoing the generated value:

    export SIRM_RELAY_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

For a managed service, inject the secret from the host's secret manager instead. Keep the token only in protected process configuration; do not put it in source control, ordinary shell scripts, command-line arguments, logs, support tickets, or CI output. The service requires exactly 43 URL-safe characters. The raw administrator token is held in process memory and is not stored in the relay database.

## Start locally

The default configuration listens only on loopback:

    sirm-relay serve --host 127.0.0.1 --port 8780

The default database location is:

    ~/.local/state/sirm-relay/relay.sqlite3

To use an explicit location:

    sirm-relay serve --host 127.0.0.1 --port 8780 --database /protected/state/relay.sqlite3

On POSIX systems, the database parent directory must be private (mode 0700) and the database file must be private (mode 0600). Startup fails closed if an existing parent directory or database file grants group/other access. Use a dedicated private state directory. Windows does not use POSIX mode bits; apply an equivalent filesystem ACL that restricts access to the service account.

Health endpoint:

    curl --fail-with-body --silent --show-error http://127.0.0.1:8780/v1/health

The health response is a process/database availability signal only. It is not a cryptographic health attestation.

## Create a mailbox

Create a mailbox using the administrator capability:

    curl --fail-with-body --silent --show-error \
      -X POST http://127.0.0.1:8780/v1/mailboxes \
      -H "Authorization: Bearer $SIRM_RELAY_ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      --data '{}'

The response contains:

- mailbox_id;
- writer_token;
- reader_token;
- creation and expiry timestamps.

The writer and reader tokens are independent 256-bit URL-safe bearer secrets. The API does not provide a token-recovery endpoint. Store them in a protected secret manager or client-side secure storage. Do not copy raw responses into tickets, chat logs, shell history, telemetry, or persistent plaintext files.

## Submit an opaque envelope

A client submits bytes that it has already prepared:

    curl --fail-with-body --silent --show-error \
      -X POST "http://127.0.0.1:8780/v1/mailboxes/$MAILBOX_ID/messages" \
      -H "Authorization: Bearer $WRITER_TOKEN" \
      -H "Content-Type: application/octet-stream" \
      -H "Idempotency-Key: $IDEMPOTENCY_KEY" \
      --data-binary @client-envelope.bin

Generate a key for a new logical submission with: `python -c "import secrets; print(secrets.token_hex(16))"`. IDEMPOTENCY_KEY must be a fresh 32-character lowercase hexadecimal value. A retry of the same submission must reuse both the idempotency key and the exact envelope bytes. Reusing the key with different bytes is rejected. A new accepted envelope returns HTTP 202; an identical retry returns the original sequence with HTTP 200.

The relay sequence orders acceptance by this relay instance. It is not a client message number, authentication proof, anti-replay counter, or cryptographic session state.

## Poll and acknowledge

Poll for unacknowledged envelopes:

    curl --fail-with-body --silent --show-error \
      "http://127.0.0.1:8780/v1/mailboxes/$MAILBOX_ID/messages?after=0&limit=50" \
      -H "Authorization: Bearer $READER_TOKEN"

The response contains Base64-encoded envelope bytes and relay metadata. Decode and process the envelope in the client using the client's selected protocol implementation. The relay cannot determine whether the envelope is valid or safe to open.

After the client has durably processed a message according to its own delivery policy, acknowledge the relay sequence:

    curl --fail-with-body --silent --show-error \
      -X DELETE "http://127.0.0.1:8780/v1/mailboxes/$MAILBOX_ID/messages/$SEQUENCE" \
      -H "Authorization: Bearer $READER_TOKEN"

Acknowledgement removes the stored envelope bytes but retains a bounded idempotency record until expiry. Do not acknowledge before the client has completed its own safe processing and persistence.

## Revoke a mailbox

The administrator can revoke a mailbox and delete its queued records:

    curl --fail-with-body --silent --show-error \
      -X DELETE "http://127.0.0.1:8780/v1/mailboxes/$MAILBOX_ID" \
      -H "Authorization: Bearer $SIRM_RELAY_ADMIN_TOKEN"

Revocation invalidates both mailbox capabilities. It cannot revoke plaintext or copies that a client has already received.

## Network and deployment boundary

The built-in HTTP server is intended for loopback development and testing. It does not provide TLS, a public rate-limiting layer, a hardened reverse-proxy configuration, multi-node replication, or availability guarantees.

Do not expose the built-in server directly to the public Internet. A non-loopback deployment requires an independently maintained TLS-terminating reverse proxy, firewall and network restrictions, request-rate limits, secure secret injection, protected logs, monitoring, and protected backups. The reverse proxy and its configuration are outside this repository's current implementation and require their own review.

The operator can observe network addresses, mailbox identifiers, envelope sizes, request timing, relay sequences, and delivery activity. The operator can delay, reorder, reject, or delete traffic. Request bodies have a 10-second maximum idle wait and a 30-second absolute receive deadline, in addition to the 256 KiB envelope limit.

## Database, backup, and retention

The service uses SQLite WAL mode with full synchronous commits, foreign-key enforcement, secure deletion, and a bounded journal size. The database, WAL/SHM sidecars, filesystem snapshots, and backups are sensitive data. Protect all of them with the same or stronger access controls as the database directory.

The configured message TTL is seven days and mailbox TTL is thirty days by default. Expired records are removed during authorized store operations and mailbox creation. There is no separate scheduled cleanup daemon in this version. Backups and snapshots need their own retention and deletion process; SQLite secure-delete does not erase historical copies or storage-device remanence.

Do not copy a live SQLite database file in isolation while WAL mode is active. Use a SQLite-consistent backup procedure and protect the resulting backup. Backup encryption, recovery, and key custody are operator responsibilities and are not implemented by this prototype.

## Operational checks

Before a controlled test deployment, confirm:

- the service listens only on the intended interface;
- the admin token is injected securely and never logged;
- the database parent directory and file permissions are private;
- reverse-proxy TLS and rate controls are independently configured for non-loopback deployments;
- backups include SQLite-consistent state and are encrypted/access-controlled;
- retention applies to database files, WAL/SHM, snapshots, backups, logs, and client-side copies;
- revoked or expired mailboxes are handled according to the documented semantics.

## Explicit non-claims

The relay does not provide end-to-end encryption, authenticated client identity, key exchange, a ratchet, forward secrecy, post-compromise security, MLS group messaging, encrypted backup, or real-time media protection. Those properties require a separately selected and implemented client protocol. See Protocol Selection and Threat Model.
