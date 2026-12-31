# Changelog

All notable project changes are recorded here. Dates use ISO 8601.

## [Unreleased]
- Added a weekly and push/PR-triggered CodeQL analysis workflow for Python, pinned to a full action commit SHA with read-only repository permissions plus scoped security-events reporting.
- Added a source distribution integrity gate that checks release-critical documentation, metadata, source, and tests are included in the archive.
- Added explicit SQLite schema versioning and refusal to open databases with an unsupported future schema version.

- Added the relay operator guide with local setup, mailbox lifecycle, binary submission/poll/ack examples, database permissions, backup, retention, and deployment boundaries.
- Added an explicit SQLite schema version marker and fail-closed handling for unsupported future schema versions.
- Added CI checks for the installed console entry point, dependency consistency, and required files in the source distribution.

- Added the first experimental opaque-envelope relay service with SQLite-backed bounded queues.
- Added separate administrator, writer, and reader capabilities; mailbox revocation; idempotent enqueue; polling; acknowledgement; and message expiry.
- Added strict HTTP request framing, bounded request concurrency, capability prevalidation, and private local database creation.
- Added storage and HTTP regression tests, package metadata, and a Python 3.11–3.13 CI build/test matrix.
- Kept the relay separate from session cryptography and documented its transport-only security boundary.
- Fixed Windows portability in SQLite test connection cleanup and repository path assertions.
- Added a fixed total deadline for request-body reads to bound slow uploads and prevent a single connection from holding a relay worker indefinitely.

## [0.1.0] - 2026-12-31

- Established the RFT-SIRM Secure Communications project passport and versioned architecture baseline.
- Documented the system architecture, trust boundaries, protocol requirements, identity and device lifecycle, and threat model.
- Recorded the cryptographic profile and standards watch for ML-KEM-1024, ML-DSA-87, HKDF-SHA-256, AES-256-GCM, MLS, SFrame, and hybrid TLS key agreement.
- Defined the verification strategy and the integration boundaries for ARITHION, SIRM-Core, SIRM-Security, SIRM-Studio, and Lean 4.
- Added BUSL-1.1 licensing parameters, author attribution, ORCID citation metadata, and Zenodo archival metadata.
- Added ten custom SVG badges in the RFT-SIRM visual format.
- Added repository CI for documentation, metadata, local references, SVG validation, and release-policy checks across Python 3.11, 3.12, and 3.13.
- Added the release and archival procedure and weekly Dependabot updates for GitHub Actions.
