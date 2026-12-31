# Security Policy

## Project maturity

The repository contains an experimental single-node opaque-envelope relay and an untagged Rust two-member MLS client with a bounded relay adapter and an experimental persistent SQLite profile. The client uses a classical MLS ciphersuite, not a post-quantum profile. Persistent profiles use SQLCipher whole-database page encryption and authentication. The API accepts an externally supplied key, but the development convenience wrapper reads an environment variable; an OS-backed key provider is not yet integrated. SQLCipher page authentication does not detect restoration of an older valid database snapshot, and backup/recovery remains unimplemented. Trusted device enrollment, full membership policy, independent interoperability, and security review remain outstanding. This is not a complete or production-ready messaging application or security boundary. Do not use it for sensitive, regulated, or production communications.

## Reporting a potential vulnerability

Do not publish private keys, credentials, personal data, exploit code, or operationally sensitive vulnerability details in public issues.

Use GitHub's private vulnerability reporting feature for this repository if it is enabled. If it is not enabled, open a public issue containing only a minimal request for a private reporting channel; do not include exploit details until a private channel is established.

No public security-response email address is designated in this repository.

## What to include in a report

When a private channel is available, include:
- affected commit, tag, or release;
- affected component and configuration;
- concise reproduction steps;
- impact and attacker prerequisites;
- logs or traces with secrets and personal data removed;
- any known workaround.

## Disclosure

The maintainers will assess the report, confirm the affected scope, and coordinate a fix and disclosure timeline where practical. Do not assume a vulnerability is fixed until a release or commit explicitly records the remediation.

## Security claims

The project does not claim that it is unbreakable, anonymous, independently audited, FIPS-validated, or immune to endpoint compromise, relay denial of service, or metadata analysis.
