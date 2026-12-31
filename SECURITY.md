# Security Policy

## Project maturity

The repository contains an experimental single-node relay for opaque client-produced envelopes. It does not provide the end-to-end session protocol, client identity, a ratchet, forward secrecy, post-compromise security, or a complete messaging application. The relay prototype is not a production security boundary. Do not use it for sensitive, regulated, or production communications.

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
