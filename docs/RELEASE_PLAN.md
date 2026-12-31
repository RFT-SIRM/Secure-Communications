# Release and Zenodo Archival Plan

## Published releases

The project has two published versioned releases:

| Version | Git tag | Zenodo version DOI | Scope |
|---|---|---|---|
| 0.1.0 | [v0.1.0](https://github.com/RFT-SIRM/Secure-Communications/releases/tag/v0.1.0) | [10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337) | Architecture and protocol baseline |
| 0.2.0 | [v0.2.0](https://github.com/RFT-SIRM/Secure-Communications/releases/tag/v0.2.0) | [10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363) | Experimental single-node opaque-envelope relay transport |

The [Concept DOI 10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336) identifies the project across versions. The v0.1.0 tag and archive remain unchanged.

## Exact v0.2.0 release record

- Release date: 31 December 2026.
- Release commit: `acbfe124f9e928cb637ddb36f3783d1252609a2a`.
- CI: seven successful configurations — Ubuntu with Python 3.11, 3.12, 3.13, 3.14, and 3.15; macOS 26 Intel and Windows with Python 3.15.
- CodeQL: analysis workflow completed successfully for the release commit.
- Release distributions: source archive, wheel, and `SHA256SUMS` attached to the GitHub Release by the release-assets workflow.
- Zenodo: published v0.2.0 record with author, ORCID, RFT-SIRM affiliation, BUSL-1.1, and repository tag relation.

The CodeQL workflow result is not equivalent to an empty alert inventory. High- and critical-severity alerts must be reviewed separately; a successful analysis run alone does not establish that no unresolved alerts exist.

## Current main branch

The `v0.2.0` tag identifies the exact published source snapshot. The current `main` branch may contain post-release maintenance and untagged research increments, including the experimental MLS client prototype. Those changes are not part of the archived v0.2.0 record and must not be presented as if they were included in that release. Never move or rewrite a published version tag to include later maintenance. A future release must receive its own version, tag, GitHub Release, and Zenodo version DOI.

## Release scope: v0.2.0 transport prototype

The published v0.2.0 archive is an experimental, single-node relay-transport release. Its claims are limited to bounded opaque-envelope storage and delivery, mailbox capabilities, expiry, idempotency, and the tested HTTP/SQLite behavior. It is not a functional end-to-end messaging alpha and must not be represented as a secure messenger or as a post-quantum messaging implementation.

The relay does not implement end-to-end session cryptography, user/device identity, a ratchet, forward secrecy, post-compromise security, MLS group messaging, or real-time media. These remain separate implementation and review gates.

## Procedure for the next release

For each future release:

1. Review the project passport, README, license, threat model, protocol status, and exact implementation scope.
2. Validate `CITATION.cff`, `.zenodo.json`, package version, and changelog.
3. Run documentation, link, metadata, and regression checks.
4. Freeze the intended source at a Git commit.
5. Require a successful full CI matrix and inspect the CodeQL alert inventory for that exact commit.
6. Resolve or formally disposition high- and critical-severity findings in the release scope before publishing.
7. Create a new version tag and GitHub Release from the verified commit.
8. Confirm the release-assets workflow attaches one source archive, one wheel, and `SHA256SUMS`.
9. Verify the Zenodo record, metadata, archived files, version DOI, and concept DOI.
10. Add the confirmed DOI and release status to the README and project passport in a subsequent maintenance commit.

## Requirements before a functional messaging alpha

A functional alpha requires, at minimum:

- an approved, license-compatible one-to-one session implementation;
- authenticated user and device identity with enrolment, verification, rotation, and revocation;
- client-side session state, message-key evolution, replay and out-of-order handling;
- interoperability tests between independent client implementations;
- persistence, recovery, and device-lifecycle tests;
- dependency and license review;
- reproducible builds and provenance metadata;
- an adversarial security test plan and independent review of the integrated protocol;
- no unresolved critical or high security findings in the release scope.

## Production gate

No production-ready claim should be made before an independent security review of the actual implementation, documented remediation of findings, deployment and update-key review, operational readiness testing, and a public statement of what the review did and did not cover.
