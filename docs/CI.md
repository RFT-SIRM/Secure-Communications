# CI and Repository Checks

## Purpose

CI validates the repository baseline, experimental relay, and untagged client-side MLS prototype. Passing checks establish only the behavior exercised by those workflows; they do not establish that a complete end-to-end messaging product or production security boundary exists.

## GitHub Actions workflow

Workflow: [Repository CI](../.github/workflows/ci.yml)  
Security analysis: [CodeQL](../.github/workflows/codeql.yml)  
Release distributions: [Release assets](../.github/workflows/release-assets.yml)  
Experimental MLS client: [MLS client prototype](../.github/workflows/mls-client.yml)  
Identity lifecycle proofs: [Lean 4 formal model](../.github/workflows/identity-lifecycle-formal.yml)

Triggers:
- pushes to main;
- pull requests targeting main;
- version tags matching v*;
- manual workflow dispatch.

The workflow uses read-only repository permissions, does not require secrets, checks out source without persisting the GitHub token in the local Git configuration, and pins third-party actions to full commit SHAs.

## Validation matrix

The repository runs separate CodeQL analyses for Python and Rust on pushes and pull requests to main, on a weekly schedule, and on manual dispatch. Rust analysis uses CodeQL's supported no-build mode and installs the Rust 1.94.0 toolchain with rust-analyzer. The CodeQL actions are pinned to full commit SHAs.

The repository validation workflow runs on Ubuntu with Python 3.11, 3.12, 3.13, 3.14, and 3.15, plus macOS and Windows with Python 3.15. This covers the full Python-version matrix on Linux and a supported interpreter on the two other claimed desktop operating systems. For every matrix entry it:
- installs the package from the checked-out source;
- enforces a 10-second maximum idle wait and a 30-second total receive deadline for HTTP request bodies;
- checks the installed sirm-relay console entry point and dependency consistency;
- compiles the source and tests;
- runs the repository, storage, and HTTP unit tests;
- builds source and wheel distributions, verifies the source archive contains release-critical files;
- installs the built wheel into an isolated target directory and checks the CLI entry point.

The repository tests also validate README badges and SVG files, local documentation links, CITATION and Zenodo metadata, BUSL-1.1 parameters, Dependabot, CI permissions, action pinning, release-asset automation, and secret/local-data ignore rules.

## Rust MLS client validation

The workflow at [mls-client.yml](../.github/workflows/mls-client.yml) uses the toolchain pinned in `rust-toolchain.toml` and runs formatting, Clippy, crate tests, and runnable examples on Ubuntu, Windows, and macOS. The Windows job uses Strawberry Perl under PowerShell for the vendored OpenSSL build; Git Bash's preinstalled MSYS Perl lacks a required core module. It also runs a relay-backed two-member exchange on Ubuntu against a locally started instance of the Python relay. Persistent-profile tests cover SQLCipher whole-database page encryption, deterministic OpenMLS storage-key serialization, wrong-key rejection, profile identity binding and locking, POSIX permissions, and group/ratchet restoration across client shutdown and reopen. This is a prototype-level regression suite, not a protocol conformance suite or security audit. The same workflow has a separate Linux-only `swtpm` job that enables the optional `tpm2-tss-linux` feature, builds and lints the TSS-ESAPI adapter, and exercises a pre-provisioned NV counter against a software TPM. It also deletes and recreates the same NV public area on that simulator and checks the TCG-required higher first value for the same counter Name. This validates the TSS command path and simulator behavior only; it is not evidence of physical TPM identity, production hardware conformance, NV endurance, or production performance. The adapter is not integrated with `PersistentMlsClient`.

## Release distribution workflow

When a GitHub Release is published, the release-assets workflow checks out the exact release tag and verifies that the tag version matches `pyproject.toml`. It reruns the test suite, builds one source distribution and one wheel, verifies required source-archive contents, computes `SHA256SUMS`, and attaches the two distributions and checksum file to the GitHub Release. Its write permission is limited to the release job; the workflow does not overwrite existing assets.

## What CI does not prove

A passing unit/build run or a clean CodeQL result does not establish:
- that the MLS prototype is a complete client application or a production-ready E2EE system;
- a verified binding between a BasicCredential label and a real-world person/device;
- persistence integrity, secure key deletion, backup, or recovery;
- relay delivery-service interoperability or a complete membership-control state machine;
- post-quantum operation or interoperation with a final PQ MLS standard;
- cryptographic correctness, forward secrecy, or post-compromise security;
- protocol conformance or interoperability;
- formal verification of implementation code;
- absence of vulnerabilities or resistance to a malicious relay;
- an independent security audit or complete coverage of all vulnerability classes;
- safe public deployment or production readiness.

The relay is a single-node transport prototype. The MLS client has an experimental HTTP adapter and a CI-verified two-way exchange through this repository's relay, plus an encrypted persistent SQLite profile with restart/replay regression coverage. The default profile-opening API provisions its key through the native OS credential store; CI lifecycle tests use an in-process fake credential store and do not test a developer's host keyring. The OS store is not necessarily hardware-backed, SQLCipher does not detect rollback to an older valid snapshot, and backup/recovery/key rotation remain unimplemented. Authenticated device provisioning, complete membership control, independent interoperability, and security review remain outstanding.

## Release rule

The published `v0.2.0` release is identified by tag `acbfe124f9e928cb637ddb36f3783d1252609a2a` and archived under [Zenodo version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). Its CI run passed all seven configurations: Ubuntu/Python 3.11–3.15, Windows/Python 3.15, and macOS 26 Intel/Python 3.15. The published release-asset workflow also passed its test, build, archive-validation, and upload steps. Later maintenance on `main` does not alter the tagged or archived release snapshot.

For future releases, the exact commit proposed for a GitHub Release must have a successful full CI run and a completed CodeQL analysis. A successful CodeQL workflow run is not, by itself, evidence that the open-alert inventory is empty; high and critical findings must be reviewed and resolved or explicitly dispositioned before release.

## Identity and persistent-profile lifecycle formal models

The workflow at [identity-lifecycle-formal.yml](../.github/workflows/identity-lifecycle-formal.yml) builds the abstract IdentityLifecycle, ProfileLifecycle, and AnchorContract models with the Lean 4.37.1 toolchain and runs paranoid Lake checkers. It invokes the axiom audit separately for all three roots because the action auto-detects only the first Lean library by default. These checks cover formal declarations and stated transition proofs only. They do not validate a cryptographic authorization policy, platform key-store durability, TPM provisioning or NV-write endurance, SQLite filesystem synchronization, an external witness's consistency, runtime refinement, or the end-to-end protocol.
