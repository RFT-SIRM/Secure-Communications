# CI and Repository Checks

## Purpose

CI validates both the repository baseline and the experimental relay implementation on the current main branch. It does not claim that a complete end-to-end messenger or session protocol exists.

## GitHub Actions workflow

Workflow: [Repository CI](../.github/workflows/ci.yml)  
Security analysis: [CodeQL](../.github/workflows/codeql.yml)  
Release distributions: [Release assets](../.github/workflows/release-assets.yml)

Triggers:
- pushes to main;
- pull requests targeting main;
- version tags matching v*;
- manual workflow dispatch.

The workflow uses read-only repository permissions, does not require secrets, checks out source without persisting the GitHub token in the local Git configuration, and pins third-party actions to full commit SHAs.

## Validation matrix

The repository also runs a separate CodeQL Python analysis on pushes and pull requests to main, on a weekly schedule, and on manual dispatch. The CodeQL action is pinned to a full commit SHA.

The repository validation workflow runs on Ubuntu with Python 3.11, 3.12, 3.13, 3.14, and 3.15, plus macOS and Windows with Python 3.15. This covers the full Python-version matrix on Linux and a supported interpreter on the two other claimed desktop operating systems. For every matrix entry it:
- installs the package from the checked-out source;
- enforces a 10-second maximum idle wait and a 30-second total receive deadline for HTTP request bodies;
- checks the installed sirm-relay console entry point and dependency consistency;
- compiles the source and tests;
- runs the repository, storage, and HTTP unit tests;
- builds source and wheel distributions, verifies the source archive contains release-critical files;
- installs the built wheel into an isolated target directory and checks the CLI entry point.

The repository tests also validate README badges and SVG files, local documentation links, CITATION and Zenodo metadata, BUSL-1.1 parameters, Dependabot, CI permissions, action pinning, release-asset automation, and secret/local-data ignore rules.

## Release distribution workflow

When a GitHub Release is published, the release-assets workflow checks out the exact release tag and verifies that the tag version matches `pyproject.toml`. It reruns the test suite, builds one source distribution and one wheel, verifies required source-archive contents, computes `SHA256SUMS`, and attaches the two distributions and checksum file to the GitHub Release. Its write permission is limited to the release job; the workflow does not overwrite existing assets.

## What CI does not prove

A passing unit/build run or a clean CodeQL result does not establish:
- end-to-end encryption or a secure session protocol;
- cryptographic correctness, forward secrecy, or post-compromise security;
- protocol conformance or interoperability;
- formal verification of implementation code;
- absence of vulnerabilities or resistance to a malicious relay;
- an independent security audit or complete coverage of all vulnerability classes;
- safe public deployment or production readiness.

The relay is a single-node transport prototype. Independent security review and the protocol-selection and client-implementation gates remain outstanding.

## Release rule

The published `v0.2.0` release is identified by tag `acbfe124f9e928cb637ddb36f3783d1252609a2a` and archived under [Zenodo version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). Its CI run passed all seven configurations: Ubuntu/Python 3.11–3.15, Windows/Python 3.15, and macOS 26 Intel/Python 3.15. The published release-asset workflow also passed its test, build, archive-validation, and upload steps. Later maintenance on `main` does not alter the tagged or archived release snapshot.

For future releases, the exact commit proposed for a GitHub Release must have a successful full CI run and a completed CodeQL analysis. A successful CodeQL workflow run is not, by itself, evidence that the open-alert inventory is empty; high and critical findings must be reviewed and resolved or explicitly dispositioned before release.
