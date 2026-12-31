# CI and Repository Checks

## Purpose

CI validates both the repository baseline and the experimental relay implementation on the current main branch. It does not claim that a complete end-to-end messenger or session protocol exists.

## GitHub Actions workflow

Workflow: [Repository CI](../.github/workflows/ci.yml)

Triggers:
- pushes to main;
- pull requests targeting main;
- version tags matching v*;
- manual workflow dispatch.

The workflow uses read-only repository permissions, does not require secrets, checks out source without persisting the GitHub token in the local Git configuration, and pins third-party actions to full commit SHAs.

## Validation matrix

The workflow runs on Python 3.11, 3.12, and 3.13. For every matrix entry it:
- installs the package from the checked-out source;
- compiles the source and tests;
- runs the repository, storage, and HTTP unit tests;
- builds source and wheel distributions;
- installs the built wheel into an isolated target directory and checks the CLI entry point.

The repository tests also validate README badges and SVG files, local documentation links, CITATION and Zenodo metadata, BUSL-1.1 parameters, Dependabot, CI permissions, action pinning, and secret/local-data ignore rules.

## What CI does not prove

A passing run does not establish:
- end-to-end encryption or a secure session protocol;
- cryptographic correctness, forward secrecy, or post-compromise security;
- protocol conformance or interoperability;
- formal verification of implementation code;
- absence of vulnerabilities or resistance to a malicious relay;
- safe public deployment or production readiness.

The relay is a single-node transport prototype. Independent security review and the protocol-selection and client-implementation gates remain outstanding.

## Release rule

The exact commit proposed for a GitHub Release must have a successful CI run for that commit. The unreleased 0.2.0.dev0 package on main is separate from the archived v0.1.0 snapshot.
