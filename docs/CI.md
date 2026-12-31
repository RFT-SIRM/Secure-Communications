# CI and Repository Checks

## Purpose

This repository currently contains project documentation, licensing and citation metadata, and custom SVG badges. It does not yet contain a working messenger implementation. Accordingly, CI validates the repository baseline rather than claiming to test a running communications protocol.

## GitHub Actions workflow

Workflow: [Repository CI](../.github/workflows/ci.yml)

Triggers:
- pushes to main;
- pull requests targeting main;
- version tags matching v*;
- manual workflow dispatch.

The workflow uses read-only repository permissions, does not require secrets, and checks out source without persisting the GitHub token in the local Git configuration. Third-party actions are pinned to full commit SHAs.

## Validation matrix

The standard-library test suite runs on Python 3.11, 3.12, and 3.13.

It checks:
- presence and consistency of exactly ten custom README badges;
- SVG XML validity, canvas dimensions, and basic active-content restrictions;
- existence of local Markdown and HTML references;
- required CITATION.cff author, ORCID, license, and repository fields;
- .zenodo.json syntax and agreement on project author and license;
- required BUSL-1.1 license parameters and date format;
- minimal CI workflow permissions and use of pinned GitHub Actions;
- Dependabot configuration targeting main.

## What CI does not prove

A passing documentation workflow does not establish:
- that any messenger functionality exists;
- cryptographic correctness or security;
- protocol conformance or interoperability;
- formal verification of implementation code;
- absence of vulnerabilities;
- production readiness.

When source code is introduced, CI must be expanded to run the actual unit, integration, security, and build checks for that implementation. A passing documentation-only CI result must not be described as a security audit.

## Release rule

The exact commit proposed for a GitHub Release must have a successful Repository CI run. A tag must not be created from a commit whose validation is pending or failing.
