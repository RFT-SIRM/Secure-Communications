# Release and Zenodo Archival Plan

## Current status

The first versioned project baseline is 0.1.0, dated 31 December 2026. The GitHub tag and release identify the source snapshot; the published Zenodo archive is recorded under version DOI [10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337) and Concept DOI [10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336).

## Main branch after v0.1.0

The published v0.1.0 Git tag and Zenodo archive remain unchanged. The current main branch contains an experimental relay implementation packaged as 0.2.0.dev0. That source is not part of the v0.1.0 archive and must not be described or cited using the v0.1.0 version DOI. A subsequent release requires its own Git tag, GitHub Release, metadata update, and Zenodo version record.

## Continuous integration

The GitHub Actions workflow at .github/workflows/ci.yml runs on pushes to main, pull requests targeting main, version tags matching v*, and manual dispatch. It validates repository metadata and documentation, runs source/storage/HTTP regression tests, builds the source and wheel distributions, and smoke-tests the wheel on Python 3.11, 3.12, and 3.13. A release candidate must have a successful run for the exact commit being tagged.

## Release sequence

For each release:

1. Review the project passport, README, license, threat model, and protocol status.
2. Validate citation metadata and .zenodo.json.
3. Run documentation, link, and metadata checks.
4. Freeze the intended contents at a Git commit.
5. Create the version tag and GitHub Release from that exact commit only after its CI run has succeeded.
6. Ensure Zenodo GitHub integration archives that release.
7. Verify the Zenodo record, metadata, archived files, version DOI, and concept DOI.
8. Add the DOI links to README.md and PROJECT_PASSPORT.md in a subsequent commit.

## First archive

The first Zenodo record should describe the versioned project architecture and protocol baseline and include:
- exact GitHub repository and release tag;
- release date and version;
- author name, ORCID, and RFT-SIRM affiliation;
- BUSL-1.1 license metadata;
- a concise description aligned with the archived architecture, protocol, and research scope;
- source archive and checksums as provided by the archive service.

## DOI handling

A DOI must never be guessed or inserted before Zenodo confirms the published record. Use the version-specific DOI for a particular archived release and the concept DOI for the project as a whole. Preserve the metadata and file set of each published version.

## Release gates before a functional alpha

A functional alpha requires, at minimum:
- reviewed relay contract and deployment boundary;
- approved threat model and protocol-selection record;
- implementation scope and explicit non-goals;
- automated tests for parser, relay state, session state machine, cryptographic integration, and key lifecycle;
- dependency and license review;
- reproducible build and provenance metadata;
- a security reporting channel;
- no critical or high unresolved security findings in the release scope.

## Production gate

No production-ready claim should be made before an independent security review of the actual implementation, documented remediation of findings, deployment and update-key review, and a public statement of what the review did and did not cover.
