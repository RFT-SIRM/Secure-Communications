# Release and Zenodo Archival Plan

## Current status

The first versioned project baseline is 0.1.0, dated 31 December 2026. The GitHub tag and release identify the source snapshot; the published Zenodo archive is recorded under version DOI [10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337) and Concept DOI [10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336).

## Main branch after v0.1.0

The published v0.1.0 Git tag and Zenodo archive remain unchanged. The current main branch is prepared as the v0.2.0 release candidate, with package, citation, Zenodo metadata, and changelog aligned to that version. Its source is not part of the v0.1.0 archive and must not be described or cited using the v0.1.0 version DOI. The v0.2.0 Git tag, GitHub Release, and Zenodo version record remain pending publication.

## Continuous integration

The repository workflows run a seven-configuration matrix (Ubuntu with Python 3.11, 3.12, 3.13, 3.14, and 3.15; macOS and Windows with Python 3.15), alongside a separate CodeQL Python analysis. CI validates metadata and documentation, runs storage and HTTP regression tests, builds source and wheel distributions, verifies source archive contents, checks the installed console entry point and dependency consistency, and smoke-tests the wheel. Both required workflows must complete successfully for the exact commit being tagged.

## Release scope: 0.2.0 transport prototype

The planned 0.2.0 archive is an experimental, single-node relay-transport release. Its public claims are limited to bounded opaque-envelope storage and delivery, mailbox capabilities, expiry, idempotency, and the tested HTTP/SQLite behavior. It is not a functional end-to-end messaging alpha and must not be represented as a secure messenger or as a post-quantum messaging implementation.

The transport-only release gate is:
- exact release commit has a successful full CI matrix on the supported Python versions and operating systems;
- source and wheel distributions build; the installed console command and isolated wheel module entry point both run; the source archive contains the license, citation/Zenodo metadata, protocol/operations documentation, and test suite;
- relay contract, operations guide, threat model, README, changelog, and passport match the implemented code;
- request-body reads enforce both an idle timeout and a total receive deadline;
- no unreviewed runtime cryptographic dependency is introduced;
- the latest CodeQL result for the release commit has been reviewed and no unresolved critical/high finding remains in the relay release scope;
- release version, CFF, Zenodo metadata, and changelog are aligned in the release commit.

The functional messaging alpha gate below remains separate and is not satisfied by the 0.2.0 transport artifact. It requires a reviewed protocol implementation, client identity/device lifecycle, session state, and interoperability evidence.

## Release sequence

For each release:

1. Review the project passport, README, license, threat model, and protocol status.
2. Validate citation metadata and .zenodo.json.
3. Run documentation, link, and metadata checks.
4. Freeze the intended contents at a Git commit.
5. Create the version tag and GitHub Release from that exact commit only after its CI run has succeeded.
6. Confirm the release-assets workflow succeeds and attaches the source distribution, wheel, and `SHA256SUMS` to the published GitHub Release.
7. Ensure Zenodo GitHub integration archives that release.
8. Verify the Zenodo record, metadata, archived files, version DOI, and concept DOI.
9. Add the DOI links to README.md and PROJECT_PASSPORT.md in a subsequent commit.

## Next archive: v0.2.0

The next Zenodo record should describe the experimental relay transport release, not the earlier architecture-only baseline. Its description and files must match the exact v0.2.0 tag commit and include:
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
