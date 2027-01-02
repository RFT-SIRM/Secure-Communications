from __future__ import annotations

import json
import re
import tomllib
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"


class ReferenceCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.targets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in {"href", "src"} and value:
                self.targets.append(value)


def markdown_targets(path: Path) -> list[str]:
    source = path.read_text(encoding="utf-8")
    fence = chr(96) * 3
    source = "".join(source.split(fence)[::2])
    targets = [
        match.group(1).strip().split(maxsplit=1)[0].strip("<>")
        for match in re.finditer(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", source)
    ]
    parser = ReferenceCollector()
    parser.feed(source)
    targets.extend(parser.targets)
    return targets


def is_external(target: str) -> bool:
    parsed = urlsplit(target)
    return bool(parsed.scheme or parsed.netloc)


class RepositoryStructureTests(unittest.TestCase):
    def test_exactly_ten_badges_are_used_and_present(self) -> None:
        readme = README.read_text(encoding="utf-8")
        used = re.findall(r'<img\s+[^>]*src="(docs/badges/[^"]+\.svg)"', readme)
        available = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / "docs" / "badges").glob("*.svg"))

        self.assertEqual(len(used), 10, "README must display exactly ten project badges")
        self.assertEqual(len(set(used)), 10, "README badge paths must be unique")
        self.assertEqual(sorted(used), available, "Every badge asset must be used exactly once")

    def test_badges_are_valid_svg_with_consistent_dimensions(self) -> None:
        badge_dir = ROOT / "docs" / "badges"
        badges = sorted(badge_dir.glob("*.svg"))
        self.assertEqual(len(badges), 10)

        for badge in badges:
            with self.subTest(badge=badge.name):
                root = ET.parse(badge).getroot()
                self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
                self.assertEqual(root.attrib.get("width"), "168")
                self.assertEqual(root.attrib.get("height"), "34")
                self.assertEqual(root.attrib.get("viewBox"), "0 0 168 34")
                self.assertEqual(root.attrib.get("role"), "img")
                self.assertTrue(root.attrib.get("aria-label"))

                for element in root.iter():
                    for attribute, value in element.attrib.items():
                        self.assertFalse(attribute.lower().startswith("on"), f"Event attribute in {badge}")
                        if attribute.lower().endswith("href"):
                            self.assertFalse(
                                value.startswith(("http:", "https:", "//")),
                                f"External resource reference in {badge}",
                            )
                    self.assertNotEqual(element.tag.lower(), "{http://www.w3.org/2000/svg}script")

    def test_all_local_markdown_and_html_references_exist(self) -> None:
        markdown_files = sorted(ROOT.rglob("*.md"))
        missing: list[str] = []

        for source in markdown_files:
            for target in markdown_targets(source):
                if is_external(target) or target.startswith("#"):
                    continue
                parsed = urlsplit(target)
                if not parsed.path:
                    continue
                relative_path = unquote(parsed.path)
                resolved = (source.parent / relative_path).resolve()
                if not resolved.is_relative_to(ROOT.resolve()):
                    missing.append(f"{source.relative_to(ROOT)} -> path escapes repository: {target}")
                elif not resolved.exists():
                    missing.append(f"{source.relative_to(ROOT)} -> missing: {target}")

        self.assertEqual(missing, [], "\n".join(missing))

    def test_ci_badge_links_to_the_repository_workflow(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertIn('href=".github/workflows/ci.yml"', readme)
        self.assertIn('src="docs/badges/ci-workflow.svg"', readme)
        self.assertTrue((ROOT / ".github" / "workflows" / "ci.yml").is_file())

    def test_citation_metadata_has_author_orcid_and_license(self) -> None:
        citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        required = [
            "cff-version: 1.2.0",
            'title: "RFT-SIRM Secure Communications"',
            "type: software",
            'version: "0.2.0"',
            'date-released: "2026-12-31"',
            "family-names: Zaprudnov",
            "given-names: Evgeny",
            "email: evgeniyzaprudnov@gmail.com",
            "affiliation: RFT-SIRM",
            'orcid: "https://orcid.org/0009-0007-8052-390X"',
            "license: BUSL-1.1",
            'repository-code: "https://github.com/RFT-SIRM/Secure-Communications"',
        ]
        for item in required:
            with self.subTest(item=item):
                self.assertIn(item, citation)

    def test_zenodo_metadata_is_valid_and_consistent(self) -> None:
        metadata = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata.get("title"), "RFT-SIRM Secure Communications")
        self.assertEqual(metadata.get("upload_type"), "software")
        self.assertEqual(metadata.get("access_right"), "open")
        self.assertEqual(metadata.get("license"), "BUSL-1.1")
        self.assertEqual(metadata.get("version"), "0.2.0")
        self.assertIn("single-node", metadata.get("description", "").lower())
        self.assertIn("not a functional end-to-end messenger", metadata.get("description", "").lower())

        creators = metadata.get("creators")
        self.assertIsInstance(creators, list)
        self.assertEqual(len(creators), 1)
        self.assertEqual(creators[0].get("name"), "Zaprudnov, Evgeny")
        self.assertEqual(creators[0].get("affiliation"), "RFT-SIRM")
        self.assertEqual(creators[0].get("orcid"), "0009-0007-8052-390X")

    def test_release_metadata_and_changelog_match_project_version(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        version = project["project"]["version"]
        citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        metadata = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        passport = (ROOT / "docs" / "PROJECT_PASSPORT.md").read_text(encoding="utf-8")
        self.assertEqual(version, "0.2.0")
        self.assertIn(f'version: "{version}"', citation)
        self.assertEqual(metadata.get("version"), version)
        self.assertIn(f"## [{version}] - 2026-12-31", changelog)
        self.assertIn("| Version | 0.2.0 (published release; 2026-12-31) |", passport)
        self.assertIn("Zenodo version DOI (v0.2.0) | https://doi.org/10.5281/zenodo.25837363", passport)
        self.assertIn("## [0.1.0] - 2026-12-31", changelog)

    def test_published_v020_status_is_consistent_across_current_documents(self) -> None:
        paths = (
            README,
            ROOT / "docs" / "PROJECT_PASSPORT.md",
            ROOT / "docs" / "CI.md",
            ROOT / "docs" / "RELAY.md",
            ROOT / "docs" / "OPERATIONS.md",
            ROOT / "docs" / "RELEASE_PLAN.md",
        )
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                content = path.read_text(encoding="utf-8").lower()
                self.assertNotIn("release candidate", content)
                self.assertNotIn("pending publication", content)
                self.assertNotIn("zenodo record pending", content)
        passport = (ROOT / "docs" / "PROJECT_PASSPORT.md").read_text(encoding="utf-8")
        self.assertIn("10.5281/zenodo.25837363", passport)
        self.assertIn("10.5281/zenodo.25837363", README.read_text(encoding="utf-8"))

    def test_busl_parameters_are_complete_and_well_formed(self) -> None:
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(license_text.startswith("Business Source License 1.1\n"))
        self.assertIn("Licensor: Evgeny Zaprudnov", license_text)
        self.assertIn("Licensed Work: Secure Communications", license_text)
        self.assertIn("Additional Use Grant: None", license_text)
        self.assertIn("Change Date: 2030-12-31", license_text)
        self.assertIn("Change License: GNU General Public License version 2.0 or any later version (GPL-2.0-or-later)", license_text)
        self.assertIn("is not an Open Source license.", license_text)
        self.assertIn("fourth anniversary of the first publicly available distribution", license_text)
        self.assertRegex(license_text, r"(?m)^Change Date: \d{4}-\d{2}-\d{2}$")

    def test_ci_has_minimal_permissions_and_pinned_actions(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("  push:", workflow)
        self.assertIn("  pull_request:", workflow)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertRegex(workflow, r"(?m)^permissions:\n  contents: read$")
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("secrets.", workflow)

        checkout = re.search(r"uses:\s+actions/checkout@([0-9a-f]{40})", workflow)
        setup_python = re.search(r"uses:\s+actions/setup-python@([0-9a-f]{40})", workflow)
        self.assertIsNotNone(checkout, "actions/checkout must be pinned to a full commit SHA")
        self.assertIsNotNone(setup_python, "actions/setup-python must be pinned to a full commit SHA")

    def test_dependabot_targets_main_and_tracks_github_actions(self) -> None:
        config = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        self.assertIn("version: 2", config)
        self.assertIn("package-ecosystem: github-actions", config)
        self.assertIn("target-branch: main", config)
        self.assertIn("interval: weekly", config)
        self.assertIn("package-ecosystem: cargo", config)
        self.assertIn("target-branch: main", config)

    def test_sensitive_local_data_is_ignored(self) -> None:
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for entry in ("*.pem", "*.key", "*.p12", "*.seed", "*.secret", "*.token", "*.private", "*.egg-info/", ".env", "private-keys/", "backups/", "user-data/", "mls-profile.lock", "*-wal", "*-shm", "*-journal"):
            with self.subTest(entry=entry):
                self.assertIn(entry, ignore)

    def test_v020_published_release_is_transport_only_and_separate_from_v010_archive(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["name"], "sirm-secure-communications")
        self.assertEqual(project["project"]["version"], "0.2.0")
        self.assertEqual(project["project"].get("dependencies", []), [])
        self.assertTrue((ROOT / "src" / "sirm_relay" / "server.py").is_file())
        self.assertTrue((ROOT / "src" / "sirm_relay" / "store.py").is_file())
        relay_doc = (ROOT / "docs" / "RELAY.md").read_text(encoding="utf-8").lower()
        operations = (ROOT / "docs" / "OPERATIONS.md").read_text(encoding="utf-8").lower()
        self.assertIn("forward secrecy", relay_doc)
        self.assertIn("published `v0.2.0` release", relay_doc)
        self.assertIn("30 seconds", relay_doc)
        self.assertIn("sirm-relay serve", operations)
        self.assertIn("sirm_relay_admin_token", operations)
        self.assertIn("sqlite-consistent backup", operations)
        self.assertIn("30-second absolute receive deadline", operations)
        self.assertIn("bearer secret", relay_doc)
        readme = README.read_text(encoding="utf-8").lower()
        self.assertIn("separate from the earlier `v0.1.0` architecture baseline", readme)
        self.assertIn("10.5281/zenodo.25837363", readme)
        self.assertIn("`v0.2.0`", readme)
        self.assertIn("latest published release", readme.lower())
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("sirm-relay --help", workflow)
        self.assertIn("python -m pip check", workflow)
        self.assertIn("python -m unittest discover", workflow)
        self.assertIn("python -m build", workflow)
        self.assertIn("smoke-test the built wheel", workflow.lower())

    def test_experimental_mls_client_is_pinned_classical_and_bounded(self) -> None:
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        package = tomllib.loads(
            (ROOT / "crates" / "sirm-mls-client" / "Cargo.toml").read_text(encoding="utf-8")
        )
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        source = (ROOT / "crates" / "sirm-mls-client" / "src" / "lib.rs").read_text(encoding="utf-8")
        storage_source = (ROOT / "crates" / "sirm-mls-client" / "src" / "storage.rs").read_text(encoding="utf-8")
        relay_source = (ROOT / "crates" / "sirm-mls-client" / "src" / "relay.rs").read_text(encoding="utf-8")
        tests = (ROOT / "crates" / "sirm-mls-client" / "tests" / "two_party.rs").read_text(encoding="utf-8")
        persistent_tests = (ROOT / "crates" / "sirm-mls-client" / "tests" / "persistent_storage.rs").read_text(encoding="utf-8")
        example = (ROOT / "crates" / "sirm-mls-client" / "examples" / "two_party.rs").read_text(encoding="utf-8")
        relay_example = (ROOT / "crates" / "sirm-mls-client" / "examples" / "relay_two_party.rs").read_text(encoding="utf-8")
        docs = (ROOT / "docs" / "MLS_CLIENT_PROTOTYPE.md").read_text(encoding="utf-8").lower()
        workflow = (ROOT / ".github" / "workflows" / "mls-client.yml").read_text(encoding="utf-8")
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        readme = README.read_text(encoding="utf-8")

        self.assertIn("crates/sirm-mls-client", workspace["workspace"]["members"])
        self.assertEqual(package["package"]["rust-version"], "1.94.0")
        self.assertEqual(package["package"]["license"], "BUSL-1.1")
        self.assertEqual(package["dependencies"]["openmls"]["version"], "=0.10.0")
        self.assertEqual(package["dependencies"]["openmls_basic_credential"]["version"], "=0.7.0")
        self.assertEqual(package["dependencies"]["openmls_rust_crypto"]["version"], "=0.7.0")
        self.assertEqual(package["dependencies"]["openmls_traits"]["version"], "=0.7.0")
        self.assertEqual(package["dependencies"]["openmls_sqlite_storage"]["version"], "=0.4.0")
        self.assertEqual(package["dependencies"]["rusqlite"]["features"], ["bundled-sqlcipher-vendored-openssl"])
        self.assertIn("rusqlite", package["dependencies"])
        self.assertEqual(package["dependencies"]["fs2"], "=0.4.3")
        self.assertEqual(package["dependencies"]["rusqlite"]["version"], "=0.41.0")
        self.assertIn("derive", package["dependencies"]["serde"]["features"])
        self.assertEqual(package["dependencies"]["base64"], "=0.23.1")
        self.assertEqual(package["dependencies"]["serde_json"], "=1.0.158")
        self.assertEqual(package["dependencies"]["ureq"]["version"], "=3.6.1")
        self.assertEqual(package["dependencies"]["url"], "=2.5.9")
        self.assertEqual(package["dependencies"]["zeroize"], "=1.9.2")
        self.assertEqual(toolchain["toolchain"]["channel"], "1.94.0")
        self.assertIn("rustfmt", toolchain["toolchain"]["components"])
        self.assertIn("clippy", toolchain["toolchain"]["components"])
        self.assertNotIn("draft-ietf-mls-pq-ciphersuites", str(package))
        for marker in (
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "KeyPackageIn::tls_deserialize_exact",
            "ProtocolVersion::Mls10",
            "welcome.ciphersuite()",
            "welcome_sender()",
            "ProtocolMessage::PrivateMessage",
            "ContentType::Application",
            "MAX_MLS_MESSAGE_BYTES",
            "MAX_APPLICATION_MESSAGE_BYTES",
            "incoming application message exceeds",
            "rejects_authenticated_application_payloads_over_the_inbound_limit",
            "PersistentMlsClient",
            "SqliteJsonCodec",
            "SQLCipher",
            "open_with_key",
            "with_group_transaction",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        for marker in (
            "try_lock_exclusive",
            "cipher_version",
            "SELECT count(*) FROM sqlite_master",
            "PRAGMA key",
            "secure_delete",
            "SIRM_MLS_STORAGE_KEY_HEX",
        ):
            with self.subTest(storage_marker=marker):
                self.assertIn(marker, storage_source)
        for marker in (
            "two_members_exchange_authenticated_application_messages",
            "replayed_application_message_is_rejected",
            "public_control_messages_are_not_accepted_as_application_payloads",
            "tampered_key_package",
            "message_and_identity_bounds_are_enforced",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, tests)
        for marker in (
            "persistent_profiles_resume_group_state_and_ratchets_after_restart",
            "persistent_profile_rejects_identity_substitution",
            "profile_lock_prevents_concurrent_open",
            "persistent_profile_uses_private_posix_permissions",
            "persistent_database_is_encrypted_at_rest_and_requires_the_correct_key",
        ):
            with self.subTest(persistent_test=marker):
                self.assertIn(marker, persistent_tests)
        for marker in (
            "not post-quantum",
            "in-memory test provider",
            "persistent profile storage",
            "whole-database page encryption",
            "older, internally valid database snapshot",
            "authentication service",
            "delivery service",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, docs)
        for operating_system in ("ubuntu-latest", "windows-latest", "macos-26"):
            with self.subTest(operating_system=operating_system):
                self.assertIn(operating_system, workflow)
        self.assertIn("        os:\n          - ubuntu-latest", workflow)
        self.assertIn("          - macos-26", workflow)
        self.assertIn("name: MLS client tests (windows-latest)", workflow)
        self.assertIn("runs-on: windows-latest", workflow)
        self.assertIn("shell: pwsh", workflow)
        self.assertIn(
            "uses: shogo82148/actions-setup-perl@b61fd6db748050f91bedd4d72ad5e404b5177cc0",
            workflow,
        )
        self.assertIn("distribution: strawberry", workflow)
        self.assertIn("Locale::Maketext::Simple", workflow)
        self.assertNotIn("shell: ${{ matrix.shell }}", workflow)
        for command in (
            "cargo fmt --all -- --check",
            "cargo clippy --workspace --all-targets",
            "cargo test --workspace --all-targets",
        ):
            with self.subTest(command=command):
                self.assertIn(command, workflow)
        self.assertIn("recursive-include crates *.toml *.rs", manifest)
        self.assertIn("include Cargo.toml", manifest)
        self.assertIn("include rust-toolchain.toml", manifest)
        self.assertIn("include .github/workflows/mls-client.yml", manifest)
        self.assertIn("cargo run --package sirm-mls-client --example two_party", workflow)
        self.assertIn("MlsClient::new", example)
        self.assertIn("Hello from Alice", example)
        self.assertIn("Hello from Bob", example)
        for marker in ("max_redirects(0)", "http_status_as_error(false)", "MAX_RESPONSE_BYTES", "Zeroizing<String>", "MailboxWriter", "MailboxReader"):
            with self.subTest(relay_marker=marker):
                self.assertIn(marker, relay_source)
        self.assertIn("relay.send_envelope", relay_example)
        self.assertIn(".poll(mailbox, after, 1)", relay_example)
        self.assertIn("relay.acknowledge", relay_example)
        self.assertIn("relay_two_party", workflow)
        self.assertIn("sirm-relay serve", workflow)
        self.assertIn("cargo run --package sirm-mls-client --example two_party", docs)
        self.assertIn("MLS Client Prototype", readme)
        passport = (ROOT / "docs" / "PROJECT_PASSPORT.md").read_text(encoding="utf-8").lower()
        self.assertIn("two-member mls client", passport)
        self.assertIn("encrypted persistent sqlite profiles", passport)
        self.assertIn("sirm_mls_storage_key_hex", docs)
        self.assertIn("not part of the v0.2.0 archive", passport)


    def test_linux_tpm_anchor_transport_is_optional_and_fail_closed(self) -> None:
        package = tomllib.loads(
            (ROOT / "crates" / "sirm-mls-client" / "Cargo.toml").read_text(encoding="utf-8")
        )
        lib = (ROOT / "crates" / "sirm-mls-client" / "src" / "lib.rs").read_text(encoding="utf-8")
        anchor = (ROOT / "crates" / "sirm-mls-client" / "src" / "anchor.rs").read_text(encoding="utf-8")
        tpm_source = (ROOT / "crates" / "sirm-mls-client" / "src" / "anchor" / "tpm2_linux.rs").read_text(encoding="utf-8")
        tpm_tests = (ROOT / "crates" / "sirm-mls-client" / "tests" / "tpm2_linux.rs").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "mls-client.yml").read_text(encoding="utf-8")
        repository_ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        release_workflow = (ROOT / ".github" / "workflows" / "release-assets.yml").read_text(encoding="utf-8")
        prototype = (ROOT / "docs" / "TPM2_ANCHOR_PROTOTYPE.md").read_text(encoding="utf-8").lower()
        decisions = (ROOT / "docs" / "ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md").read_text(encoding="utf-8").lower()
        threat_model = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()
        readme = README.read_text(encoding="utf-8")

        self.assertIn("tpm2-tss-linux", package["features"])
        self.assertEqual(package["features"]["tpm2-tss-linux"], ["dep:tss-esapi"])
        linux_dependencies = package["target"]['cfg(target_os = "linux")']["dependencies"]
        self.assertEqual(linux_dependencies["tss-esapi"]["version"], "=7.7.0")
        self.assertTrue(linux_dependencies["tss-esapi"]["optional"])
        self.assertIn("pub mod anchor;", lib)
        self.assertIn(
            '#[cfg(all(target_os = "linux", feature = "tpm2-tss-linux"))]',
            anchor,
        )
        for marker in (
            "pub trait NvCounterTransport",
            "pub enum AnchorError",
            "OutcomeUnknown",
            "GenerationMismatch",
            "advance_exactly_one",
            "checked_add(1)",
        ):
            with self.subTest(anchor_marker=marker):
                self.assertIn(marker, anchor)
        for marker in (
            "nv_read_public",
            "NvIndexType::Counter",
            "HashingAlgorithm::Sha256",
            "attributes.orderly()",
            "attributes.written()",
            "attributes.auth_read()",
            "attributes.auth_write()",
            "NvAuth::NvIndex",
            "nv_increment",
            "connect_from_environment",
        ):
            with self.subTest(tpm_marker=marker):
                self.assertIn(marker, tpm_source)
        self.assertNotIn(".nv_define_space(", tpm_source)
        self.assertNotIn(".nv_undefine_space(", tpm_source)
        self.assertIn("nv name", prototype)
        self.assertIn("does not verify an endorsement key certificate", prototype)
        self.assertIn("not connected to persistentmlsclient", prototype)
        self.assertIn("outcomeunknown", prototype)
        self.assertIn("swtpm", tpm_tests.lower())
        self.assertIn("advance_exactly_one", tpm_tests)
        self.assertIn("SIRM_TEST_TPM2_EXPECTED_NAME_HEX", tpm_tests)
        self.assertIn("SIRM_TEST_TPM2_MIN_GENERATION", tpm_tests)
        self.assertIn("before > minimum", tpm_tests)
        self.assertNotIn("attributes.clear_stclear()", tpm_source)
        self.assertIn("tpm2_nvundefine", workflow)
        self.assertIn("SIRM_TEST_TPM2_EXPECTED_NAME_HEX", workflow)
        self.assertIn("SIRM_TEST_TPM2_MIN_GENERATION", workflow)
        self.assertGreaterEqual(
            workflow.count("cargo test -p sirm-mls-client --features tpm2-tss-linux"),
            2,
        )
        self.assertIn("deliberately does not reject tpma_nv_clear_stclear", prototype)
        self.assertIn("these statements are inconsistent", prototype)
        self.assertIn("cannot be rolled back by deleting it and redefining it", prototype)
        self.assertIn("greater than any value previously held", prototype)
        self.assertIn("TPM2_NV_NAME_HEX", tpm_tests)
        self.assertIn("previous_generation", workflow)
        self.assertIn("tpm-2.0-1.83-part-1-architecture.pdf#page=263", prototype)
        self.assertIn("tpm2-linux:", workflow)
        self.assertIn("libtss2-dev", workflow)
        self.assertIn("tpm2_nvdefine", workflow)
        workflow_commands = " ".join(workflow.replace("\\\n", " ").split())
        self.assertIn(
            "cargo test -p sirm-mls-client --features tpm2-tss-linux --test tpm2_linux",
            workflow_commands,
        )
        for source_path in (
            "crates/sirm-mls-client/src/anchor.rs",
            "crates/sirm-mls-client/src/anchor/tpm2_linux.rs",
            "crates/sirm-mls-client/tests/tpm2_linux.rs",
        ):
            with self.subTest(source_path=source_path):
                self.assertIn(f'"{source_path}"', repository_ci)
                self.assertIn(f'"{source_path}"', release_workflow)
        self.assertIn("linux-only tss-esapi 7.7.0 transport", decisions)
        self.assertIn("does not attest the physical tpm", threat_model)
        self.assertIn("experimental, optional linux tss-esapi transport", changelog)
        self.assertIn("docs/TPM2_ANCHOR_PROTOTYPE.md", readme)
        self.assertIn('"docs/TPM2_ANCHOR_PROTOTYPE.md"', repository_ci)
        self.assertIn('"docs/TPM2_ANCHOR_PROTOTYPE.md"', release_workflow)

    def test_mls_credential_pinning_binds_identity_label_to_signature_key(self) -> None:
        source = (ROOT / "crates" / "sirm-mls-client" / "src" / "lib.rs").read_text(encoding="utf-8")
        unit_tests = (ROOT / "crates" / "sirm-mls-client" / "tests" / "two_party.rs").read_text(encoding="utf-8")
        persistent_tests = (ROOT / "crates" / "sirm-mls-client" / "tests" / "persistent_storage.rs").read_text(encoding="utf-8")
        documentation = (ROOT / "docs" / "MLS_CLIENT_PROTOTYPE.md").read_text(encoding="utf-8").lower()
        for marker in (
            "pub struct MlsCredentialPin",
            "pub fn credential_pin(&self)",
            "peer_leaf.signature_key().as_slice()",
            "inviter_leaf.signature_key().as_slice()",
            "expected_peer.identity()",
            "expected_inviter.identity()",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        for marker in (
            "key_package_requires_matching_identity_and_signature_key",
            "welcome_requires_matching_identity_and_signature_key",
        ):
            with self.subTest(test=marker):
                self.assertIn(marker, unit_tests)
        self.assertIn("persistent_profiles_reject_credential_label_reuse_with_different_keys", persistent_tests)
        self.assertIn("does not authenticate that tuple", documentation)
        self.assertIn("does not implement an authentication service", documentation)

    def test_identity_device_enrollment_design_is_explicitly_unapproved(self) -> None:
        design = (ROOT / "docs" / "IDENTITY_AND_DEVICE_ENROLLMENT.md").read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()
        identity = (ROOT / "docs" / "IDENTITY_AND_KEY_MANAGEMENT.md").read_text(encoding="utf-8").lower()
        architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8").lower()

        self.assertIn("status: design proposal; not approved for implementation", design)
        for marker in (
            "out-of-band ceremony",
            "single-use request",
            "device revocation",
            "key transparency",
            "decisions required before implementation",
            "no code in the current mls prototype resolves these decisions",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, design)
        self.assertIn("identity_and_device_enrollment.md", identity)
        self.assertIn("identity_and_device_enrollment.md", architecture)
        self.assertIn("identity and device enrollment design record", changelog)

    def test_sqlcipher_profile_canonicalizes_directory_before_open(self) -> None:
        storage = (ROOT / "crates" / "sirm-mls-client" / "src" / "storage.rs").read_text(encoding="utf-8")
        self.assertIn("fn lock_profile(data_directory: &Path) -> Result<(File, PathBuf)>", storage)
        self.assertIn("fs::canonicalize(data_directory)", storage)
        self.assertIn("SQLITE_OPEN_NOFOLLOW", storage)
        self.assertIn("sqlcipher_profile_canonicalizes_symlinked_parent_directories_before_open", storage)

    def test_persistent_mls_profile_open_defaults_to_native_credential_store(self) -> None:
        source = (ROOT / "crates" / "sirm-mls-client" / "src" / "lib.rs").read_text(encoding="utf-8")
        start = source.index("impl PersistentMlsClient {")
        end = source.index("\nimpl<P> MlsClient", start)
        implementation = source[start:end]
        open_start = implementation.index("pub fn open(")
        development_doc = implementation.index(
            "/// Open or create a profile with an environment-supplied key for development only.",
            open_start,
        )
        default_open = implementation[open_start:development_doc]
        self.assertIn("Self::open_with_system_keyring(data_directory, identity)", default_open)
        self.assertNotIn("SIRM_MLS_STORAGE_KEY_HEX", default_open)
        self.assertIn("pub fn open_with_development_key(", implementation)
        self.assertIn("load_development_storage_key()", implementation)

    def test_protocol_selection_record_does_not_claim_an_implemented_session(self) -> None:
        decision = (ROOT / "docs" / "PROTOCOL_SELECTION.md").read_text(encoding="utf-8").lower()
        self.assertIn("no production end-to-end protocol implementation is approved", decision)
        self.assertIn("agpl-3.0", decision)
        self.assertIn("draft-ietf-mls-pq-ciphersuites-09", decision)
        self.assertIn("not a published rfc", decision)
        self.assertIn("persistentmlsclient", decision)
        self.assertIn("rollback", decision)
        threat_model = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8").lower()
        self.assertIn("sqlcipher", threat_model)
        self.assertIn("rollback to an older valid database snapshot", threat_model)
        readme = README.read_text(encoding="utf-8")
        self.assertIn("docs/PROTOCOL_SELECTION.md", readme)
        release_plan = (ROOT / "docs" / "RELEASE_PLAN.md").read_text(encoding="utf-8").lower()
        self.assertIn("experimental, single-node relay-transport release", release_plan)
        self.assertIn("not a functional end-to-end messaging alpha", release_plan)

    def test_ci_covers_supported_python_versions_and_operating_systems(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ${{ matrix.os }}", workflow)
        self.assertIn("os: ubuntu-latest", workflow)
        self.assertIn("os: macos-26-intel", workflow)
        self.assertIn("os: windows-latest", workflow)
        self.assertIn('python-version: "3.14"', workflow)
        self.assertEqual(workflow.count('python-version: "3.15"'), 3)
        self.assertGreaterEqual(workflow.count("shell: bash"), 4)
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        classifiers = project["project"]["classifiers"]
        self.assertIn("Programming Language :: Python :: 3.14", classifiers)
        self.assertIn("Programming Language :: Python :: 3.15", classifiers)

    def test_codeql_workflow_is_pinned_and_minimally_scoped(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
        self.assertIn("  push:", workflow)
        self.assertIn("  pull_request:", workflow)
        self.assertIn("  schedule:", workflow)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertIn("security-events: write", workflow)
        self.assertIn("name: Analyze ${{ matrix.language }}", workflow)
        self.assertIn("language: python", workflow)
        self.assertIn("language: rust", workflow)
        self.assertIn("build-mode: none", workflow)
        self.assertIn(
            "rustup toolchain install 1.94.0 --profile minimal --component rust-analyzer",
            workflow,
        )
        self.assertRegex(workflow, r"(?m)^permissions:\n  actions: read\n  contents: read\n  security-events: write$")
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertEqual(
            len(re.findall(r"uses:\s+github/codeql-action/(?:init|analyze)@([0-9a-f]{40})", workflow)),
            2,
        )
        self.assertRegex(
            workflow,
            r"uses:\s+actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        )


    def test_release_assets_workflow_is_tag_verified_and_scoped(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release-assets.yml").read_text(encoding="utf-8")
        repository_ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for source_path in (
            "crates/sirm-mls-client/src/storage.rs",
            "crates/sirm-mls-client/tests/persistent_storage.rs",
        ):
            with self.subTest(source_path=source_path):
                self.assertIn(f'"{source_path}"', repository_ci)
                self.assertIn(f'"{source_path}"', workflow)
        self.assertIn("release:", workflow)
        self.assertIn("types:", workflow)
        self.assertIn("- published", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("contents: write", workflow)
        self.assertIn("if: startsWith(github.event.release.tag_name, 'v')", workflow)
        self.assertIn("ref: ${{ github.event.release.tag_name }}", workflow)
        self.assertIn('expected = f"v{version}"', workflow)
        self.assertIn("python -m unittest discover", workflow)
        self.assertIn("python -m build --sdist --wheel", workflow)
        self.assertIn("SHA256SUMS", workflow)
        self.assertIn('gh release upload "$RELEASE_TAG"', workflow)
        self.assertNotIn("--clobber", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertRegex(
            workflow,
            r"uses:\s+actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        )
        self.assertRegex(
            workflow,
            r"uses:\s+actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        )


    def test_identity_lifecycle_formal_model_has_explicit_proof_boundaries(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "IdentityLifecycle.lean").read_text(encoding="utf-8")
        toolchain = (ROOT / "formal" / "identity-lifecycle" / "lean-toolchain").read_text(encoding="utf-8")
        lakefile = (ROOT / "formal" / "identity-lifecycle" / "lakefile.toml").read_text(encoding="utf-8")
        lake_manifest = json.loads((ROOT / "formal" / "identity-lifecycle" / "lake-manifest.json").read_text(encoding="utf-8"))
        workflow = (ROOT / ".github" / "workflows" / "identity-lifecycle-formal.yml").read_text(encoding="utf-8")
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "IDENTITY_AND_DEVICE_ENROLLMENT.md").read_text(encoding="utf-8").lower()
        model_docs = (ROOT / "docs" / "IDENTITY_LIFECYCLE_FORMAL_MODEL.md").read_text(encoding="utf-8").lower()
        verification = (ROOT / "docs" / "VERIFICATION_STRATEGY.md").read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()

        self.assertEqual(toolchain.strip(), "leanprover/lean4:v4.37.1")
        self.assertEqual(lake_manifest["name"], "SirmIdentityLifecycle")
        self.assertEqual(lake_manifest["packages"], [])
        self.assertIn('name = "IdentityLifecycle"', lakefile)
        for marker in (
            "inductive EnrollmentTransition",
            "inductive RevocationTransition",
            "enrollment_preserves_invariant",
            "revocation_preserves_invariant",
            "stale_enrollment_is_rejected",
            "expired_enrollment_is_rejected",
            "replayed_enrollment_nonce_is_rejected",
            "revoked_trust_is_absorbing",
            "PolicyApproval",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, model)
        self.assertNotRegex(model, r"\b(?:sorry|admit|axiom)\b")
        self.assertIn('lake-check: "paranoid"', workflow)
        self.assertIn("axiom-audit: true", workflow)
        self.assertIn("axiom-audit-root: ProfileLifecycle", workflow)
        self.assertIn("recursive-include formal *.lean *.toml", manifest)
        self.assertIn("formal/identity-lifecycle/lake-manifest.json", manifest)
        self.assertIn('"formal/identity-lifecycle/IdentityLifecycle.lean"', ci)
        self.assertIn("identity lifecycle formal model", design)
        self.assertIn("abstract authorization proposition", model_docs)
        self.assertIn("does not prove", model_docs)
        self.assertIn("identity lifecycle model", verification)
        self.assertIn("abstract lean 4 identity/device lifecycle model", changelog)



    def test_anti_rollback_anchor_contract_and_backup_decisions_are_explicit(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "AnchorContract.lean").read_text(encoding="utf-8")
        lakefile = (ROOT / "formal" / "identity-lifecycle" / "lakefile.toml").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "identity-lifecycle-formal.yml").read_text(encoding="utf-8")
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        release_workflow = (ROOT / ".github" / "workflows" / "release-assets.yml").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md").read_text(encoding="utf-8").lower()
        model_docs = (ROOT / "docs" / "IDENTITY_LIFECYCLE_FORMAL_MODEL.md").read_text(encoding="utf-8").lower()
        readme = README.read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()
        threat_model = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8").lower()

        self.assertIn('defaultTargets = ["IdentityLifecycle", "ProfileLifecycle", "AnchorContract", "MlsTransitionLifecycle"]', lakefile)
        for marker in (
            "inductive AnchorBackend",
            "def TrustedMonotonicGeneration",
            "strict_restore_requires_trusted_backend",
            "os_keyring_cannot_authorize_strict_restore",
            "local_file_cannot_authorize_strict_restore",
            "stale_snapshot_is_rejected",
            "substituted_profile_is_rejected",
            "inductive AdvanceCheckpoint",
            "anchor_advance_increments_generation",
            "unavailable_backend_cannot_advance_anchor",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, model)
        self.assertNotRegex(model, r"\b(?:sorry|admit|axiom)\b")
        self.assertIn("axiom-audit-root: AnchorContract", workflow)
        self.assertIn('"docs/ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md"', ci)
        self.assertIn('"formal/identity-lifecycle/AnchorContract.lean"', ci)
        for source_path in (
            "docs/ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md",
            "formal/identity-lifecycle/AnchorContract.lean",
        ):
            with self.subTest(source_path=source_path):
                self.assertIn(f'"{source_path}"', release_workflow)
        self.assertIn("age v1.4.0", design)
        self.assertIn("ml-kem-768", design)
        self.assertIn("128-bit random file key", design)
        self.assertIn("not an approved product backup profile", design)
        self.assertIn("cross-device restore is blocked", design)
        self.assertIn("anchorcontract.lean", model_docs)
        self.assertIn("anti-rollback and backup decision record", readme)
        self.assertIn("anti-rollback anchor and backup-format decision record", changelog)
        self.assertIn("no independently protected monotonic profile anchor is implemented", threat_model)


    def test_persistent_profile_lifecycle_model_has_fail_closed_boundaries(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "ProfileLifecycle.lean").read_text(encoding="utf-8")
        lakefile = (ROOT / "formal" / "identity-lifecycle" / "lakefile.toml").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "identity-lifecycle-formal.yml").read_text(encoding="utf-8")
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "PERSISTENT_PROFILE_LIFECYCLE.md").read_text(encoding="utf-8").lower()
        model_docs = (ROOT / "docs" / "IDENTITY_LIFECYCLE_FORMAL_MODEL.md").read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()

        self.assertIn('defaultTargets = ["IdentityLifecycle", "ProfileLifecycle", "AnchorContract", "MlsTransitionLifecycle"]', lakefile)
        for marker in (
            "inductive PrepareRotation",
            "inductive AdvanceRotationAnchor",
            "inductive PublishRotation",
            "inductive FinalizeRotation",
            "inductive CrashRecovery",
            "anchor_advance_makes_old_database_stale",
            "anchored_crash_without_durable_stage_fails_closed",
            "stale_snapshot_is_rejected",
            "backup_is_blocked_during_rotation",
            "recovery_required_profile_is_not_usable",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, model)
        self.assertNotRegex(model, r"\b(?:sorry|admit|axiom)\b")
        self.assertIn('lake-check: "paranoid"', workflow)
        self.assertIn("axiom-audit: true", workflow)
        self.assertIn('"docs/PERSISTENT_PROFILE_LIFECYCLE.md"', workflow)
        self.assertIn('"formal/identity-lifecycle/ProfileLifecycle.lean"', ci)
        self.assertIn("independently protected and monotonic", design)
        self.assertIn("recoveryrequired", design)
        self.assertIn("backup older than anchor", design)
        self.assertIn("profilelifecycle.lean", model_docs)
        self.assertIn("durability booleans are assumptions", model_docs)
        self.assertIn("persistent mls profile lifecycle design", changelog)

    def test_mls_ready_recovery_requires_profile_bound_exact_journal(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "MlsTransitionLifecycle.lean").read_text(encoding="utf-8")
        for transition in ("abortPreparedBeforeAnchor", "resolveUnknownUnchanged"):
            with self.subTest(transition=transition):
                start = model.index(f"| {transition}")
                next_transition = model.find("\n  | ", start + 1)
                block = model[start:] if next_transition == -1 else model[start:next_transition]
                self.assertIn("profileMatches : entry.profileCommitment = state.profileCommitment", block)
                self.assertIn("nextIsExact : entry.toGeneration = entry.fromGeneration + 1", block)

    def test_mls_ready_transition_theorem_requires_bound_exact_journal(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "MlsTransitionLifecycle.lean").read_text(encoding="utf-8")
        theorem_start = model.index("theorem ready_transition_from_prepared_or_recovery_requires_bound_exact_journal")
        theorem_end = model.find("\n\ntheorem ", theorem_start + 1)
        theorem = model[theorem_start:] if theorem_end == -1 else model[theorem_start:theorem_end]
        self.assertIn("state.phase = .prepared ∨ state.phase = .recoveryRequired", theorem)
        self.assertIn("entry.profileCommitment = state.profileCommitment", theorem)
        self.assertIn("entry.toGeneration = entry.fromGeneration + 1", theorem)

    def test_mls_transition_journal_model_has_fail_closed_visibility_boundaries(self) -> None:
        model = (ROOT / "formal" / "identity-lifecycle" / "MlsTransitionLifecycle.lean").read_text(encoding="utf-8")
        lakefile = (ROOT / "formal" / "identity-lifecycle" / "lakefile.toml").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "identity-lifecycle-formal.yml").read_text(encoding="utf-8")
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        release_workflow = (ROOT / ".github" / "workflows" / "release-assets.yml").read_text(encoding="utf-8")
        journal = (ROOT / "docs" / "MLS_TRANSITION_JOURNAL.md").read_text(encoding="utf-8").lower()
        profile_design = (ROOT / "docs" / "PERSISTENT_PROFILE_LIFECYCLE.md").read_text(encoding="utf-8").lower()
        model_docs = (ROOT / "docs" / "IDENTITY_LIFECYCLE_FORMAL_MODEL.md").read_text(encoding="utf-8").lower()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower()

        self.assertIn(
            'defaultTargets = ["IdentityLifecycle", "ProfileLifecycle", "AnchorContract", "MlsTransitionLifecycle"]',
            lakefile,
        )
        for marker in (
            "inductive TransitionStep",
            "writerLeaseHeld : Bool",
            "transition_preserves_exclusive_writer_lease",
            "| prepare",
            "| advanceAnchor",
            "| recordAnchorAdvance",
            "| publish",
            "| releaseResult",
            "| acknowledgeRelay",
            "| complete",
            "| anchorOutcomeUnknown",
            "| resolveUnknownUnchanged",
            "| resolveUnknownAdvanced",
            "| resolveUnknownUnexpected",
            "| resumePreparedAfterAnchorAdvance",
            "| failClosedAnchored",
            "result_release_requires_publication",
            "relay_acknowledgement_requires_publication",
            "failed_anchor_outcome_is_unavailable",
            "recovery_required_is_not_usable",
            "inbound_completion_requires_relay_ack",
            "inductive RetryDisposition",
            "structure CompletedOperation",
            "def retryDisposition",
            "def findCompletedOperation",
            "def CompletedOperationIdsUnique",
            "completedLedgerDurable : Bool",
            "applicationAcknowledged : Bool",
            "relayDeliveryAcknowledged : Bool",
            "credentialUpdateAcknowledged : Bool",
            "| acknowledgeApplication",
            "| acknowledgeOutboundDelivery",
            "| acknowledgeCredentialUpdate",
            "CredentialUpdateAcknowledgementRequired",
            "credential_rotation_completion_requires_peer_acknowledgement",
            "outbound_completion_requires_delivery_receipt",
            "acknowledged_inbound_retry_resumes_without_redelivery",
            "acknowledged_outbound_retry_resumes_without_redelivery",
            "transition_preserves_completed_operation_tombstones",
            "completedOperationIdIsFresh",
            "initialState_has_unique_completed_operation_ids",
            "transition_preserves_unique_completed_operation_ids",
            "nonUniqueCompletedLedger_fails_closed",
            "inbound_relay_acknowledgement_requires_application_ack",
            "outbound_delivery_receipt_requires_result_release",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, model)
        self.assertNotRegex(model, r"\b(?:sorry|admit|axiom)\b")
        self.assertIn("axiom-audit-root: MlsTransitionLifecycle", workflow)
        self.assertIn('"docs/MLS_TRANSITION_JOURNAL.md"', workflow)
        self.assertIn('"docs/MLS_TRANSITION_JOURNAL.md"', ci)
        self.assertIn('"formal/identity-lifecycle/MlsTransitionLifecycle.lean"', ci)
        self.assertIn('"docs/MLS_TRANSITION_JOURNAL.md"', release_workflow)
        self.assertIn('"formal/identity-lifecycle/MlsTransitionLifecycle.lean"', release_workflow)
        self.assertIn("does not persist this journal", profile_design)
        self.assertIn("recoveryrequired", journal)
        self.assertIn("older database must never be opened as current", journal)
        self.assertIn("already completed", journal)
        self.assertIn("unique completed-operation identifiers", journal)
        self.assertIn("consuming application has confirmed durable handling", journal)
        self.assertIn("it is not a proof that the existing rust client refines the model", model_docs)
        self.assertIn("abstract per-transition mls anchor-journal model", changelog)

if __name__ == "__main__":
    unittest.main()
