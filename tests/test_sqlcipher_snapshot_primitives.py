from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SqlcipherSnapshotPrimitiveTests(unittest.TestCase):
    def test_backup_feature_and_primitive_tests_are_registered(self) -> None:
        package = tomllib.loads(
            (ROOT / "crates" / "sirm-mls-client" / "Cargo.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(package["dependencies"]["rusqlite"]["features"], ["bundled-sqlcipher-vendored-openssl"])
        self.assertIn("backup", package["dev-dependencies"]["rusqlite"]["features"])

        rust_tests = (
            ROOT / "crates" / "sirm-mls-client" / "tests" / "sqlcipher_snapshot.rs"
        ).read_text(encoding="utf-8")
        for marker in (
            "sqlcipher_online_backup_copies_wal_state_to_a_database_with_a_distinct_key",
            "sqlcipher_export_rekeys_and_changes_page_size_while_preserving_metadata_explicitly",
            "Backup::new",
            "sqlcipher_export('snapshot')",
            "wal_autocheckpoint",
            "WRONG_KEY",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, rust_tests)

    def test_snapshot_primitive_document_keeps_runtime_security_boundary_explicit(self) -> None:
        document = (
            ROOT / "docs" / "SQLCIPHER_SNAPSHOT_PRIMITIVES.md"
        ).read_text(encoding="utf-8").lower()
        for marker in (
            "validation milestone only",
            "different 256-bit raw keys",
            "sqlcipher_export()",
            "user_version",
            "auto_vacuum",
            "no independent monotonic anchor",
            "no public security claim",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, document)
