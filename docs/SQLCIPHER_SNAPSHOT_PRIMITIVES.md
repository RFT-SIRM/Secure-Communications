# SQLCipher Snapshot Primitives

## Status

**Validation milestone only.** This document records integration tests for the SQLCipher primitives available in the pinned Rust client build. It does not add a backup, restore, key-rotation, anti-rollback, or crash-recovery feature to `PersistentMlsClient`.

## Verified operations

The integration tests in `crates/sirm-mls-client/tests/sqlcipher_snapshot.rs` exercise two separate SQLCipher paths:

1. **Online Backup API, same cipher settings:** an encrypted source in WAL mode is copied to an already-open encrypted destination connection. The source and destination use different 256-bit raw keys, while retaining the same SQLCipher page/KDF settings. The test verifies that WAL-visible rows are present after closing and reopening the destination with its own key, and that a wrong key is rejected. It uses rusqlite's low-level `Backup::new` API so the destination connection can be keyed before the backup begins.
2. **`sqlcipher_export()`, changed cipher settings:** an encrypted source is attached to a separately keyed destination database. The test changes the destination page size from the source default to 8192 bytes, exports the schema and data, explicitly restores `user_version`, detaches, and reopens the destination with its new key and page-size setting. It verifies both the copied payload and wrong-key rejection.

The `rusqlite` `backup` feature is enabled only as a dev-dependency, so the low-level backup API is not enabled in ordinary application builds. The convenience `Connection::backup(path)` opens the destination itself; it is not used here because the destination must be explicitly opened and keyed first.

## Selection rule for future implementation

- Use the low-level Online Backup API only when source and destination are SQLCipher databases with compatible cipher settings. The snapshot destination must be opened with its own key before the backup is run.
- Use SQLCipher `ATTACH ... KEY ...` plus `sqlcipher_export()` when the destination must use different SQLCipher settings, such as a different page size or compatibility profile.
- Explicitly preserve database-level PRAGMAs not copied by `sqlcipher_export()`. In particular, SQLCipher documents that `user_version` and `auto_vacuum` are not copied automatically. Any required schema/application metadata must be checked after export.
- Never copy `mls-state.sqlite3` alone while the live profile is in WAL mode. A snapshot must include the complete committed database state, not an arbitrary main-file image.

These tests establish behavior for the SQLCipher library compiled in CI, not for every SQLCipher build, cipher-compatibility profile, filesystem, or target device. A future implementation must keep cipher settings explicit and test the exact production build.

## Runtime boundaries that remain open

The current persistent MLS client still commits each state transition in place and has no independent monotonic anchor, staged profile database, durable per-operation journal, result outbox, atomic profile publication, or startup recovery routine. The profile lock is held for the client lifetime, but this alone does not provide crash consistency across an external anchor and filesystem publication.

These tests do not establish:

- safe staging and publication of a live MLS profile;
- crash recovery at every journal/anchor/filesystem boundary;
- file and parent-directory durability across Windows, macOS, and Linux;
- prevention of plaintext temporary-file leakage;
- backup encryption envelope, user recovery authorization, or device revocation;
- production anti-rollback protection.

No public security claim should be made from these primitive tests alone.

## References

- rusqlite 0.41.0, `Connection::backup`: https://docs.rs/rusqlite/0.41.0/rusqlite/struct.Connection.html
- SQLCipher API, `ATTACH`, `sqlcipher_export()`, and encryption settings: https://www.zetetic.net/sqlcipher/sqlcipher-api/
- SQLite Online Backup API: https://www.sqlite.org/backup.html
