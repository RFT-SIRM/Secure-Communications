"""SQLite-backed store for opaque client-produced message envelopes."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Iterator


_MAILBOX = re.compile(r"[0-9a-f]{32}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_IDEMPOTENCY = re.compile(r"[0-9a-f]{32}\Z")
_SQLITE_MAX = (1 << 63) - 1


class RelayError(Exception):
    """Base class for expected relay failures."""


class InvalidRequest(RelayError):
    """Request is outside the documented input bounds."""


class MailboxNotFound(RelayError):
    """Mailbox or bearer capability is absent, expired, or invalid."""


class IdempotencyConflict(RelayError):
    """An idempotency key was reused with different envelope bytes."""


class QueueFull(RelayError):
    """A configured queue limit has been reached."""


@dataclass(frozen=True)
class Limits:
    max_envelope_bytes: int = 256 * 1024
    max_messages_per_mailbox: int = 1000
    max_mailbox_bytes: int = 64 * 1024 * 1024
    max_global_messages: int = 100_000
    max_global_bytes: int = 1024 * 1024 * 1024
    max_mailboxes: int = 10_000
    message_ttl_seconds: int = 7 * 24 * 60 * 60
    mailbox_ttl_seconds: int = 30 * 24 * 60 * 60
    max_page_size: int = 100
    busy_timeout_ms: int = 5000

    def __post_init__(self) -> None:
        for value in self.__dict__.values():
            if type(value) is not int or value <= 0:
                raise ValueError("all relay limits must be positive integers")
        if self.max_envelope_bytes > self.max_mailbox_bytes:
            raise ValueError("envelope limit exceeds mailbox byte limit")
        if self.message_ttl_seconds > self.mailbox_ttl_seconds:
            raise ValueError("message TTL exceeds mailbox TTL")
        if self.max_page_size > 1000:
            raise ValueError("page size limit exceeds 1000")


@dataclass(frozen=True)
class Credentials:
    mailbox_id: str
    writer_token: str
    reader_token: str
    created_at: int
    expires_at: int


@dataclass(frozen=True)
class Delivery:
    sequence: int
    duplicate: bool
    expires_at: int


@dataclass(frozen=True)
class Message:
    sequence: int
    envelope: bytes
    created_at: int
    expires_at: int


class RelayStore:
    """Bounded, transactional SQLite storage with per-operation connections."""

    def __init__(
        self,
        database: str | os.PathLike[str],
        *,
        limits: Limits | None = None,
        clock=time.time,
    ) -> None:
        self.database = Path(database).expanduser().resolve()
        self.limits = limits or Limits()
        self._clock = clock
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            directory_mode = self.database.parent.stat().st_mode & 0o777
            if directory_mode & 0o077 or directory_mode & 0o700 != 0o700:
                raise PermissionError(
                    f"database directory must be private (mode 0700): {self.database.parent}"
                )
        try:
            fd = os.open(
                self.database,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(fd)
        if os.name == "posix":
            database_mode = self.database.stat().st_mode & 0o777
            if database_mode != 0o600:
                raise PermissionError(f"database must be private (mode 0600): {self.database}")
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(
            self.database,
            timeout=self.limits.busy_timeout_ms / 1000,
            isolation_level=None,
        )
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute(f"PRAGMA busy_timeout = {self.limits.busy_timeout_ms}")
        con.execute("PRAGMA synchronous = FULL")
        con.execute("PRAGMA journal_size_limit = 67108864")
        con.execute("PRAGMA secure_delete = ON")
        con.execute("PRAGMA trusted_schema = OFF")
        return con

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield con
            con.commit()
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

    def _initialize(self) -> None:
        con = self._connect()
        try:
            schema_version = con.execute("PRAGMA user_version").fetchone()[0]
            if schema_version not in (0, 1):
                raise RuntimeError(
                    f"unsupported relay database schema version: {schema_version}"
                )
            con.execute("PRAGMA journal_mode = WAL")
            con.execute("PRAGMA synchronous = FULL")
            con.execute("PRAGMA journal_size_limit = 67108864")
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS mailboxes (
                    mailbox_id TEXT PRIMARY KEY,
                    writer_hash BLOB NOT NULL,
                    reader_hash BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    next_sequence INTEGER NOT NULL CHECK(next_sequence >= 1)
                );
                CREATE TABLE IF NOT EXISTS messages (
                    mailbox_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence >= 1),
                    idempotency_key TEXT NOT NULL,
                    envelope BLOB,
                    envelope_hash BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0
                        CHECK(acknowledged IN (0, 1)),
                    PRIMARY KEY(mailbox_id, sequence),
                    UNIQUE(mailbox_id, idempotency_key),
                    FOREIGN KEY(mailbox_id)
                        REFERENCES mailboxes(mailbox_id) ON DELETE CASCADE,
                    CHECK(
                        (acknowledged = 0 AND envelope IS NOT NULL) OR
                        (acknowledged = 1 AND envelope IS NULL)
                    )
                );
                CREATE INDEX IF NOT EXISTS messages_pending
                    ON messages(mailbox_id, acknowledged, sequence);
                CREATE INDEX IF NOT EXISTS messages_expiry
                    ON messages(expires_at);
                """
            )
            if schema_version == 0:
                con.execute("PRAGMA user_version = 1")
        finally:
            con.close()

    @staticmethod
    def _digest(token: str) -> bytes:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise MailboxNotFound("mailbox or capability not found")
        return hashlib.sha256(token.encode("ascii")).digest()

    @staticmethod
    def _check_mailbox(mailbox_id: str) -> None:
        if not isinstance(mailbox_id, str) or not _MAILBOX.fullmatch(mailbox_id):
            raise MailboxNotFound("mailbox or capability not found")

    def _now(self) -> int:
        value = int(self._clock())
        if value < 0 or value > _SQLITE_MAX:
            raise RuntimeError("system clock is outside supported timestamp range")
        return value

    @staticmethod
    def _prune(con: sqlite3.Connection, now: int) -> None:
        con.execute("DELETE FROM messages WHERE expires_at <= ?", (now,))
        con.execute("DELETE FROM mailboxes WHERE expires_at <= ?", (now,))

    def _authorized(
        self,
        con: sqlite3.Connection,
        mailbox_id: str,
        token: str,
        role: str,
        now: int,
    ) -> sqlite3.Row:
        self._check_mailbox(mailbox_id)
        digest = self._digest(token)
        columns = {"writer": "writer_hash", "reader": "reader_hash"}
        try:
            column = columns[role]
        except KeyError as exc:
            raise ValueError("unsupported mailbox capability role") from exc
        row = con.execute(
            "SELECT * FROM mailboxes WHERE mailbox_id = ? AND expires_at > ?",
            (mailbox_id, now),
        ).fetchone()
        if row is None or not hmac.compare_digest(bytes(row[column]), digest):
            raise MailboxNotFound("mailbox or capability not found")
        return row

    def create_mailbox(self) -> Credentials:
        now = self._now()
        if now > _SQLITE_MAX - self.limits.mailbox_ttl_seconds:
            raise RuntimeError("mailbox expiry exceeds supported timestamp range")
        mailbox_id = secrets.token_hex(16)
        writer = secrets.token_urlsafe(32)
        reader = secrets.token_urlsafe(32)
        with self._transaction(write=True) as con:
            self._prune(con, now)
            count = con.execute("SELECT COUNT(*) FROM mailboxes").fetchone()[0]
            if count >= self.limits.max_mailboxes:
                raise QueueFull("mailbox registry capacity reached")
            con.execute(
                """INSERT INTO mailboxes
                   (mailbox_id, writer_hash, reader_hash, created_at, expires_at, next_sequence)
                   VALUES (?, ?, ?, ?, ?, 1)""",
                (
                    mailbox_id,
                    self._digest(writer),
                    self._digest(reader),
                    now,
                    now + self.limits.mailbox_ttl_seconds,
                ),
            )
        return Credentials(
            mailbox_id, writer, reader, now, now + self.limits.mailbox_ttl_seconds
        )

    def authorize_writer(self, mailbox_id: str, token: str) -> None:
        now = self._now()
        with self._transaction(write=True) as con:
            self._authorized(con, mailbox_id, token, "writer", now)
            self._prune(con, now)

    def enqueue(
        self,
        mailbox_id: str,
        writer_token: str,
        idempotency_key: str,
        envelope: bytes,
    ) -> Delivery:
        self._check_mailbox(mailbox_id)
        self._digest(writer_token)
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY.fullmatch(idempotency_key):
            raise InvalidRequest("Idempotency-Key must be 32 lowercase hexadecimal characters")
        if not isinstance(envelope, bytes) or not envelope:
            raise InvalidRequest("envelope must be non-empty bytes")
        if len(envelope) > self.limits.max_envelope_bytes:
            raise InvalidRequest("envelope exceeds configured size limit")
        digest = hashlib.sha256(envelope).digest()
        now = self._now()
        if now > _SQLITE_MAX - self.limits.message_ttl_seconds:
            raise RuntimeError("message expiry exceeds supported timestamp range")
        with self._transaction(write=True) as con:
            mailbox = self._authorized(con, mailbox_id, writer_token, "writer", now)
            self._prune(con, now)
            existing = con.execute(
                """SELECT sequence, envelope_hash, expires_at FROM messages
                   WHERE mailbox_id = ? AND idempotency_key = ?""",
                (mailbox_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(bytes(existing["envelope_hash"]), digest):
                    raise IdempotencyConflict("idempotency key was used for different bytes")
                return Delivery(existing["sequence"], True, existing["expires_at"])

            local = con.execute(
                """SELECT COUNT(*) AS n, COALESCE(SUM(length(envelope)), 0) AS size
                   FROM messages WHERE mailbox_id = ? AND expires_at > ?""",
                (mailbox_id, now),
            ).fetchone()
            global_usage = con.execute(
                """SELECT COUNT(*) AS n, COALESCE(SUM(length(envelope)), 0) AS size
                   FROM messages WHERE expires_at > ?""",
                (now,),
            ).fetchone()
            if local["n"] >= self.limits.max_messages_per_mailbox:
                raise QueueFull("mailbox record limit reached")
            if local["size"] + len(envelope) > self.limits.max_mailbox_bytes:
                raise QueueFull("mailbox byte limit reached")
            if global_usage["n"] >= self.limits.max_global_messages:
                raise QueueFull("global record limit reached")
            if global_usage["size"] + len(envelope) > self.limits.max_global_bytes:
                raise QueueFull("global byte limit reached")

            sequence = mailbox["next_sequence"]
            expires = min(mailbox["expires_at"], now + self.limits.message_ttl_seconds)
            con.execute(
                """INSERT INTO messages
                   (mailbox_id, sequence, idempotency_key, envelope, envelope_hash,
                    created_at, expires_at, acknowledged)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0)""",
                (mailbox_id, sequence, idempotency_key, envelope, digest, now, expires),
            )
            con.execute(
                "UPDATE mailboxes SET next_sequence = ? WHERE mailbox_id = ?",
                (sequence + 1, mailbox_id),
            )
            return Delivery(sequence, False, expires)

    def list_messages(
        self,
        mailbox_id: str,
        reader_token: str,
        *,
        after: int = 0,
        limit: int | None = None,
    ) -> list[Message]:
        self._check_mailbox(mailbox_id)
        self._digest(reader_token)
        if type(after) is not int or not 0 <= after <= _SQLITE_MAX:
            raise InvalidRequest("after must be a bounded non-negative integer")
        if limit is None:
            limit = min(50, self.limits.max_page_size)
        if type(limit) is not int or not 1 <= limit <= self.limits.max_page_size:
            raise InvalidRequest("limit is outside the configured page-size bound")
        now = self._now()
        with self._transaction(write=True) as con:
            self._authorized(con, mailbox_id, reader_token, "reader", now)
            self._prune(con, now)
            rows = con.execute(
                """SELECT sequence, envelope, created_at, expires_at FROM messages
                   WHERE mailbox_id = ? AND acknowledged = 0
                     AND sequence > ? AND expires_at > ?
                   ORDER BY sequence LIMIT ?""",
                (mailbox_id, after, now, limit),
            ).fetchall()
            return [
                Message(row["sequence"], bytes(row["envelope"]), row["created_at"], row["expires_at"])
                for row in rows
            ]

    def acknowledge(self, mailbox_id: str, reader_token: str, sequence: int) -> bool:
        self._check_mailbox(mailbox_id)
        self._digest(reader_token)
        if type(sequence) is not int or not 1 <= sequence <= _SQLITE_MAX:
            raise InvalidRequest("sequence must be a bounded positive integer")
        now = self._now()
        with self._transaction(write=True) as con:
            self._authorized(con, mailbox_id, reader_token, "reader", now)
            self._prune(con, now)
            existing = con.execute(
                "SELECT acknowledged FROM messages WHERE mailbox_id = ? AND sequence = ?",
                (mailbox_id, sequence),
            ).fetchone()
            if existing is None:
                return False
            if existing["acknowledged"]:
                return True
            cur = con.execute(
                """UPDATE messages SET envelope = NULL, acknowledged = 1
                   WHERE mailbox_id = ? AND sequence = ? AND acknowledged = 0""",
                (mailbox_id, sequence),
            )
            return cur.rowcount == 1

    def revoke_mailbox(self, mailbox_id: str) -> bool:
        self._check_mailbox(mailbox_id)
        with self._transaction(write=True) as con:
            cur = con.execute("DELETE FROM mailboxes WHERE mailbox_id = ?", (mailbox_id,))
            return cur.rowcount == 1

    def health_check(self) -> None:
        with self._transaction() as con:
            con.execute("SELECT 1").fetchone()

    def capabilities(self) -> dict[str, int | str]:
        return {
            "api_version": "1",
            "envelope_encoding": "opaque-binary",
            "max_envelope_bytes": self.limits.max_envelope_bytes,
            "max_page_size": self.limits.max_page_size,
            "message_ttl_seconds": self.limits.message_ttl_seconds,
            "mailbox_ttl_seconds": self.limits.mailbox_ttl_seconds,
        }
