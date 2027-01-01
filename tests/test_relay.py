from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import time
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import sirm_relay.server as relay_server
from sirm_relay.server import create_server
from sirm_relay.store import (
    IdempotencyConflict,
    MailboxNotFound,
    QueueFull,
    RelayStore,
    Limits,
)


class FakeClock:
    def __init__(self, value: int = 1000):
        self.value = value

    def __call__(self) -> int:
        return self.value


class RelayStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = FakeClock()
        self.limits = Limits(
            max_envelope_bytes=64,
            max_messages_per_mailbox=3,
            max_mailbox_bytes=128,
            max_global_messages=8,
            max_global_bytes=256,
            max_mailboxes=4,
            message_ttl_seconds=5,
            mailbox_ttl_seconds=20,
            max_page_size=10,
        )
        self.store = RelayStore(
            Path(self.tmp.name) / "relay.sqlite3",
            limits=self.limits,
            clock=self.clock,
        )
        self.mailbox = self.store.create_mailbox()

    def test_database_schema_version_is_explicit(self):
        with closing(self.store._connect()) as con:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_refuses_a_newer_database_schema(self):
        database = Path(self.tmp.name) / "future.sqlite3"
        with closing(sqlite3.connect(database)) as con:
            con.execute("PRAGMA user_version = 99")
            con.commit()
        if os.name == "posix":
            database.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "unsupported relay database schema version"):
            RelayStore(database, clock=self.clock)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes are not portable")
    def test_rejects_database_file_with_owner_execute_permission(self):
        database = Path(self.tmp.name) / "owner-executable.sqlite3"
        database.touch(mode=0o600)
        database.chmod(0o700)
        with self.assertRaisesRegex(PermissionError, "database must be private"):
            RelayStore(database, clock=self.clock)

    def test_database_and_parent_directory_permissions_and_only_token_hashes_are_stored(self):
        if os.name == "posix":
            parent_mode = self.store.database.parent.stat().st_mode & 0o777
            database_mode = self.store.database.stat().st_mode & 0o777
            self.assertEqual(parent_mode & 0o077, 0)
            self.assertEqual(parent_mode & 0o700, 0o700)
            self.assertEqual(database_mode, 0o600)
        with closing(self.store._connect()) as con:
            row = con.execute(
                "SELECT writer_hash, reader_hash FROM mailboxes WHERE mailbox_id = ?",
                (self.mailbox.mailbox_id,),
            ).fetchone()
        self.assertNotEqual(bytes(row[0]), self.mailbox.writer_token.encode())
        self.assertEqual(bytes(row[0]), hashlib.sha256(self.mailbox.writer_token.encode()).digest())
        self.assertEqual(bytes(row[1]), hashlib.sha256(self.mailbox.reader_token.encode()).digest())

    def test_capabilities_are_separate(self):
        with self.assertRaises(MailboxNotFound):
            self.store.authorize_writer(self.mailbox.mailbox_id, self.mailbox.reader_token)
        with self.assertRaises(MailboxNotFound):
            self.store.list_messages(self.mailbox.mailbox_id, self.mailbox.writer_token)

    @unittest.skipUnless(os.name == "posix", "POSIX directory modes are not portable")
    def test_refuses_database_directory_accessible_to_other_users(self):
        shared = Path(self.tmp.name) / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        database = shared / "relay.sqlite3"
        with self.assertRaises(PermissionError):
            RelayStore(database, clock=self.clock)
        self.assertFalse(database.exists())

    def test_invalid_capability_does_not_trigger_global_expiry_cleanup(self):
        self.clock.value += self.limits.mailbox_ttl_seconds + 1
        with self.assertRaises(MailboxNotFound):
            self.store.authorize_writer(self.mailbox.mailbox_id, "A" * 43)
        with closing(self.store._connect()) as con:
            count = con.execute(
                "SELECT COUNT(*) FROM mailboxes WHERE mailbox_id = ?",
                (self.mailbox.mailbox_id,),
            ).fetchone()[0]
        self.assertEqual(count, 1)
        self.store.create_mailbox()
        with closing(self.store._connect()) as con:
            count = con.execute(
                "SELECT COUNT(*) FROM mailboxes WHERE mailbox_id = ?",
                (self.mailbox.mailbox_id,),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_send_poll_ack_and_idempotent_retry(self):
        body = b"\x00opaque\xff"
        key = "ab" * 16
        first = self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, key, body)
        retry = self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, key, body)
        self.assertEqual(first.sequence, 1)
        self.assertFalse(first.duplicate)
        self.assertTrue(retry.duplicate)
        self.assertEqual(retry.sequence, first.sequence)
        messages = self.store.list_messages(self.mailbox.mailbox_id, self.mailbox.reader_token)
        self.assertEqual([m.envelope for m in messages], [body])
        self.assertTrue(self.store.acknowledge(self.mailbox.mailbox_id, self.mailbox.reader_token, 1))
        self.assertTrue(
            self.store.acknowledge(self.mailbox.mailbox_id, self.mailbox.reader_token, 1),
            "repeating an acknowledgement for a retained tombstone must succeed",
        )
        self.assertEqual(self.store.list_messages(self.mailbox.mailbox_id, self.mailbox.reader_token), [])
        self.assertTrue(self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, key, body).duplicate)
        with self.assertRaises(IdempotencyConflict):
            self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, key, b"different")

        self.clock.value += self.limits.message_ttl_seconds + 1
        self.assertFalse(
            self.store.acknowledge(self.mailbox.mailbox_id, self.mailbox.reader_token, 1),
            "after the relay TTL expires and its tombstone is pruned, the message is no longer present",
        )

    def test_acknowledgement_tombstones_remain_quota_bounded(self):
        for i in range(3):
            result = self.store.enqueue(
                self.mailbox.mailbox_id, self.mailbox.writer_token, f"{i:032x}", b"x"
            )
            self.assertTrue(
                self.store.acknowledge(
                    self.mailbox.mailbox_id, self.mailbox.reader_token, result.sequence
                )
            )
        with self.assertRaises(QueueFull):
            self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, "ff" * 16, b"x")

    def test_concurrent_sequence_allocation_is_monotonic(self):
        parallel_store = RelayStore(
            Path(self.tmp.name) / "parallel.sqlite3",
            limits=Limits(
                max_envelope_bytes=64,
                max_messages_per_mailbox=10,
                max_mailbox_bytes=1024,
                max_global_messages=20,
                max_global_bytes=2048,
                max_mailboxes=4,
                message_ttl_seconds=5,
                mailbox_ttl_seconds=20,
                max_page_size=10,
            ),
            clock=self.clock,
        )
        other = parallel_store.create_mailbox()
        def send(i: int) -> int:
            return parallel_store.enqueue(
                other.mailbox_id,
                other.writer_token,
                f"{i + 1:032x}",
                f"ciphertext-{i}".encode(),
            ).sequence
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = sorted(pool.map(send, range(8)))
        self.assertEqual(result, list(range(1, 9)))

    def test_expiry_prunes_messages_and_mailboxes(self):
        self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, "cd" * 16, b"x")
        self.clock.value += 6
        self.assertEqual(self.store.list_messages(self.mailbox.mailbox_id, self.mailbox.reader_token), [])
        self.clock.value += 20
        with self.assertRaises(MailboxNotFound):
            self.store.list_messages(self.mailbox.mailbox_id, self.mailbox.reader_token)

    def test_revocation_removes_both_capabilities_and_messages(self):
        self.store.enqueue(self.mailbox.mailbox_id, self.mailbox.writer_token, "ef" * 16, b"x")
        self.assertTrue(self.store.revoke_mailbox(self.mailbox.mailbox_id))
        self.assertFalse(self.store.revoke_mailbox(self.mailbox.mailbox_id))
        with self.assertRaises(MailboxNotFound):
            self.store.authorize_writer(self.mailbox.mailbox_id, self.mailbox.writer_token)


class RelayHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.admin = "A" * 43
        store = RelayStore(Path(self.tmp.name) / "http.sqlite3")
        self.server = create_server(("127.0.0.1", 0), store, self.admin)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, path, *, method="GET", body=None, headers=None):
        req = Request(self.base + path, data=body, headers=headers or {}, method=method)
        try:
            with urlopen(req, timeout=3) as response:
                return response.status, dict(response.headers.items()), response.read()
        except HTTPError as exc:
            return exc.code, dict(exc.headers.items()), exc.read()

    def create_mailbox(self):
        status, _, body = self.request(
            "/v1/mailboxes",
            method="POST",
            body=b"{}",
            headers={
                "Authorization": f"Bearer {self.admin}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(status, 201)
        return json.loads(body)

    def test_health_capabilities_and_opaque_send_poll_ack(self):
        status, _, body = self.request("/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")
        status, _, body = self.request("/v1/capabilities")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["envelope_encoding"], "opaque-binary")

        box = self.create_mailbox()
        path = f"/v1/mailboxes/{box['mailbox_id']}/messages"
        envelope = b"\x00client-encrypted-envelope\xff"
        status, _, body = self.request(
            path,
            method="POST",
            body=envelope,
            headers={
                "Authorization": f"Bearer {box['writer_token']}",
                "Content-Type": "application/octet-stream",
                "Idempotency-Key": "12" * 16,
            },
        )
        self.assertEqual(status, 202)
        self.assertEqual(json.loads(body)["sequence"], 1)

        status, _, body = self.request(
            path, headers={"Authorization": f"Bearer {box['reader_token']}"}
        )
        self.assertEqual(status, 200)
        import base64
        received = json.loads(body)["messages"][0]["envelope_b64"]
        self.assertEqual(base64.b64decode(received), envelope)

        status, headers, _ = self.request(
            path + "/1",
            method="DELETE",
            headers={"Authorization": f"Bearer {box['reader_token']}"},
        )
        self.assertEqual(status, 204)
        self.assertNotIn("Content-Length", headers)

        repeated_status, _, _ = self.request(
            path + "/1",
            method="DELETE",
            headers={"Authorization": f"Bearer {box['reader_token']}"},
        )
        self.assertEqual(
            repeated_status,
            204,
            "repeating DELETE for an acknowledged relay tombstone must remain successful",
        )

    def test_slow_request_body_has_an_absolute_deadline(self):
        box = self.create_mailbox()
        old_idle = relay_server.MAX_BODY_IDLE_SECONDS
        old_duration = relay_server.MAX_BODY_DURATION_SECONDS
        # The idle timeout is longer than the absolute receive deadline.
        # Stop writing before the server deadline so client-side TCP reset
        # behavior cannot discard the server's HTTP 408 response.
        relay_server.MAX_BODY_IDLE_SECONDS = 1.0
        relay_server.MAX_BODY_DURATION_SECONDS = 0.45
        try:
            path = f"/v1/mailboxes/{box['mailbox_id']}/messages"
            with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3) as sock:
                sock.settimeout(2)
                request = (
                    f"POST {path} HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    f"Authorization: Bearer {box['writer_token']}\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    f"Idempotency-Key: {'ab' * 16}\r\n"
                    "Content-Length: 100\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(request + b"a")
                time.sleep(0.1)
                sock.sendall(b"b")
                # Last byte is less than 0.2 s after start, but the
                # absolute deadline is 0.45 s and idle timeout is 1.0 s.
                time.sleep(0.55)
                response = bytearray()
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    response.extend(chunk)
            self.assertIn(b"408 Request Timeout", bytes(response))
            self.assertIn(b"request_body_timeout", bytes(response))
        finally:
            relay_server.MAX_BODY_IDLE_SECONDS = old_idle
            relay_server.MAX_BODY_DURATION_SECONDS = old_duration

    def test_authentication_precedes_body_read_and_body_is_bounded(self):
        box = self.create_mailbox()
        path = f"/v1/mailboxes/{box['mailbox_id']}/messages"
        status, _, _ = self.request(
            path,
            method="POST",
            body=b"x" * 33,
            headers={"Content-Type": "application/octet-stream", "Idempotency-Key": "34" * 16},
        )
        self.assertEqual(status, 404)
        status, _, _ = self.request(
            path,
            method="POST",
            body=b"x" * (256 * 1024 + 1),
            headers={
                "Authorization": f"Bearer {box['writer_token']}",
                "Content-Type": "application/octet-stream",
                "Idempotency-Key": "56" * 16,
            },
        )
        self.assertEqual(status, 413)

    def test_admin_revocation_and_oversized_query_integer(self):
        box = self.create_mailbox()
        root = f"/v1/mailboxes/{box['mailbox_id']}"
        status, _, _ = self.request(root, method="DELETE")
        self.assertEqual(status, 404)
        status, _, _ = self.request(
            root,
            method="DELETE",
            headers={"Authorization": f"Bearer {self.admin}"},
        )
        self.assertEqual(status, 204)
        status, _, body = self.request(
            f"/v1/mailboxes/{box['mailbox_id']}/messages?after=" + "9" * 3000,
            headers={"Authorization": f"Bearer {box['reader_token']}"},
        )
        self.assertEqual(status, 400)

    def test_control_endpoints_reject_unexpected_query_parameters(self):
        status, _, _ = self.request("/v1/health?probe=1")
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "/v1/mailboxes?probe=1",
            method="POST",
            body=b"{}",
            headers={
                "Authorization": f"Bearer {self.admin}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(status, 400)

    def test_invalid_idempotency_key_is_rejected(self):
        box = self.create_mailbox()
        path = f"/v1/mailboxes/{box['mailbox_id']}/messages"
        status, _, _ = self.request(
            path,
            method="POST",
            body=b"opaque",
            headers={
                "Authorization": f"Bearer {box['writer_token']}",
                "Content-Type": "application/octet-stream",
                "Idempotency-Key": "not-a-valid-key",
            },
        )
        self.assertEqual(status, 400)

    def test_http_request_target_must_use_origin_form(self):
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(
                b"GET http://127.0.0.1/v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Connection: close\r\n\r\n"
            )
            response = sock.recv(4096)
        self.assertIn(b"400 Bad Request", response)


if __name__ == "__main__":
    unittest.main()
