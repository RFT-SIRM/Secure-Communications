"""HTTP/1.1 API for the opaque-envelope relay transport."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from sirm_relay.store import (
    IdempotencyConflict,
    InvalidRequest,
    MailboxNotFound,
    QueueFull,
    RelayStore,
)


LOG = logging.getLogger("sirm_relay.http")
MAILBOX_MESSAGES = re.compile(r"/v1/mailboxes/([0-9a-f]{32})/messages\Z")
MAILBOX_ROOT = re.compile(r"/v1/mailboxes/([0-9a-f]{32})\Z")
ACK_PATH = re.compile(r"/v1/mailboxes/([0-9a-f]{32})/messages/([1-9][0-9]{0,18})\Z")
MAX_AUTH_HEADER = 128
MAX_ADMIN_BODY = 1024
MAX_QUERY_LENGTH = 2048
MAX_BODY_IDLE_SECONDS = 10
MAX_BODY_DURATION_SECONDS = 30
MAX_BODY_READ_CHUNK = 64 * 1024


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("non-standard JSON constant")


class RelayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address, store: RelayStore, admin_token: str):
        if not isinstance(admin_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", admin_token):
            raise ValueError("admin token must be a 43-character URL-safe random token")
        raw = admin_token.encode("ascii")
        self.store = store
        self.admin_hash = hashlib.sha256(raw).digest()
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, RelayHandler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class RelayHandler(BaseHTTPRequestHandler):
    server: RelayHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "SIRMRelay/0.2"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def handle_expect_100(self):
        self._json(417, {"error": "expect_continue_not_supported"})
        return False

    def log_message(self, fmt, *args):
        # Never log Authorization values or request bodies.
        LOG.info("client=%s response=%s", self.client_address[0], fmt.split("%")[0][:40])

    def _parsed_target(self):
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            self._json(400, {"error": "invalid_request_target"})
            return None
        if (
            not self.path.startswith("/")
            or self.path.startswith("//")
            or parsed.scheme
            or parsed.netloc
            or parsed.fragment
        ):
            self._json(400, {"error": "origin_form_request_target_required"})
            return None
        if len(parsed.query) > MAX_QUERY_LENGTH:
            self._json(400, {"error": "query_too_large"})
            return None
        return parsed

    def _json(self, status: int, data: dict[str, object]) -> None:
        body = json.dumps(
            data, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _empty(self, status: int) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _authorization(self) -> str:
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or len(values[0]) > MAX_AUTH_HEADER:
            return ""
        value = values[0]
        if not value.startswith("Bearer ") or len(value) <= 7:
            return ""
        token = value[7:]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return ""
        return token

    def _is_admin(self) -> bool:
        supplied = self._authorization()
        if not supplied:
            return False
        digest = hashlib.sha256(supplied.encode("ascii")).digest()
        return hmac.compare_digest(self.server.admin_hash, digest)

    def _length(self, maximum: int) -> int | None:
        if self.headers.get_all("Transfer-Encoding", []):
            self._json(400, {"error": "transfer_encoding_not_supported"})
            return None
        values = self.headers.get_all("Content-Length", [])
        if len(values) != 1 or not values[0].isascii() or not values[0].isdecimal():
            self._json(411, {"error": "single_content_length_required"})
            return None
        raw = values[0]
        if len(raw) > 19:
            self._json(400, {"error": "invalid_content_length"})
            return None
        length = int(raw)
        if length > maximum:
            self._json(413, {"error": "request_body_too_large"})
            return None
        return length

    def _read_body(self, length: int) -> bytes | None:
        if length == 0:
            return b""
        deadline = time.monotonic() + MAX_BODY_DURATION_SECONDS
        body = bytearray()
        while len(body) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # The last socket timeout may be a tiny fraction of a second.
                # Restore the normal response timeout before writing the 408.
                self.connection.settimeout(MAX_BODY_IDLE_SECONDS)
                self._json(408, {"error": "request_body_timeout"})
                return None
            self.connection.settimeout(min(MAX_BODY_IDLE_SECONDS, remaining))
            try:
                chunk = self.rfile.read1(min(MAX_BODY_READ_CHUNK, length - len(body)))
            except TimeoutError:
                # Avoid attempting to write the error response with the
                # already-expired read timeout still configured on the socket.
                self.connection.settimeout(MAX_BODY_IDLE_SECONDS)
                self._json(408, {"error": "request_body_timeout"})
                return None
            if not chunk:
                self.connection.settimeout(MAX_BODY_IDLE_SECONDS)
                self._json(400, {"error": "incomplete_request_body"})
                return None
            body.extend(chunk)
        self.connection.settimeout(MAX_BODY_IDLE_SECONDS)
        return bytes(body)

    def _read_binary(self) -> bytes | None:
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or self.headers.get_content_type() != "application/octet-stream":
            self._json(415, {"error": "application_octet_stream_required"})
            return None
        length = self._length(self.server.store.limits.max_envelope_bytes)
        if length is None:
            return None
        if length == 0:
            self._json(400, {"error": "empty_envelope"})
            return None
        return self._read_body(length)

    def _read_admin_json(self) -> dict[str, object] | None:
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or self.headers.get_content_type() != "application/json":
            self._json(415, {"error": "application_json_required"})
            return None
        length = self._length(MAX_ADMIN_BODY)
        if length is None:
            return None
        raw = self._read_body(length)
        if raw is None:
            return None
        try:
            obj = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique_pairs,
                parse_constant=_reject_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._json(400, {"error": "invalid_json"})
            return None
        if not isinstance(obj, dict) or set(obj) - {"ttl_seconds"}:
            self._json(400, {"error": "invalid_request_fields"})
            return None
        # The public API currently uses server-defined mailbox TTL.
        if obj:
            self._json(400, {"error": "ttl_is_fixed_by_server_policy"})
            return None
        return obj

    @staticmethod
    def _query_integer(query: dict[str, list[str]], name: str, default: int) -> int:
        values = query.get(name)
        if values is None:
            return default
        if len(values) != 1 or not values[0].isascii() or not values[0].isdecimal() or len(values[0]) > 19:
            raise InvalidRequest(f"query parameter {name} must be a bounded non-negative integer")
        return int(values[0])

    def do_GET(self):
        parsed = self._parsed_target()
        if parsed is None:
            return
        if parsed.path in {"/v1/health", "/v1/capabilities"} and parsed.query:
            self._json(400, {"error": "query_not_supported"})
            return
        if parsed.path == "/v1/health":
            try:
                self.server.store.health_check()
            except Exception:
                self._json(503, {"status": "unavailable"})
                return
            self._json(200, {"status": "ok", "service": "sirm-relay"})
            return
        if parsed.path == "/v1/capabilities":
            self._json(200, self.server.store.capabilities())
            return
        match = MAILBOX_MESSAGES.fullmatch(parsed.path)
        if match is None:
            self._json(404, {"error": "not_found"})
            return
        try:
            query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
            after = self._query_integer(query, "after", 0)
            limit = self._query_integer(
                query, "limit", min(50, self.server.store.limits.max_page_size)
            )
            if set(query) - {"after", "limit"}:
                raise InvalidRequest("unsupported query parameter")
            messages = self.server.store.list_messages(
                match.group(1), self._authorization(), after=after, limit=limit
            )
        except (ValueError, InvalidRequest) as exc:
            self._json(400, {"error": "invalid_request", "detail": str(exc)})
            return
        except MailboxNotFound:
            self._json(404, {"error": "not_found"})
            return
        self._json(
            200,
            {
                "messages": [
                    {
                        "sequence": item.sequence,
                        "envelope_b64": base64.b64encode(item.envelope).decode("ascii"),
                        "created_at": item.created_at,
                        "expires_at": item.expires_at,
                    }
                    for item in messages
                ]
            },
        )

    def do_POST(self):
        parsed = self._parsed_target()
        if parsed is None:
            return
        if parsed.query:
            self._json(400, {"error": "query_not_supported"})
            return
        if parsed.path == "/v1/mailboxes":
            if not self._is_admin():
                self._json(404, {"error": "not_found"})
                return
            if self._read_admin_json() is None:
                return
            try:
                credentials = self.server.store.create_mailbox()
            except QueueFull:
                self._json(503, {"error": "mailbox_capacity_reached"})
                return
            self._json(
                201,
                {
                    "mailbox_id": credentials.mailbox_id,
                    "writer_token": credentials.writer_token,
                    "reader_token": credentials.reader_token,
                    "created_at": credentials.created_at,
                    "expires_at": credentials.expires_at,
                },
            )
            return
        match = MAILBOX_MESSAGES.fullmatch(parsed.path)
        if match is None:
            self._json(404, {"error": "not_found"})
            return
        mailbox_id = match.group(1)
        token = self._authorization()
        # Validate the writer capability before accepting or reading an upload body.
        try:
            self.server.store.authorize_writer(mailbox_id, token)
        except MailboxNotFound:
            self._json(404, {"error": "not_found"})
            return
        keys = self.headers.get_all("Idempotency-Key", [])
        if len(keys) != 1 or not re.fullmatch(r"[0-9a-f]{32}", keys[0]):
            self._json(400, {"error": "single_valid_idempotency_key_required"})
            return
        envelope = self._read_binary()
        if envelope is None:
            return
        try:
            delivery = self.server.store.enqueue(mailbox_id, token, keys[0], envelope)
        except InvalidRequest as exc:
            self._json(400, {"error": "invalid_request", "detail": str(exc)})
            return
        except MailboxNotFound:
            self._json(404, {"error": "not_found"})
            return
        except IdempotencyConflict:
            self._json(409, {"error": "idempotency_conflict"})
            return
        except QueueFull:
            self._json(429, {"error": "queue_capacity_reached"})
            return
        self._json(
            200 if delivery.duplicate else 202,
            {
                "sequence": delivery.sequence,
                "duplicate": delivery.duplicate,
                "expires_at": delivery.expires_at,
            },
        )

    def do_DELETE(self):
        parsed = self._parsed_target()
        if parsed is None:
            return
        if parsed.query:
            self._json(400, {"error": "query_not_supported"})
            return
        root = MAILBOX_ROOT.fullmatch(parsed.path)
        if root is not None:
            if not self._is_admin():
                self._json(404, {"error": "not_found"})
                return
            if not self.server.store.revoke_mailbox(root.group(1)):
                self._json(404, {"error": "not_found"})
                return
            self._empty(204)
            return
        match = ACK_PATH.fullmatch(parsed.path)
        if match is None:
            self._json(404, {"error": "not_found"})
            return
        try:
            acknowledged = self.server.store.acknowledge(
                match.group(1), self._authorization(), int(match.group(2))
            )
        except MailboxNotFound:
            self._json(404, {"error": "not_found"})
            return
        except InvalidRequest as exc:
            self._json(400, {"error": "invalid_request", "detail": str(exc)})
            return
        if not acknowledged:
            self._json(404, {"error": "message_not_found"})
            return
        self._empty(204)

    def do_PUT(self):
        self._json(405, {"error": "method_not_allowed"})

    def do_PATCH(self):
        self._json(405, {"error": "method_not_allowed"})

    def do_OPTIONS(self):
        self._json(405, {"error": "method_not_allowed"})


def create_server(address, store: RelayStore, admin_token: str) -> RelayHTTPServer:
    return RelayHTTPServer(address, store, admin_token)
