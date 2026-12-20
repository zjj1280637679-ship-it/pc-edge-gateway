"""Single-owner HTTP/1.1 framing, Keep-Alive safety, body caps, SSE streaming,
and trusted-proxy IP extraction for EdgeLite v4.2.

Zero imports from sibling line modules or legacy EdgeDock modules.
"""

from __future__ import annotations

import ipaddress
import json
from http.server import BaseHTTPRequestHandler
from typing import Any

DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_DRAIN_BYTES = 64 * 1024  # 64 KiB safe drain cap on early rejections


def is_loopback_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def extract_host_only(host_header: str) -> str:
    raw = (host_header or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    if ":" in raw:
        return raw.rsplit(":", 1)[0]
    return raw


def extract_trusted_client_ip(
    peer_ip: str,
    headers: Any,
    trusted_proxy_ips: set[str] | frozenset[str] = frozenset(),
) -> str:
    """Only honor forwarding headers when direct peer IP is explicitly trusted."""
    peer = (peer_ip or "unknown").strip() or "unknown"
    if peer in trusted_proxy_ips:
        cf_ip = (headers.get("CF-Connecting-IP") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (headers.get("X-Forwarded-For") or "").strip()
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                return first
    return peer


def _parse_content_length(headers: Any) -> tuple[int, bool]:
    """Parse Content-Length header strictly. Returns `(length, is_valid)`."""
    raw = headers.get("Content-Length")
    if raw is None:
        return 0, True
    s = str(raw).strip()
    if not s:
        return 0, True
    try:
        length = int(s)
    except ValueError:
        return -1, False
    if length < 0:
        return -1, False
    return length, True


def _is_chunked_request(headers: Any) -> bool:
    te = str(headers.get("Transfer-Encoding") or "").lower()
    return "chunked" in te


def drain_request_body(
    handler: BaseHTTPRequestHandler,
    *,
    max_drain_bytes: int = MAX_DRAIN_BYTES,
) -> bool:
    """Drain any small pending request body so HTTP/1.1 Keep-Alive stays aligned.

    Returns True if connection can be safely reused, False if caller MUST send
    `Connection: close` and close the socket.
    """
    if _is_chunked_request(handler.headers):
        return False
    length, valid = _parse_content_length(handler.headers)
    if not valid or length > max_drain_bytes:
        return False
    if length == 0:
        return True
    try:
        remaining = length
        while remaining > 0:
            chunk = handler.rfile.read(min(8192, remaining))
            if not chunk:
                return False
            remaining -= len(chunk)
        return True
    except OSError:
        return False


def read_bounded_body(
    handler: BaseHTTPRequestHandler,
    *,
    max_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> tuple[bytes | None, int | None, str | None, bool]:
    """Read request body up to `max_bytes`.

    Returns `(body_bytes, error_status, error_code, force_close)`.
    """
    if _is_chunked_request(handler.headers):
        return None, 400, "chunked_request_not_supported", True
    length, valid = _parse_content_length(handler.headers)
    if not valid:
        return None, 400, "invalid_content_length", True
    if length > max_bytes:
        return None, 413, "payload_too_large", True
    if length == 0:
        return b"", None, None, False
    try:
        buf = bytearray()
        remaining = length
        while remaining > 0:
            chunk = handler.rfile.read(min(65536, remaining))
            if not chunk:
                return None, 400, "incomplete_request_body", True
            buf.extend(chunk)
            remaining -= len(chunk)
        return bytes(buf), None, None, False
    except OSError:
        return None, 400, "request_body_read_error", True


def send_bytes_framed(
    handler: BaseHTTPRequestHandler,
    code: int,
    content_type: str,
    body: bytes,
    *,
    extra_headers: dict[str, str] | None = None,
    drain_before_send: bool = False,
    force_close: bool = False,
) -> None:
    """Send a framed HTTP/1.1 response with optional safe body draining."""
    should_close = bool(force_close)
    if drain_before_send and not should_close:
        if not drain_request_body(handler):
            should_close = True
    if should_close:
        handler.close_connection = True

    handler.send_response(code)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    if should_close:
        handler.send_header("Connection", "close")
    if extra_headers:
        for k, v in extra_headers.items():
            if should_close and k.lower() == "connection":
                continue
            handler.send_header(k, v)
    handler.end_headers()
    if body:
        handler.wfile.write(body)
        handler.wfile.flush()


def send_json_framed(
    handler: BaseHTTPRequestHandler,
    code: int,
    obj: dict[str, Any],
    *,
    extra_headers: dict[str, str] | None = None,
    drain_before_send: bool = False,
    force_close: bool = False,
) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    send_bytes_framed(
        handler,
        code,
        "application/json; charset=utf-8",
        raw,
        extra_headers=extra_headers,
        drain_before_send=drain_before_send,
        force_close=force_close,
    )


def stream_sse_response(
    handler: BaseHTTPRequestHandler,
    upstream_resp: Any,
    *,
    chunk_size: int = 8192,
) -> None:
    """Forward `text/event-stream` or chunked upstream responses with immediate flush."""
    ctype = upstream_resp.headers.get("Content-Type", "text/event-stream; charset=utf-8")
    handler.close_connection = True
    handler.send_response(upstream_resp.status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Cache-Control", "no-cache, no-store")
    handler.send_header("X-Accel-Buffering", "no")
    handler.send_header("Connection", "close")
    handler.end_headers()
    while True:
        chunk = upstream_resp.read(chunk_size)
        if not chunk:
            break
        handler.wfile.write(chunk)
        handler.wfile.flush()
