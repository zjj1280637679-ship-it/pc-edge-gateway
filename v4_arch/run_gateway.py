"""EdgeLite v4 standalone loopback runner (zero hardcoded secrets/domains)."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from v4_arch import (  # noqa: E402
    EdgeGatewayV4,
    GatewayConfig,
    InstanceAlreadyRunningError,
    SingleInstanceLock,
)


def _ensure_secret(secret_path: Path) -> str:
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        existing = secret_path.read_text(encoding="utf-8-sig").strip()
        if len(existing) >= 12:
            return existing
    token = secrets.token_hex(24)
    secret_path.write_text(token + "\n", encoding="utf-8")
    return token


def _pick_port(host: str, preferred_port: int) -> int:
    if preferred_port > 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, preferred_port))
                return preferred_port
            except OSError:
                pass
    return 0


def _write_json_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run EdgeLite v4 gateway")
    parser.add_argument("--data-dir", required=True, help="Path to writable data directory")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind address")
    parser.add_argument("--port", type=int, default=18090, help="Preferred port (falls back to ephemeral if busy)")
    args = parser.parse_args()

    data_dir = Path(args.data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    lock = SingleInstanceLock(data_dir / "gateway.lock")
    try:
        lock.acquire()
    except InstanceAlreadyRunningError:
        print("EdgeLite v4 is already running for this data directory.", flush=True)
        return 0

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    secret = _ensure_secret(data_dir / "secret.txt")
    bind_port = _pick_port(args.host, int(args.port))
    runtime_path = data_dir / "runtime.json"

    upstream_url = None
    cfg_file = data_dir / "config.json"
    if cfg_file.is_file():
        try:
            loaded_cfg = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
            if isinstance(loaded_cfg, dict) and loaded_cfg.get("upstream_mcp_url"):
                upstream_url = str(loaded_cfg["upstream_mcp_url"]).strip() or None
        except Exception:
            upstream_url = None

    cfg = GatewayConfig(
        state_dir=data_dir,
        recover_secret=secret,
        host=args.host,
        port=bind_port,
        upstream_mcp_url=upstream_url,
    )
    gw = EdgeGatewayV4(cfg)
    try:
        gw.start()
        url = f"http://{args.host}:{gw.port}"
        _write_json_atomic(
            runtime_path,
            {
                "pid": os.getpid(),
                "host": args.host,
                "port": gw.port,
                "preferred_port": int(args.port),
                "url": url,
                "health_url": f"{url}/health",
                "status_url": f"{url}/status",
                "started_at": time.time(),
            },
        )
        print(f"EdgeLite v4 listening at {url}", flush=True)
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        gw.stop()
        try:
            if runtime_path.exists():
                runtime_path.unlink()
        except OSError:
            pass
        lock.release()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
