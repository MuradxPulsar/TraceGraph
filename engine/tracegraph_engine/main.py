from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import secrets
import socket
import sys
from pathlib import Path

import uvicorn

from tracegraph_engine.app import create_app


def _ensure_stdio() -> None:
    """Prevent crashes under windowless builds where stdout/stderr may be None."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _default_db_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "com.tracegraph.desktop" / "tracegraph.db"
    return Path.home() / ".tracegraph" / "tracegraph.db"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_self_check() -> int:
    """Verify Dissect core + plugins import cleanly (used for PyInstaller packaging check)."""
    import dissect.target
    import dissect.target.plugins.filesystem.ntfs.mft  # noqa: F401
    import dissect.target.plugins.filesystem.ntfs.usnjrnl  # noqa: F401
    import dissect.target.plugins.os.windows.amcache  # noqa: F401
    import dissect.target.plugins.os.windows.log.evtx  # noqa: F401
    import dissect.target.plugins.os.windows.prefetch  # noqa: F401
    import dissect.target.plugins.os.windows.regf.bam  # noqa: F401
    import dissect.target.plugins.os.windows.regf.shimcache  # noqa: F401
    import dissect.target.plugins.os.windows.sru  # noqa: F401

    print(
        json.dumps(
            {
                "status": "self-check-ok",
                "dissect": getattr(dissect.target, "__name__", "dissect.target"),
            }
        ),
        flush=True,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    multiprocessing.freeze_support()
    _ensure_stdio()

    parser = argparse.ArgumentParser(description="TraceGraph Local Forensic Sidecar")
    parser.add_argument("--port", type=int, default=0, help="Port on 127.0.0.1 (0 = random free port)")
    parser.add_argument("--token", type=str, default="", help="Per-session bearer auth token")
    parser.add_argument("--db", type=str, default=str(_default_db_path()), help="SQLite database path")
    parser.add_argument("--self-check", action="store_true", help="Verify Dissect plugins and exit")
    args = parser.parse_args(argv)

    if args.self_check:
        return run_self_check()

    port = args.port if args.port > 0 else _find_free_port()
    token = args.token or secrets.token_urlsafe(32)
    app = create_app(db_path=Path(args.db), auth_token=token)

    print(
        json.dumps(
            {
                "status": "starting",
                "host": "127.0.0.1",
                "port": port,
                "url": f"http://127.0.0.1:{port}",
            }
        ),
        flush=True,
    )

    # log_config=None avoids uvicorn.logging.DefaultFormatter touching sys.stderr.isatty()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", log_config=None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
