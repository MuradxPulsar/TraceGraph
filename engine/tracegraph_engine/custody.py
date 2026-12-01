from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from tracegraph_engine.db import Database, utc_now_iso

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB


def compute_sha256_readonly(
    file_path: Path,
    progress_cb: Callable[[int], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, int]:
    """Compute SHA-256 strictly in read-only binary mode without modifying the evidence."""
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")

    total_size = file_path.stat().st_size
    digest = hashlib.sha256()
    bytes_read = 0

    with open(file_path, "rb") as fh:
        while True:
            if cancel_check and cancel_check():
                raise InterruptedError("Hashing cancelled by user")
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            bytes_read += len(chunk)
            if progress_cb and total_size > 0:
                progress_cb(min(100, int((bytes_read / total_size) * 100)))

    if progress_cb:
        progress_cb(100)
    return digest.hexdigest(), total_size


def append_custody_event(
    db: Database,
    *,
    case_id: str | None,
    evidence_id: str | None,
    who: str,
    what: str,
    sha256: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append an immutable chain-of-custody record (who, what, when, hash)."""
    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO chain_of_custody (case_id, evidence_id, who, what, when_utc, sha256, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                evidence_id,
                who,
                what,
                utc_now_iso(),
                sha256,
                json.dumps(details or {}),
            ),
        )
