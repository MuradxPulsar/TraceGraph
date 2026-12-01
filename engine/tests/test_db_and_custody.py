from __future__ import annotations

import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fixtures.make_fixtures import make_synthetic_image_file
from tracegraph_engine.custody import append_custody_event, compute_sha256_readonly
from tracegraph_engine.db import Database


def test_sqlite_migrations_and_indexes(tmp_path: Path) -> None:
    db_path = tmp_path / "tracegraph_test.db"
    db = Database(db_path)

    with db.session() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        for expected in (
            "cases",
            "evidence",
            "artifacts",
            "events",
            "mft_entries",
            "usn_records",
            "prefetch",
            "evtx_records",
            "findings",
            "log_gaps",
            "log_channels",
            "rules",
            "settings",
            "chain_of_custody",
        ):
            assert expected in tables

        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert "idx_events_case_ts" in indexes
        assert "idx_evtx_case_channel_rec" in indexes


def test_readonly_hashing_and_chain_of_custody(tmp_path: Path) -> None:
    img = make_synthetic_image_file(tmp_path)
    before_bytes = img.read_bytes()
    expected_sha = hashlib.sha256(before_bytes).hexdigest()

    progress_values: list[int] = []
    sha, size = compute_sha256_readonly(img, progress_cb=progress_values.append)

    assert sha == expected_sha
    assert size == len(before_bytes)
    assert progress_values[-1] == 100
    assert img.read_bytes() == before_bytes  # Strictly read-only, untouched

    db = Database(tmp_path / "custody.db")
    append_custody_event(
        db,
        case_id=None,
        evidence_id="ev-001",
        who="unit-tester",
        what="EVIDENCE_HASHED",
        sha256=sha,
    )
    with db.session() as conn:
        row = conn.execute("SELECT * FROM chain_of_custody").fetchone()
        assert row["who"] == "unit-tester"
        assert row["what"] == "EVIDENCE_HASHED"
        assert row["sha256"] == sha
        assert row["when_utc"].endswith("Z")
