from __future__ import annotations

from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fixtures.make_fixtures import SyntheticDissectTarget, make_synthetic_image_file
from tracegraph_engine.analyzer import correlate_and_store
from tracegraph_engine.db import Database, utc_now_iso
from tracegraph_engine.parsers import (
    EvidenceOpenError,
    PRESENCE_EVIDENCE_NOTE,
    parse_evtx_from_target,
    parse_forensic_image,
    parse_mft_from_target,
    parse_prefetch_from_target,
    parse_presence_and_srum,
    parse_usnjrnl_from_target,
)


def test_individual_dissect_parser_wrappers() -> None:
    target = SyntheticDissectTarget()

    mft_sum, mft_entries = parse_mft_from_target(target)
    assert mft_sum.status == "tampered"
    assert len(mft_entries) == 2
    svchost = next(e for e in mft_entries if "svchost_update.exe" in e.path)
    assert svchost.si_created == "2021-04-12T09:15:00.000Z"
    assert svchost.fn_created == "2026-11-30T03:11:04.000Z"
    assert svchost.is_timestomped is True

    usn_sum, usn_records, first_ts, first_usn = parse_usnjrnl_from_target(target)
    assert usn_sum.status == "found"
    assert len(usn_records) == 2
    assert first_ts == "2026-11-30T03:11:04.000Z"
    assert first_usn == 800010

    pf_sum, pf_records = parse_prefetch_from_target(target)
    assert pf_sum.status == "found"
    assert len(pf_records) == 2

    evtx_sum, evtx_records = parse_evtx_from_target(target)
    assert evtx_sum.status == "tampered"
    assert evtx_records[0].event_record_id == 1042
    assert evtx_records[1].event_record_id == 1058
    assert evtx_records[1].event_id == 1102

    extra_sums, _, srum_records = parse_presence_and_srum(target)
    amcache_sum = next(s for s in extra_sums if s.artifact == "Amcache")
    shimcache_sum = next(s for s in extra_sums if s.artifact == "ShimCache")
    assert amcache_sum.presence_only is True
    assert PRESENCE_EVIDENCE_NOTE in amcache_sum.note
    assert shimcache_sum.presence_only is True
    assert PRESENCE_EVIDENCE_NOTE in shimcache_sum.note

    # SRUM hourly aggregation: 03:27:41 -> 03:00:00..04:00:00 UTC
    assert len(srum_records) == 1
    assert srum_records[0].hour_start == "2026-11-30T03:00:00.000Z"
    assert srum_records[0].hour_end == "2026-11-30T04:00:00.000Z"


def test_missing_artifacts_and_corrupt_image_errors(tmp_path: Path) -> None:
    target = SyntheticDissectTarget(missing_prefetch=True, missing_srum=True)
    img = make_synthetic_image_file(tmp_path)

    parsed = parse_forensic_image(img, target_opener=lambda _: target)
    assert target.closed is True
    by_name = {s.artifact: s for s in parsed.artifact_summaries}
    assert by_name["Prefetch"].status == "missing"
    assert by_name["SRUM"].status == "missing"
    assert by_name["MFT"].status == "tampered"

    # Real Dissect Target.open on invalid/corrupt raw bytes raises EvidenceOpenError cleanly
    corrupt = tmp_path / "corrupt.raw"
    corrupt.write_bytes(b"not-a-valid-disk-image")
    with pytest.raises(EvidenceOpenError):
        parse_forensic_image(corrupt)


def test_correlate_and_store_builds_ghost_nodes_gaps_and_findings(tmp_path: Path) -> None:
    target = SyntheticDissectTarget()
    img = make_synthetic_image_file(tmp_path)
    parsed = parse_forensic_image(img, target_opener=lambda _: target)

    db = Database(tmp_path / "corr.db")
    now = utc_now_iso()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO cases VALUES ('c1','Lab','SYNTH','Win11','Examiner',?,?,?,'verified','summary',0)",
            (now, now, "a" * 64),
        )
        conn.execute(
            "INSERT INTO evidence VALUES ('e1','c1','synth.raw',?,1024,?,?,'RAW')",
            (str(img), "a" * 64, now),
        )
        counts = correlate_and_store(conn, "c1", "e1", parsed)

        assert counts["mft_count"] == 2
        assert counts["usn_count"] == 2
        assert counts["prefetch_count"] == 2
        assert counts["evtx_count"] == 2
        assert counts["ghost_nodes"] >= 1
        assert counts["log_gaps_count"] >= 1

        ghost_nodes = conn.execute(
            "SELECT * FROM graph_nodes WHERE case_id = 'c1' AND kind = 'inference'"
        ).fetchall()
        assert len(ghost_nodes) >= 1
        assert any("mimikatz.exe" in g["label"] for g in ghost_nodes)
