"""Unit tests for Detector 3: NTFS $UsnJrnl Reset, Deletion & Sequence Truncation."""

from __future__ import annotations

from tracegraph_engine.detectors.common import DetectorRuleConfig
from tracegraph_engine.detectors.usn_reset import detect_usn_reset
from tracegraph_engine.parsers import (
    ParsedImageData,
    ParsedMftEntry,
    ParsedPrefetchRecord,
    ParsedUsnRecord,
)


# --- POSITIVE CASES (>= 3) ---


def test_positive_usn_reset_near_zero_much_later_than_mft_history() -> None:
    parsed = ParsedImageData(
        hostname="WIN-USN1",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=5,
                path="C:\\Windows\\System32\\ntdll.dll",
                filesize=2000000,
                inuse=True,
                fn_created="2026-11-30T10:00:00.000Z",
            ),
            ParsedMftEntry(
                segment=44,
                path="C:\\Temp\\early.txt",
                filesize=100,
                inuse=True,
                fn_created="2026-12-01T12:00:00.000Z",
            ),
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T14:00:00.000Z",
                filename="FSUTIL.EXE",
                prefetch_file="FSUTIL.EXE-1234.pf",
                run_count=1,
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T18:30:00.000Z",
                usn=0,
                segment_id="99",
                path="C:\\Temp\\after.txt",
                reason="FILE_CREATE|CLOSE",
            )
        ],
        usn_first_record_at="2026-12-01T18:30:00.000Z",
        usn_first_usn=0,
    )
    res = detect_usn_reset(
        case_id="u1",
        host_node_id="host-u1",
        parsed=parsed,
        fallback_ts="2026-12-01T18:35:00.000Z",
    )
    assert res.usn_reset_detected is True
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["kind"] == "inference"
    assert f["confidence"] == "high"
    assert f["mitre_id"] == "T1070"
    assert "$UsnJrnl" in f["sources"]
    assert "MFT" in f["sources"]
    assert f["why"]
    assert f["known_false_positives"]


def test_positive_usn_sequence_byte_gap_truncation() -> None:
    parsed = ParsedImageData(
        hostname="WIN-USN2",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=12,
                path="C:\\Temp\\a.txt",
                filesize=10,
                inuse=True,
                fn_created="2026-12-01T18:00:00.000Z",
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:05.000Z",
                usn=0,
                segment_id="12",
                path="C:\\Temp\\a.txt",
                reason="FILE_CREATE",
            ),
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:10.000Z",
                usn=128,
                segment_id="12",
                path="C:\\Temp\\a.txt",
                reason="CLOSE",
            ),
            ParsedUsnRecord(
                timestamp="2026-12-01T18:05:00.000Z",
                usn=524288,
                segment_id="15",
                path="C:\\Temp\\b.txt",
                reason="FILE_CREATE",
            ),
        ],
        usn_first_record_at="2026-12-01T18:00:05.000Z",
        usn_first_usn=0,
    )
    res = detect_usn_reset(
        case_id="u2",
        host_node_id="host-u2",
        parsed=parsed,
        fallback_ts="2026-12-01T18:06:00.000Z",
    )
    assert res.usn_reset_detected is True
    assert any("Sequence Gap" in f["title"] for f in res.findings)
    assert any(f["mitre_id"] == "T1070" for f in res.findings)


def test_positive_usn_completely_deleted_on_active_volume() -> None:
    parsed = ParsedImageData(
        hostname="WIN-USN3",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=i,
                path=f"C:\\Temp\\file_{i}.txt",
                filesize=64,
                inuse=True,
                fn_created="2026-12-01T10:00:00.000Z",
            )
            for i in range(1, 25)
        ],
        usn_records=[],
    )
    res = detect_usn_reset(
        case_id="u3",
        host_node_id="host-u3",
        parsed=parsed,
        fallback_ts="2026-12-01T18:00:00.000Z",
    )
    assert res.usn_reset_detected is True
    assert len(res.findings) == 1
    assert res.findings[0]["kind"] == "inference"
    assert res.findings[0]["mitre_id"] == "T1070"


# --- NEGATIVE CASES (>= 3) ---


def test_negative_healthy_contiguous_journal_matching_mft_history() -> None:
    parsed = ParsedImageData(
        hostname="WIN-CLEAN",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=10,
                path="C:\\Windows\\System32\\cmd.exe",
                filesize=300000,
                inuse=True,
                fn_created="2026-12-01T18:00:00.000Z",
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:02.000Z",
                usn=0,
                segment_id="10",
                path="C:\\Windows\\System32\\cmd.exe",
                reason="FILE_CREATE",
            ),
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:03.000Z",
                usn=96,
                segment_id="10",
                path="C:\\Windows\\System32\\cmd.exe",
                reason="CLOSE",
            ),
        ],
        usn_first_record_at="2026-12-01T18:00:02.000Z",
        usn_first_usn=0,
    )
    res = detect_usn_reset(
        case_id="un1",
        host_node_id="host-un1",
        parsed=parsed,
        fallback_ts="2026-12-01T18:01:00.000Z",
    )
    assert res.usn_reset_detected is False
    assert res.findings == []


def test_negative_normal_circular_rollover_high_first_usn_not_flagged() -> None:
    # Busy volume whose USN wrapped naturally: first_usn is 80MB offset, NOT reset to 0.
    parsed = ParsedImageData(
        hostname="WIN-WRAP",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=10,
                path="C:\\Windows\\System32\\ntoskrnl.exe",
                filesize=9000000,
                inuse=True,
                fn_created="2026-10-01T00:00:00.000Z",
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:00.000Z",
                usn=83886080,
                segment_id="250",
                path="C:\\Temp\\normal.log",
                reason="DATA_EXTEND",
            ),
            ParsedUsnRecord(
                timestamp="2026-12-01T18:00:01.000Z",
                usn=83886208,
                segment_id="250",
                path="C:\\Temp\\normal.log",
                reason="CLOSE",
            ),
        ],
        usn_first_record_at="2026-12-01T18:00:00.000Z",
        usn_first_usn=83886080,
    )
    res = detect_usn_reset(
        case_id="un2",
        host_node_id="host-un2",
        parsed=parsed,
        fallback_ts="2026-12-01T18:01:00.000Z",
    )
    assert res.usn_reset_detected is False
    assert res.findings == []


def test_negative_empty_volume_or_disabled_rule_emits_nothing() -> None:
    empty = ParsedImageData(hostname="WIN-EMPTY", os_version="Unknown")
    assert (
        detect_usn_reset(
            case_id="un3a",
            host_node_id="host-un3a",
            parsed=empty,
            fallback_ts="2026-12-01T18:00:00.000Z",
        ).findings
        == []
    )

    reset_vol = ParsedImageData(
        hostname="WIN-DIS",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=5, path="C:\\a", filesize=1, inuse=True, fn_created="2026-11-01T00:00:00.000Z")
        ],
        usn_records=[
            ParsedUsnRecord(timestamp="2026-12-01T18:00:00.000Z", usn=0, segment_id="5", path="C:\\b", reason="CLOSE")
        ],
        usn_first_record_at="2026-12-01T18:00:00.000Z",
        usn_first_usn=0,
    )
    assert (
        detect_usn_reset(
            case_id="un3b",
            host_node_id="host-un3b",
            parsed=reset_vol,
            fallback_ts="2026-12-01T18:00:00.000Z",
            config=DetectorRuleConfig(rule_id="rule-003", enabled=False),
        ).findings
        == []
    )
