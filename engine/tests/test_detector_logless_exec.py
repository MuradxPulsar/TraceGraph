"""Unit tests for Detector 4: Logless Execution & Self-Deleted Binary Reconstruction."""

from __future__ import annotations

from tracegraph_engine.detectors.common import DetectorRuleConfig
from tracegraph_engine.detectors.logless_exec import detect_logless_execution
from tracegraph_engine.parsers import (
    PRESENCE_EVIDENCE_NOTE,
    ParsedEvtxRecord,
    ParsedImageData,
    ParsedMftEntry,
    ParsedPrefetchRecord,
    ParsedPresenceRecord,
    ParsedSrumNetworkRecord,
    ParsedUsnRecord,
)


# --- POSITIVE CASES (>= 3) ---


def test_positive_self_deleted_prefetch_with_usn_delete_and_amcache_presence() -> None:
    parsed = ParsedImageData(
        hostname="WIN-LE1",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=10, path="C:\\Windows\\System32\\notepad.exe", filesize=200000, inuse=True)
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T19:10:00.000Z",
                filename="DROPPER.EXE",
                prefetch_file="DROPPER.EXE-A1B2C3D4.pf",
                run_count=2,
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T19:11:00.000Z",
                usn=4096,
                segment_id="99",
                path="C:\\Temp\\DROPPER.EXE",
                reason="FILE_DELETE|CLOSE",
            )
        ],
        presence_records=[
            ParsedPresenceRecord(
                artifact="Amcache",
                timestamp="2026-12-01T19:09:00.000Z",
                path="C:\\Temp\\DROPPER.EXE",
            )
        ],
    )
    res = detect_logless_execution(
        case_id="le-p1",
        host_node_id="host-1",
        parsed=parsed,
        fallback_ts="2026-12-01T19:15:00.000Z",
    )
    assert res.ghost_count == 1
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["kind"] == "inference"
    assert f["confidence"] == "high"
    assert f["mitre_id"] == "T1070.004"
    assert PRESENCE_EVIDENCE_NOTE in f["why"]
    assert res.nodes[0]["kind"] == "inference"


def test_positive_on_disk_prefetch_without_4688_is_logless_inference() -> None:
    parsed = ParsedImageData(
        hostname="WIN-LE2",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=20, path="C:\\Temp\\tool.exe", filesize=50000, inuse=True)
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T19:20:00.000Z",
                filename="TOOL.EXE",
                prefetch_file="TOOL.EXE-11223344.pf",
                run_count=1,
            )
        ],
        evtx_records=[
            ParsedEvtxRecord(
                timestamp="2026-12-01T19:19:00.000Z",
                channel="Security",
                provider_name="Security",
                event_id=4624,
                event_record_id=10,
                source_file="Security.evtx",
            )
        ],
    )
    res = detect_logless_execution(
        case_id="le-p2",
        host_node_id="host-2",
        parsed=parsed,
        fallback_ts="2026-12-01T19:25:00.000Z",
    )
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["kind"] == "inference"
    assert f["confidence"] == "medium"
    assert f["mitre_id"] == "T1204"
    assert "4688" in f["why"]


def test_positive_prefetch_plus_cheap_srum_without_4688_is_high() -> None:
    parsed = ParsedImageData(
        hostname="WIN-LE3",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=30, path="C:\\Temp\\exfil.exe", filesize=42000, inuse=True)
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T03:15:00.000Z",
                filename="EXFIL.EXE",
                prefetch_file="EXFIL.EXE-99887766.pf",
                run_count=1,
            )
        ],
        srum_records=[
            ParsedSrumNetworkRecord(
                hour_start="2026-12-01T03:00:00.000Z",
                hour_end="2026-12-01T04:00:00.000Z",
                app="C:\\Temp\\exfil.exe",
                bytes_sent=524288000,
                bytes_recvd=1024,
            )
        ],
    )
    res = detect_logless_execution(
        case_id="le-p3",
        host_node_id="host-3",
        parsed=parsed,
        fallback_ts="2026-12-01T04:00:00.000Z",
    )
    assert len(res.findings) == 1
    assert res.findings[0]["kind"] == "inference"
    assert res.findings[0]["confidence"] == "high"
    assert "SRUM" in res.findings[0]["sources"]


# --- NEGATIVE CASES (>= 3) ---


def test_negative_normal_execution_with_mft_and_evtx_4688_emits_zero() -> None:
    parsed = ParsedImageData(
        hostname="WIN-OK1",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=50, path="C:\\Windows\\System32\\whoami.exe", filesize=32000, inuse=True)
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T19:00:00.000Z",
                filename="WHOAMI.EXE",
                prefetch_file="WHOAMI.EXE-ABCD1234.pf",
                run_count=1,
            )
        ],
        evtx_records=[
            ParsedEvtxRecord(
                timestamp="2026-12-01T19:00:00.000Z",
                channel="Security",
                provider_name="Security",
                event_id=4688,
                event_record_id=501,
                source_file="Security.evtx",
                raw={"NewProcessName": "C:\\Windows\\System32\\whoami.exe"},
            )
        ],
    )
    res = detect_logless_execution(
        case_id="le-n1",
        host_node_id="host-n1",
        parsed=parsed,
        fallback_ts="2026-12-01T19:05:00.000Z",
    )
    assert res.ghost_count == 0
    assert res.findings == []


def test_negative_amcache_or_shimcache_presence_only_without_prefetch_emits_zero() -> None:
    # Presence evidence alone is NEVER proof of execution -> zero ghost execution findings.
    parsed = ParsedImageData(
        hostname="WIN-PRES",
        os_version="Windows 11",
        mft_entries=[],
        prefetch_records=[],
        presence_records=[
            ParsedPresenceRecord(artifact="Amcache", timestamp="2026-12-01T10:00:00.000Z", path="C:\\Temp\\never_ran.exe"),
            ParsedPresenceRecord(artifact="ShimCache", timestamp="2026-12-01T10:00:00.000Z", path="C:\\Temp\\never_ran.exe"),
        ],
    )
    res = detect_logless_execution(
        case_id="le-n2",
        host_node_id="host-n2",
        parsed=parsed,
        fallback_ts="2026-12-01T10:05:00.000Z",
    )
    assert res.findings == []


def test_negative_on_disk_only_when_require_deleted_set_or_disabled() -> None:
    parsed = ParsedImageData(
        hostname="WIN-OPT",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(segment=60, path="C:\\Temp\\tool.exe", filesize=1000, inuse=True)
        ],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T19:00:00.000Z",
                filename="TOOL.EXE",
                prefetch_file="TOOL.EXE-1234.pf",
                run_count=1,
            )
        ],
    )
    res_req_del = detect_logless_execution(
        case_id="le-n3a",
        host_node_id="host-n3a",
        parsed=parsed,
        fallback_ts="2026-12-01T19:05:00.000Z",
        config=DetectorRuleConfig(rule_id="rule-004", enabled=True, params={"requireMissingMftOrDelete": 1}),
    )
    assert res_req_del.findings == []

    res_disabled = detect_logless_execution(
        case_id="le-n3b",
        host_node_id="host-n3b",
        parsed=parsed,
        fallback_ts="2026-12-01T19:05:00.000Z",
        config=DetectorRuleConfig(rule_id="rule-004", enabled=False),
    )
    assert res_disabled.findings == []
