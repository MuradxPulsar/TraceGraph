"""Unit tests for Detector 1: EVTX Log Gap, Explicit Clear (1102/104), Multi-Channel & Service Kill."""

from __future__ import annotations

from tracegraph_engine.detectors.common import DetectorRuleConfig
from tracegraph_engine.detectors.log_gap import detect_log_gaps
from tracegraph_engine.parsers import (
    ParsedEvtxRecord,
    ParsedImageData,
    ParsedPrefetchRecord,
    ParsedUsnRecord,
)


def _evtx(channel: str, rec_id: int, event_id: int, ts: str, user: str | None = None) -> ParsedEvtxRecord:
    raw = {"SubjectUserName": user} if user else {}
    return ParsedEvtxRecord(
        timestamp=ts,
        channel=channel,
        provider_name="Microsoft-Windows-Eventlog",
        event_id=event_id,
        event_record_id=rec_id,
        source_file=f"C:\\Windows\\System32\\winevt\\Logs\\{channel}.evtx",
        raw=raw,
    )


# --- POSITIVE CASES (>= 3) ---


def test_positive_security_1102_with_record_id_discontinuity() -> None:
    parsed = ParsedImageData(
        hostname="WIN-DET1",
        os_version="Windows 11",
        evtx_records=[
            _evtx("Security", 1041, 4688, "2026-12-01T10:00:00.000Z"),
            _evtx("Security", 1042, 4688, "2026-12-01T10:01:00.000Z"),
            _evtx("Security", 1058, 1102, "2026-12-01T10:02:15.000Z", user="WIN-DET1\\admin"),
        ],
    )
    res = detect_log_gaps(
        case_id="c1",
        host_node_id="host-1",
        parsed=parsed,
        fallback_ts="2026-12-01T10:05:00.000Z",
    )
    assert len(res.log_gaps) == 1
    assert res.log_gaps[0]["start_record_id"] == 1042
    assert res.log_gaps[0]["end_record_id"] == 1058
    assert res.log_gaps[0]["missing_count"] == 15
    assert res.log_gaps[0]["clear_event_id"] == 1102
    assert res.log_gaps[0]["cleared_by_user"] == "WIN-DET1\\admin"
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["kind"] == "fact"
    assert f["confidence"] == "high"
    assert f["mitre_id"] == "T1070.001"
    assert "EVTX" in f["sources"]
    assert f["why"]
    assert f["known_false_positives"]


def test_positive_system_104_standalone_clear() -> None:
    parsed = ParsedImageData(
        hostname="WIN-DET1",
        os_version="Windows 11",
        evtx_records=[
            _evtx("System", 1, 104, "2026-12-01T10:10:00.000Z", user="SYSTEM"),
        ],
    )
    res = detect_log_gaps(
        case_id="c2",
        host_node_id="host-2",
        parsed=parsed,
        fallback_ts="2026-12-01T10:10:00.000Z",
    )
    assert any(g["clear_event_id"] == 104 and g["channel"] == "System" for g in res.log_gaps)
    assert any(f["kind"] == "fact" and "104" in f["title"] for f in res.findings)


def test_positive_simultaneous_multi_channel_gaps_emit_inference() -> None:
    parsed = ParsedImageData(
        hostname="WIN-DET1",
        os_version="Windows 11",
        evtx_records=[
            _evtx("Security", 200, 4624, "2026-12-01T11:00:00.000Z"),
            _evtx("Security", 250, 1102, "2026-12-01T11:01:20.000Z"),
            _evtx("System", 80, 7036, "2026-12-01T11:00:15.000Z"),
            _evtx("System", 95, 104, "2026-12-01T11:01:45.000Z"),
        ],
    )
    res = detect_log_gaps(
        case_id="c3",
        host_node_id="host-3",
        parsed=parsed,
        fallback_ts="2026-12-01T11:02:00.000Z",
    )
    multi = [f for f in res.findings if f["mitre_id"] == "T1562.002"]
    assert len(multi) == 1
    assert multi[0]["kind"] == "inference"
    assert multi[0]["confidence"] == "high"
    assert any(n["kind"] == "inference" and n["mitre_id"] == "T1562.002" for n in res.nodes)


def test_positive_evtx_absence_with_active_execution_emits_inference() -> None:
    parsed = ParsedImageData(
        hostname="WIN-DET1",
        os_version="Windows 11",
        evtx_records=[],
        prefetch_records=[
            ParsedPrefetchRecord(
                timestamp="2026-12-01T12:00:00.000Z",
                filename="CMD.EXE",
                prefetch_file="CMD.EXE-1234.pf",
                run_count=3,
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T12:00:05.000Z",
                usn=1024,
                segment_id="44",
                path="C:\\Temp\\payload.bat",
                reason="FILE_CREATE",
            )
        ],
    )
    res = detect_log_gaps(
        case_id="c4",
        host_node_id="host-4",
        parsed=parsed,
        fallback_ts="2026-12-01T12:01:00.000Z",
    )
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["kind"] == "inference"
    assert f["confidence"] == "high"  # 2 independent active families (Prefetch + $UsnJrnl)
    assert f["mitre_id"] == "T1562.002"
    assert "absence" in f["why"].lower()


# --- NEGATIVE CASES (>= 3) ---


def test_negative_contiguous_evtx_records_produce_zero_findings() -> None:
    parsed = ParsedImageData(
        hostname="WIN-CLEAN",
        os_version="Windows 11",
        evtx_records=[
            _evtx("Security", 100, 4624, "2026-12-01T09:00:00.000Z"),
            _evtx("Security", 101, 4688, "2026-12-01T09:00:05.000Z"),
            _evtx("Security", 102, 4634, "2026-12-01T09:00:10.000Z"),
            _evtx("System", 50, 7036, "2026-12-01T09:00:02.000Z"),
            _evtx("System", 51, 7036, "2026-12-01T09:00:12.000Z"),
        ],
    )
    res = detect_log_gaps(
        case_id="neg1",
        host_node_id="host-n1",
        parsed=parsed,
        fallback_ts="2026-12-01T09:01:00.000Z",
    )
    assert res.log_gaps == []
    assert res.findings == []
    assert all(ch["integrityStatus"] == "intact" for ch in res.log_channels)


def test_negative_non_overlapping_channel_gaps_do_not_trigger_multichannel_inference() -> None:
    parsed = ParsedImageData(
        hostname="WIN-NEG2",
        os_version="Windows 11",
        evtx_records=[
            _evtx("Security", 10, 4624, "2026-12-01T01:00:00.000Z"),
            _evtx("Security", 20, 4624, "2026-12-01T01:01:00.000Z"),
            _evtx("System", 30, 7036, "2026-12-01T05:00:00.000Z"),
            _evtx("System", 40, 7036, "2026-12-01T05:01:00.000Z"),
        ],
    )
    res = detect_log_gaps(
        case_id="neg2",
        host_node_id="host-n2",
        parsed=parsed,
        fallback_ts="2026-12-01T05:05:00.000Z",
    )
    # 2 separate per-channel gaps exist, but NOT simultaneous multi-channel kill inference
    assert not any(f["mitre_id"] == "T1562.002" for f in res.findings)


def test_negative_empty_non_os_volume_or_disabled_rule_emits_nothing() -> None:
    empty = ParsedImageData(hostname="DATA-VOL", os_version="Unknown")
    res_empty = detect_log_gaps(
        case_id="neg3a",
        host_node_id="host-n3a",
        parsed=empty,
        fallback_ts="2026-12-01T00:00:00.000Z",
    )
    assert res_empty.findings == []

    # Active volume with detector explicitly disabled via SQLite rule toggle
    active = ParsedImageData(
        hostname="WIN-DISABLED",
        os_version="Windows 11",
        evtx_records=[_evtx("Security", 1, 1102, "2026-12-01T00:00:00.000Z")],
    )
    res_disabled = detect_log_gaps(
        case_id="neg3b",
        host_node_id="host-n3b",
        parsed=active,
        fallback_ts="2026-12-01T00:00:00.000Z",
        config=DetectorRuleConfig(rule_id="rule-001", enabled=False),
    )
    assert res_disabled.findings == []
