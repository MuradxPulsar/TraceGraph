"""Unit tests for Detector 2: NTFS $SI/$FN Timestomp, Zeroed Sub-Second & Copy/Installer Heuristics."""

from __future__ import annotations

from tracegraph_engine.detectors.common import DetectorRuleConfig
from tracegraph_engine.detectors.timestomp import detect_timestomps
from tracegraph_engine.parsers import ParsedImageData, ParsedMftEntry, ParsedUsnRecord


# --- POSITIVE CASES (>= 3) ---


def test_positive_si_fn_skew_corroborated_by_usn_basic_info_change_is_high() -> None:
    parsed = ParsedImageData(
        hostname="WIN-TS1",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=412,
                path="C:\\Users\\Lab\\AppData\\Local\\svc_helper.exe",
                filesize=98304,
                inuse=True,
                si_created="2024-03-01T10:00:00.000Z",
                si_modified="2024-03-01T10:00:00.000Z",
                fn_created="2026-12-01T19:00:00.000Z",
                fn_modified="2026-12-01T19:00:00.000Z",
                si_zero_subsec=True,
                fn_zero_subsec=False,
            )
        ],
        usn_records=[
            ParsedUsnRecord(
                timestamp="2026-12-01T19:00:05.000Z",
                usn=88400,
                segment_id="412",
                path="C:\\Users\\Lab\\AppData\\Local\\svc_helper.exe",
                reason="BASIC_INFO_CHANGE|CLOSE",
            )
        ],
    )
    res = detect_timestomps(
        case_id="ts-p1",
        host_node_id="host-1",
        parsed=parsed,
        fallback_ts="2026-12-01T19:05:00.000Z",
    )
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["confidence"] == "high"
    assert set(f["sources"]) == {"MFT", "$UsnJrnl"}
    assert f["mitre_id"] == "T1070.006"
    assert f["kind"] == "fact"
    assert "BASIC_INFO_CHANGE" in f["why"]
    assert f["known_false_positives"]


def test_positive_si_fn_skew_without_usn_is_medium_confidence() -> None:
    parsed = ParsedImageData(
        hostname="WIN-TS2",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=510,
                path="C:\\Temp\\payload.dll",
                filesize=4096,
                inuse=True,
                si_created="2025-01-01T00:00:00.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
            )
        ],
    )
    res = detect_timestomps(
        case_id="ts-p2",
        host_node_id="host-2",
        parsed=parsed,
        fallback_ts="2026-12-01T18:05:00.000Z",
    )
    assert len(res.findings) == 1
    assert res.findings[0]["confidence"] == "medium"
    assert res.findings[0]["sources"] == ["MFT"]


def test_positive_installer_or_zero_subsec_ambiguous_downgraded_to_low() -> None:
    parsed = ParsedImageData(
        hostname="WIN-TS3",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=601,
                path="C:\\Users\\Lab\\Downloads\\setup_tool.exe",
                filesize=102400,
                inuse=True,
                si_created="2025-06-01T12:00:00.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
                si_zero_subsec=True,
                fn_zero_subsec=False,
            ),
            ParsedMftEntry(
                segment=602,
                path="C:\\Temp\\subsec_only.bin",
                filesize=512,
                inuse=True,
                si_created="2026-12-01T18:00:00.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
                si_zero_subsec=True,
                fn_zero_subsec=False,
            ),
        ],
    )
    res = detect_timestomps(
        case_id="ts-p3",
        host_node_id="host-3",
        parsed=parsed,
        fallback_ts="2026-12-01T18:05:00.000Z",
    )
    assert len(res.findings) == 2
    assert all(f["confidence"] == "low" for f in res.findings)


# --- NEGATIVE CASES (>= 3) ---


def test_negative_normal_matching_si_and_fn_produces_zero_findings() -> None:
    parsed = ParsedImageData(
        hostname="WIN-CLEAN",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=701,
                path="C:\\Temp\\readme.txt",
                filesize=128,
                inuse=True,
                si_created="2026-12-01T18:00:00.000Z",
                si_modified="2026-12-01T18:00:02.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
                fn_modified="2026-12-01T18:00:00.000Z",
                si_zero_subsec=False,
                fn_zero_subsec=False,
            )
        ],
    )
    res = detect_timestomps(
        case_id="ts-n1",
        host_node_id="host-n1",
        parsed=parsed,
        fallback_ts="2026-12-01T18:05:00.000Z",
    )
    assert res.findings == []


def test_negative_cross_volume_file_copy_older_si_mtime_ignored() -> None:
    # Windows Explorer copy keeps source Modified time older than copy Creation time,
    # while $SI Creation equals $FN Creation -> completely normal copy artifact.
    parsed = ParsedImageData(
        hostname="WIN-COPY",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=702,
                path="C:\\Users\\Lab\\Documents\\copied.pdf",
                filesize=50000,
                inuse=True,
                si_created="2026-12-01T18:00:00.000Z",
                si_modified="2021-04-12T08:15:00.000Z",
                fn_created="2026-12-01T18:00:01.000Z",
                fn_modified="2026-12-01T18:00:01.000Z",
                si_zero_subsec=False,
                fn_zero_subsec=False,
            )
        ],
    )
    res = detect_timestomps(
        case_id="ts-n2",
        host_node_id="host-n2",
        parsed=parsed,
        fallback_ts="2026-12-01T18:05:00.000Z",
    )
    assert res.findings == []


def test_negative_archive_extract_or_small_jitter_or_disabled_rule() -> None:
    parsed = ParsedImageData(
        hostname="WIN-ZIP",
        os_version="Windows 11",
        mft_entries=[
            # Archive extraction in Downloads (zeroed subsecond only, matching creation date)
            ParsedMftEntry(
                segment=703,
                path="C:\\Users\\Lab\\Downloads\\bundle.zip",
                filesize=2048,
                inuse=True,
                si_created="2026-12-01T18:00:00.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
                si_zero_subsec=True,
                fn_zero_subsec=False,
            ),
            # Below threshold jitter (10s < 60s)
            ParsedMftEntry(
                segment=704,
                path="C:\\Temp\\minor_skew.log",
                filesize=512,
                inuse=True,
                si_created="2026-12-01T17:59:50.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
            ),
        ],
    )
    res = detect_timestomps(
        case_id="ts-n3a",
        host_node_id="host-n3a",
        parsed=parsed,
        fallback_ts="2026-12-01T18:05:00.000Z",
    )
    assert res.findings == []

    # Disabled rule suppresses all findings
    tampered = ParsedImageData(
        hostname="WIN-DIS",
        os_version="Windows 11",
        mft_entries=[
            ParsedMftEntry(
                segment=705,
                path="C:\\Temp\\evil.exe",
                filesize=100,
                inuse=True,
                si_created="2020-01-01T00:00:00.000Z",
                fn_created="2026-12-01T18:00:00.000Z",
            )
        ],
    )
    res_dis = detect_timestomps(
        case_id="ts-n3b",
        host_node_id="host-n3b",
        parsed=tampered,
        fallback_ts="2026-12-01T18:05:00.000Z",
        config=DetectorRuleConfig(rule_id="rule-002", enabled=False),
    )
    assert res_dis.findings == []
