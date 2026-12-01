"""Synthetic forensic fixture generator for TraceGraph unit tests (zero real malware or evidence)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace


def utc_dt(year: int, month: int, day: int, hour: int, minute: int, second: int) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def make_synthetic_image_file(dest_dir: Path, name: str = "synthetic_lab.raw") -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    img_path = dest_dir / name
    # Deterministic 64 KiB synthetic payload
    img_path.write_bytes(b"TRACEGRAPH-SYNTHETIC-FIXTURE-001" * 2048)
    return img_path


@dataclass
class _Desc:
    name: str


class SyntheticDissectTarget:
    """In-memory synthetic Dissect Target exposing real plugin method signatures."""

    hostname = "SYNTH-LAB01"
    os = "Windows 11 Lab Synthetic"

    def __init__(self, *, missing_prefetch: bool = False, missing_srum: bool = False) -> None:
        self._missing_prefetch = missing_prefetch
        self._missing_srum = missing_srum
        self.closed = False

        self.mft = SimpleNamespace(records=self._mft_records)
        self.amcache = SimpleNamespace(
            application_files=self._amcache_records,
            files=lambda: [],
        )
        self.sru = SimpleNamespace(network_data=self._sru_network_data)

    def _mft_records(self, compact: bool = False):
        del compact
        # Normal system binary ($SI and $FN match)
        yield SimpleNamespace(
            _descriptor=_Desc("filesystem/ntfs/mft/std/compact"),
            segment=101,
            path="C:\\Windows\\System32\\notepad.exe",
            filesize=201728,
            inuse=True,
            creation_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_modification_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_change_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_access_time=utc_dt(2026, 11, 30, 3, 0, 0),
        )
        yield SimpleNamespace(
            _descriptor=_Desc("filesystem/ntfs/mft/filename/compact"),
            filename_index=0,
            segment=101,
            path="C:\\Windows\\System32\\notepad.exe",
            filesize=201728,
            inuse=True,
            creation_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_modification_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_change_time=utc_dt(2026, 11, 1, 10, 0, 0),
            last_access_time=utc_dt(2026, 11, 30, 3, 0, 0),
        )

        # Timestomped binary ($SI forged to 2021 while $FN is 2026-11-30)
        yield SimpleNamespace(
            _descriptor=_Desc("filesystem/ntfs/mft/std/compact"),
            segment=204,
            path="C:\\ProgramData\\svchost_update.exe",
            filesize=94208,
            inuse=True,
            creation_time=utc_dt(2021, 4, 12, 9, 15, 0),
            last_modification_time=utc_dt(2021, 4, 12, 9, 15, 0),
            last_change_time=utc_dt(2021, 4, 12, 9, 15, 0),
            last_access_time=utc_dt(2026, 11, 30, 3, 12, 0),
        )
        yield SimpleNamespace(
            _descriptor=_Desc("filesystem/ntfs/mft/filename/compact"),
            filename_index=0,
            segment=204,
            path="C:\\ProgramData\\svchost_update.exe",
            filesize=94208,
            inuse=True,
            creation_time=utc_dt(2026, 11, 30, 3, 11, 4),
            last_modification_time=utc_dt(2026, 11, 30, 3, 11, 4),
            last_change_time=utc_dt(2026, 11, 30, 3, 11, 4),
            last_access_time=utc_dt(2026, 11, 30, 3, 11, 4),
        )

    def usnjrnl(self):
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 11, 4),
            usn=800010,
            segment_id="204#1",
            path="C:\\ProgramData\\svchost_update.exe",
            reason="FILE_CREATE|CLOSE",
            source="DATA_MANAGEMENT",
            attr="ARCHIVE",
        )
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 16, 45),
            usn=800450,
            segment_id="305#1",
            path="C:\\Users\\Public\\Temp\\mimikatz.exe",
            reason="FILE_DELETE|CLOSE",
            source="DATA_MANAGEMENT",
            attr="ARCHIVE",
        )

    def prefetch(self, compact: bool = False):
        del compact
        if self._missing_prefetch:
            from dissect.target.exceptions import UnsupportedPluginError

            raise UnsupportedPluginError("No prefetch files found")
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 12, 5),
            filename="svchost_update.exe",
            prefetch="SVCHOST_UPDATE.EXE-9F2011AA.pf",
            runcount=1,
            linkedfiles=["C:\\ProgramData\\svchost_update.exe"],
            previousruns=[],
        )
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 14, 22),
            filename="mimikatz.exe",
            prefetch="MIMIKATZ.EXE-A1B2C3D4.pf",
            runcount=1,
            linkedfiles=["C:\\Users\\Public\\Temp\\mimikatz.exe"],
            previousruns=[],
        )

    def evtx(self):
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 10, 0),
            Channel="Security",
            Provider_Name="Microsoft-Windows-Security-Auditing",
            EventID=4688,
            EventRecordID=1042,
            source="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            Computer="SYNTH-LAB01",
            SubjectUserName="labadmin",
        )
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 18, 10),
            Channel="Security",
            Provider_Name="Microsoft-Windows-Eventlog",
            EventID=1102,
            EventRecordID=1058,
            source="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            Computer="SYNTH-LAB01",
            SubjectUserName="labadmin",
        )

    def _amcache_records(self):
        yield SimpleNamespace(
            last_modified_timestamp=utc_dt(2026, 11, 30, 3, 14, 10),
            path="C:\\Users\\Public\\Temp\\mimikatz.exe",
            digest="sha1:6a3d49b81e7c9c2102fa00321d5d8821c8fa0e71",
        )

    def shimcache(self):
        yield SimpleNamespace(
            last_modified=utc_dt(2026, 11, 30, 3, 11, 18),
            path="C:\\ProgramData\\svchost_update.exe",
        )

    def _sru_network_data(self):
        if self._missing_srum:
            from dissect.target.exceptions import UnsupportedPluginError

            raise UnsupportedPluginError("No SRUDB found")
        yield SimpleNamespace(
            ts=utc_dt(2026, 11, 30, 3, 27, 41),
            app="C:\\ProgramData\\svchost_update.exe",
            bytes_sent=1_288_490_188,
            bytes_recvd=4096,
        )

    def bam(self):
        return []

    def close(self) -> None:
        self.closed = True
