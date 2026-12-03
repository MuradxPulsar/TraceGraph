from __future__ import annotations

import hashlib
import os
import platform
import shutil
import socket
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from dissect.eventlog.evtx import Evtx

from tracegraph_engine.parsers import (
    ArtifactSummary,
    ParsedEvtxRecord,
    ParsedImageData,
    ParsedMftEntry,
    ParsedPrefetchRecord,
    to_utc_iso,
)


def list_local_disks() -> list[dict[str, Any]]:
    """Discover local mounted volumes read-only, sorting the current OS drive first as 'Your System'."""
    host = socket.gethostname() or "LOCAL-HOST"
    os_ver = f"{platform.system()} {platform.release()}".strip()
    disks: list[dict[str, Any]] = []

    if os.name == "nt":
        sys_drive = (os.environ.get("SystemDrive", "C:") or "C:").rstrip("\\/").upper()
        for letter in string.ascii_uppercase:
            mount = f"{letter}:\\"
            if not os.path.exists(mount):
                continue
            try:
                usage = shutil.disk_usage(mount)
            except OSError:
                continue
            is_sys = f"{letter}:" == sys_drive
            disks.append(
                {
                    "id": f"disk-{letter.lower()}",
                    "label": f"System Disk ({letter}:)" if is_sys else f"Local Volume ({letter}:)",
                    "mountPath": mount,
                    "hostName": host,
                    "osVersion": os_ver,
                    "totalBytes": usage.total,
                    "usedBytes": usage.used,
                    "freeBytes": usage.free,
                    "isCurrentSystem": is_sys,
                }
            )
    else:
        try:
            usage = shutil.disk_usage("/")
            disks.append(
                {
                    "id": "disk-root",
                    "label": "Your System",
                    "mountPath": "/",
                    "hostName": host,
                    "osVersion": os_ver,
                    "totalBytes": usage.total,
                    "usedBytes": usage.used,
                    "freeBytes": usage.free,
                    "isCurrentSystem": True,
                }
            )
        except OSError:
            pass

    disks.sort(key=lambda d: (0 if d["isCurrentSystem"] else 1, d["mountPath"]))
    return disks


def parse_live_local_drive(
    root_path: Path,
    progress_cb: Callable[[str, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[ParsedImageData, str, int]:
    """Read-only triage scan of a mounted local drive (never modifies any file)."""
    def emit(stage: str, pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(stage, pct, msg)

    def cancelled() -> bool:
        return bool(cancel_check and cancel_check())

    host = socket.gethostname() or "LOCAL-HOST"
    os_ver = f"{platform.system()} {platform.release()}".strip()
    try:
        usage = shutil.disk_usage(str(root_path))
        size_bytes = usage.used
    except OSError:
        size_bytes = 0

    mft_entries: list[ParsedMftEntry] = []
    prefetch_records: list[ParsedPrefetchRecord] = []
    evtx_records: list[ParsedEvtxRecord] = []
    hasher = hashlib.sha256()
    hasher.update(f"{host}|{os_ver}|{root_path}".encode("utf-8"))

    # 1. Read-only filesystem metadata sampling (safe user/public/temp directories)
    emit("mft", 25, f"Inspecting readable filesystem metadata on {root_path}...")
    sample_dirs = [
        root_path / "Users" / "Public",
        root_path / "Windows" / "Temp",
        Path.home() / "Desktop",
        Path.home() / "Downloads",
    ]
    seg_id = 1
    for d in sample_dirs:
        if cancelled():
            raise InterruptedError("Ingest cancelled")
        if not d.exists() or not d.is_dir():
            continue
        try:
            for entry in os.scandir(d):
                if len(mft_entries) >= 300:
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                created = to_utc_iso(datetime.fromtimestamp(st.st_ctime, tz=timezone.utc))
                modified = to_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))
                accessed = to_utc_iso(datetime.fromtimestamp(st.st_atime, tz=timezone.utc))
                mft_entries.append(
                    ParsedMftEntry(
                        segment=seg_id,
                        path=entry.path,
                        filesize=st.st_size,
                        inuse=True,
                        si_created=created,
                        si_modified=modified,
                        si_changed=modified,
                        si_accessed=accessed,
                        fn_created=created,
                        fn_modified=modified,
                        fn_changed=modified,
                        fn_accessed=accessed,
                    )
                )
                hasher.update(f"{entry.path}|{st.st_size}|{modified}".encode("utf-8", errors="ignore"))
                seg_id += 1
        except OSError:
            continue

    # 2. Read-only Prefetch inspection (if accessible)
    emit("prefetch", 55, "Inspecting Windows Prefetch cache (read-only)...")
    pf_dir = root_path / "Windows" / "Prefetch"
    pf_locked = False
    if pf_dir.exists():
        try:
            for entry in os.scandir(pf_dir):
                if cancelled():
                    raise InterruptedError("Ingest cancelled")
                if not entry.name.lower().endswith(".pf"):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                ts = to_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))
                exe_name = entry.name.split("-")[0] if "-" in entry.name else entry.name
                prefetch_records.append(
                    ParsedPrefetchRecord(
                        timestamp=ts,
                        filename=exe_name,
                        prefetch_file=entry.name,
                        run_count=1,
                        linked_files=[],
                    )
                )
                hasher.update(f"pf|{entry.name}|{ts}".encode("utf-8", errors="ignore"))
                if len(prefetch_records) >= 200:
                    break
        except PermissionError:
            pf_locked = True
        except OSError:
            pf_locked = True

    # 3. Read-only EVTX inspection (parses every accessible .evtx via Dissect)
    emit("evtx", 75, "Inspecting accessible Windows EVTX channels (read-only)...")
    evtx_dir = root_path / "Windows" / "System32" / "winevt" / "Logs"
    locked_evtx_count = 0
    if evtx_dir.exists():
        try:
            for fp in sorted(evtx_dir.glob("*.evtx"))[:40]:
                if cancelled():
                    raise InterruptedError("Ingest cancelled")
                if len(evtx_records) >= 1500:
                    break
                try:
                    with open(fp, "rb") as fh:
                        ev = Evtx(fh)
                        per_file = 0
                        for rec in ev:
                            if per_file >= 120 or len(evtx_records) >= 1500:
                                break
                            rec_id = rec.get("EventRecordID")
                            ev_id = rec.get("EventID")
                            channel = str(rec.get("Channel") or fp.stem)
                            ts = to_utc_iso(rec.get("TimeCreated") or rec.timestamp)
                            provider = str(rec.get("Provider") or "")
                            evtx_records.append(
                                ParsedEvtxRecord(
                                    timestamp=ts,
                                    channel=channel,
                                    provider_name=provider,
                                    event_id=int(ev_id) if ev_id is not None else 0,
                                    event_record_id=int(rec_id) if rec_id is not None else None,
                                    source_file=str(fp),
                                    raw={"computer": host},
                                )
                            )
                            per_file += 1
                except PermissionError:
                    locked_evtx_count += 1
                except Exception:
                    continue
        except OSError:
            pass

    emit("evtx", 90, f"Live read-only triage complete ({len(mft_entries)} files, {len(prefetch_records)} Prefetch, {len(evtx_records)} EVTX).")

    artifacts = [
        ArtifactSummary(
            artifact="MFT",
            status="found" if mft_entries else "missing",
            record_count=len(mft_entries),
            note=f"{len(mft_entries)} readable local files inspected (raw $MFT requires Administrator or offline VHD/E01 image).",
        ),
        ArtifactSummary(
            artifact="$UsnJrnl",
            status="missing",
            record_count=0,
            note="Raw $UsnJrnl:$J requires Administrator privileges or an offline forensic image.",
        ),
        ArtifactSummary(
            artifact="Prefetch",
            status="found" if prefetch_records else "missing",
            record_count=len(prefetch_records),
            note=(
                f"{len(prefetch_records)} Prefetch (.pf) entries read."
                if prefetch_records
                else ("Windows\\Prefetch requires Administrator access on a live OS." if pf_locked else "No Prefetch entries accessible.")
            ),
        ),
        ArtifactSummary(
            artifact="EVTX",
            status="found" if evtx_records else "missing",
            record_count=len(evtx_records),
            note=(
                f"{len(evtx_records)} EVTX records parsed ({locked_evtx_count} protected channels locked by live OS)."
                if evtx_records
                else f"Live OS locked {locked_evtx_count} EVTX channels; run elevated or ingest an offline VHD/E01 for full logs."
            ),
        ),
    ]

    result = ParsedImageData(
        hostname=host,
        os_version=os_ver,
        mft_entries=mft_entries,
        usn_records=[],
        prefetch_records=prefetch_records,
        evtx_records=evtx_records,
        artifact_summaries=artifacts,
        is_live_triage=True,
    )
    return result, hasher.hexdigest(), size_bytes
