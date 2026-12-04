from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from dissect.target import Target
from dissect.target.exceptions import Error as DissectError
from dissect.target.exceptions import UnsupportedPluginError

PRESENCE_EVIDENCE_NOTE = "presence evidence, not proof of execution"


class EvidenceOpenError(RuntimeError):
    """Raised when Dissect cannot open or recognize a forensic evidence file."""


def to_utc_iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            dt = datetime.fromisoformat(stripped.replace("Z", "+00:00"))
        except ValueError:
            return None
    elif isinstance(value, datetime):
        dt = value
    else:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def safe_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def safe_int(value: Any, default: int | None = None) -> int | None:
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass
class ParsedMftEntry:
    segment: int
    path: str
    filesize: int
    inuse: bool
    si_created: str | None = None
    si_modified: str | None = None
    si_changed: str | None = None
    si_accessed: str | None = None
    fn_created: str | None = None
    fn_modified: str | None = None
    fn_changed: str | None = None
    fn_accessed: str | None = None
    si_zero_subsec: bool = False
    fn_zero_subsec: bool = False
    is_timestomped: bool = False


@dataclass
class ParsedUsnRecord:
    timestamp: str | None
    usn: int
    segment_id: str
    path: str
    reason: str
    source: str = ""
    attr: str = ""


@dataclass
class ParsedPrefetchRecord:
    timestamp: str | None
    filename: str
    prefetch_file: str
    run_count: int
    linked_files: list[str] = field(default_factory=list)
    previous_runs: list[str] = field(default_factory=list)


@dataclass
class ParsedEvtxRecord:
    timestamp: str | None
    channel: str
    provider_name: str
    event_id: int
    event_record_id: int | None
    source_file: str
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedPresenceRecord:
    artifact: str  # "Amcache" | "ShimCache" | "BAM"
    timestamp: str | None
    path: str
    sha1: str | None = None


@dataclass
class ParsedSrumNetworkRecord:
    hour_start: str
    hour_end: str
    app: str
    bytes_sent: int
    bytes_recvd: int


@dataclass
class ParsedAccessRecord:
    artifact: str  # "LNK" | "JumpLists"
    timestamp: str | None
    path: str
    target_path: str = ""
    arguments: str = ""
    source_file: str = ""


@dataclass
class ParsedPersistenceRecord:
    artifact: str  # "RunKeys" | "Services" | "ScheduledTasks"
    timestamp: str | None
    name: str
    command: str
    location: str
    user: str = ""
    enabled: bool = True


@dataclass
class ArtifactSummary:
    artifact: str
    status: str  # "found" | "missing" | "tampered"
    record_count: int
    note: str
    presence_only: bool = False


@dataclass
class ParsedImageData:
    hostname: str
    os_version: str
    mft_entries: list[ParsedMftEntry] = field(default_factory=list)
    usn_records: list[ParsedUsnRecord] = field(default_factory=list)
    usn_first_record_at: str | None = None
    usn_first_usn: int | None = None
    prefetch_records: list[ParsedPrefetchRecord] = field(default_factory=list)
    evtx_records: list[ParsedEvtxRecord] = field(default_factory=list)
    presence_records: list[ParsedPresenceRecord] = field(default_factory=list)
    srum_records: list[ParsedSrumNetworkRecord] = field(default_factory=list)
    access_records: list[ParsedAccessRecord] = field(default_factory=list)
    persistence_records: list[ParsedPersistenceRecord] = field(default_factory=list)
    artifact_summaries: list[ArtifactSummary] = field(default_factory=list)
    is_live_triage: bool = False


def _safe_plugin_iter(target: Any, attr_path: tuple[str, ...], **kwargs: Any) -> tuple[bool, list[Any], str | None]:
    """Safely resolve a Dissect Target plugin attribute (which triggers lazy load) and iterate it."""
    try:
        obj = target
        for part in attr_path:
            obj = getattr(obj, part)
        if obj is None:
            return False, [], f"Plugin {'.'.join(attr_path)} unavailable."
        items = list(obj(**kwargs))
        return True, items, None
    except UnsupportedPluginError as exc:
        return False, [], str(exc)
    except DissectError as exc:
        return False, [], str(exc)
    except Exception as exc:
        return False, [], f"{type(exc).__name__}: {exc}"


def parse_mft_from_target(
    target: Any,
    *,
    max_entries: int = 50000,
) -> tuple[ArtifactSummary, list[ParsedMftEntry]]:
    """Parse $MFT using Dissect `mft.records(compact=True)`, capturing both $SI and $FN timestamps."""
    ok, records, err = _safe_plugin_iter(target, ("mft", "records"), compact=True)
    if not ok:
        return ArtifactSummary("MFT", "missing", 0, err or "No NTFS $MFT found."), []

    by_key: dict[tuple[int, str], ParsedMftEntry] = {}
    for rec in records:
        segment = safe_int(getattr(rec, "segment", None), 0) or 0
        path = safe_str(getattr(rec, "path", ""))
        key = (segment, path)
        entry = by_key.get(key)
        if entry is None:
            if len(by_key) >= max_entries:
                continue
            entry = ParsedMftEntry(
                segment=segment,
                path=path,
                filesize=safe_int(getattr(rec, "filesize", 0), 0) or 0,
                inuse=bool(getattr(rec, "inuse", True)),
            )
            by_key[key] = entry

        desc = getattr(rec, "_descriptor", None) or getattr(rec, "descriptor", None)
        desc_name = safe_str(getattr(desc, "name", "")).lower()
        is_fn = "filename" in desc_name or getattr(rec, "filename_index", None) is not None

        raw_c = getattr(rec, "creation_time", None)
        raw_m = getattr(rec, "last_modification_time", None)
        raw_ch = getattr(rec, "last_change_time", None)
        raw_a = getattr(rec, "last_access_time", None)

        c_ts = to_utc_iso(raw_c)
        m_ts = to_utc_iso(raw_m)
        ch_ts = to_utc_iso(raw_ch)
        a_ts = to_utc_iso(raw_a)

        raw_times = [dt for dt in (raw_c, raw_m) if isinstance(dt, datetime)]
        all_zero_us = bool(raw_times) and all(dt.microsecond == 0 for dt in raw_times)

        if is_fn:
            entry.fn_created = entry.fn_created or c_ts
            entry.fn_modified = entry.fn_modified or m_ts
            entry.fn_changed = entry.fn_changed or ch_ts
            entry.fn_accessed = entry.fn_accessed or a_ts
            if raw_times:
                entry.fn_zero_subsec = all_zero_us
        else:
            entry.si_created = entry.si_created or c_ts
            entry.si_modified = entry.si_modified or m_ts
            entry.si_changed = entry.si_changed or ch_ts
            entry.si_accessed = entry.si_accessed or a_ts
            if raw_times:
                entry.si_zero_subsec = all_zero_us

    entries = list(by_key.values())
    timestomped_count = 0
    for entry in entries:
        if entry.si_created and entry.fn_created:
            try:
                si_dt = datetime.fromisoformat(entry.si_created.replace("Z", "+00:00"))
                fn_dt = datetime.fromisoformat(entry.fn_created.replace("Z", "+00:00"))
                # Detect $SI forged earlier than $FN by > 60 seconds
                if (fn_dt - si_dt).total_seconds() > 60:
                    entry.is_timestomped = True
                    timestomped_count += 1
            except ValueError:
                pass

    status = "tampered" if timestomped_count > 0 else ("found" if entries else "missing")
    note = (
        f"Parsed {len(entries)} $MFT entries; {timestomped_count} $SI/$FN timestomp anomalies."
        if timestomped_count > 0
        else (f"Parsed {len(entries)} $MFT entries ($SI and $FN intact)." if entries else "No $MFT records.")
    )
    return ArtifactSummary("MFT", status, len(entries), note), entries


def parse_usnjrnl_from_target(
    target: Any,
    *,
    max_records: int = 50000,
) -> tuple[ArtifactSummary, list[ParsedUsnRecord], str | None, int | None]:
    """Parse $UsnJrnl:$J using Dissect `target.usnjrnl()`."""
    ok, records, err = _safe_plugin_iter(target, ("usnjrnl",))
    if not ok:
        return ArtifactSummary("$UsnJrnl", "missing", 0, err or "No $UsnJrnl found."), [], None, None

    parsed: list[ParsedUsnRecord] = []
    first_ts: str | None = None
    first_usn: int | None = None

    for rec in records:
        ts_iso = to_utc_iso(getattr(rec, "ts", None))
        usn_val = safe_int(getattr(rec, "usn", 0), 0) or 0
        if first_usn is None or usn_val < first_usn:
            first_usn = usn_val
        if ts_iso and (first_ts is None or ts_iso < first_ts):
            first_ts = ts_iso

        if len(parsed) < max_records:
            parsed.append(
                ParsedUsnRecord(
                    timestamp=ts_iso,
                    usn=usn_val,
                    segment_id=safe_str(getattr(rec, "segment_id", "")),
                    path=safe_str(getattr(rec, "path", "")),
                    reason=safe_str(getattr(rec, "reason", "")),
                    source=safe_str(getattr(rec, "source", "")),
                    attr=safe_str(getattr(rec, "attr", "")),
                )
            )

    status = "found" if parsed else "missing"
    note = (
        f"Parsed {len(parsed)} $UsnJrnl records (earliest UTC: {first_ts or 'unknown'})."
        if parsed
        else "No $UsnJrnl records found."
    )
    return ArtifactSummary("$UsnJrnl", status, len(parsed), note), parsed, first_ts, first_usn


def parse_prefetch_from_target(target: Any) -> tuple[ArtifactSummary, list[ParsedPrefetchRecord]]:
    """Parse Prefetch files using Dissect `target.prefetch(compact=True)`."""
    ok, records, err = _safe_plugin_iter(target, ("prefetch",), compact=True)
    if not ok:
        return ArtifactSummary("Prefetch", "missing", 0, err or "No Prefetch files found."), []

    parsed: list[ParsedPrefetchRecord] = []
    for rec in records:
        prev_runs = [
            ts for ts in (to_utc_iso(x) for x in (getattr(rec, "previousruns", None) or [])) if ts
        ]
        linked = [safe_str(x) for x in (getattr(rec, "linkedfiles", None) or [])]
        parsed.append(
            ParsedPrefetchRecord(
                timestamp=to_utc_iso(getattr(rec, "ts", None)),
                filename=safe_str(getattr(rec, "filename", "")),
                prefetch_file=safe_str(getattr(rec, "prefetch", "")),
                run_count=safe_int(getattr(rec, "runcount", 1), 1) or 1,
                linked_files=linked[:25],
                previous_runs=prev_runs,
            )
        )

    status = "found" if parsed else "missing"
    note = f"Parsed {len(parsed)} Prefetch execution files." if parsed else "No Prefetch files found."
    return ArtifactSummary("Prefetch", status, len(parsed), note), parsed


def parse_evtx_from_target(
    target: Any,
    *,
    max_records: int = 50000,
) -> tuple[ArtifactSummary, list[ParsedEvtxRecord]]:
    """Parse Windows Event Logs using Dissect `target.evtx()`."""
    ok, records, err = _safe_plugin_iter(target, ("evtx",))
    if not ok:
        return ArtifactSummary("EVTX", "missing", 0, err or "No EVTX logs found."), []

    parsed: list[ParsedEvtxRecord] = []
    clear_events = 0
    for rec in records:
        if len(parsed) >= max_records:
            break
        event_id = safe_int(getattr(rec, "EventID", None), 0) or 0
        record_id = safe_int(getattr(rec, "EventRecordID", None), None)
        channel = safe_str(getattr(rec, "Channel", "")) or Path(safe_str(getattr(rec, "source", "Unknown"))).stem
        provider = safe_str(getattr(rec, "Provider_Name", ""))
        source_file = safe_str(getattr(rec, "source", ""))
        ts_iso = to_utc_iso(getattr(rec, "ts", None))
        if event_id in (1102, 104):
            clear_events += 1

        raw_dict: dict[str, Any] = {}
        for attr in ("Computer", "SubjectUserName", "TargetUserName", "ProcessName", "NewProcessName", "CommandLine"):
            val = getattr(rec, attr, None)
            if val is not None:
                raw_dict[attr] = safe_str(val)

        parsed.append(
            ParsedEvtxRecord(
                timestamp=ts_iso,
                channel=channel,
                provider_name=provider,
                event_id=event_id,
                event_record_id=record_id,
                source_file=source_file,
                raw=raw_dict,
            )
        )

    status = "tampered" if clear_events > 0 else ("found" if parsed else "missing")
    note = (
        f"Parsed {len(parsed)} EVTX records; {clear_events} log-clear events (1102/104) detected."
        if clear_events > 0
        else (f"Parsed {len(parsed)} EVTX records." if parsed else "No EVTX records found.")
    )
    return ArtifactSummary("EVTX", status, len(parsed), note), parsed


def parse_presence_and_srum(
    target: Any,
) -> tuple[list[ArtifactSummary], list[ParsedPresenceRecord], list[ParsedSrumNetworkRecord]]:
    """Inspect Amcache, ShimCache, BAM (presence), and SRUM (hourly buckets) if present."""
    summaries: list[ArtifactSummary] = []
    presence_records: list[ParsedPresenceRecord] = []
    srum_records: list[ParsedSrumNetworkRecord] = []

    # Amcache (presence evidence, not proof of execution)
    amcache_items: list[Any] = []
    for method_name in ("application_files", "files"):
        ok, recs, _ = _safe_plugin_iter(target, ("amcache", method_name))
        if ok and recs:
            amcache_items.extend(recs)
    for rec in amcache_items[:500]:
        presence_records.append(
            ParsedPresenceRecord(
                artifact="Amcache",
                timestamp=to_utc_iso(getattr(rec, "last_modified_timestamp", None) or getattr(rec, "mtime_regf", None)),
                path=safe_str(getattr(rec, "path", "") or getattr(rec, "full_path", "")),
                sha1=safe_str(getattr(rec, "digest", None) or getattr(rec, "sha1", None)) or None,
            )
        )
    summaries.append(
        ArtifactSummary(
            "Amcache",
            "found" if amcache_items else "missing",
            len(amcache_items),
            (
                f"{len(amcache_items)} inventory entries — {PRESENCE_EVIDENCE_NOTE}."
                if amcache_items
                else f"Amcache hive absent — {PRESENCE_EVIDENCE_NOTE}."
            ),
            presence_only=True,
        )
    )

    # ShimCache (presence evidence, not proof of execution)
    ok_shim, shim_recs, _ = _safe_plugin_iter(target, ("shimcache",))
    shim_items: list[Any] = shim_recs if ok_shim else []
    for rec in shim_items[:500]:
        presence_records.append(
            ParsedPresenceRecord(
                artifact="ShimCache",
                timestamp=to_utc_iso(getattr(rec, "last_modified", None)),
                path=safe_str(getattr(rec, "path", "")),
            )
        )
    summaries.append(
        ArtifactSummary(
            "ShimCache",
            "found" if shim_items else "missing",
            len(shim_items),
            (
                f"{len(shim_items)} AppCompatCache entries — {PRESENCE_EVIDENCE_NOTE}."
                if shim_items
                else f"ShimCache absent — {PRESENCE_EVIDENCE_NOTE}."
            ),
            presence_only=True,
        )
    )

    # SRUM (hourly windows ONLY)
    ok_sru, sru_recs, _ = _safe_plugin_iter(target, ("sru", "network_data"))
    srum_raw: list[Any] = sru_recs if ok_sru else []

    hourly_agg: dict[tuple[str, str], ParsedSrumNetworkRecord] = {}
    for rec in srum_raw:
        ts_iso = to_utc_iso(getattr(rec, "ts", None))
        if not ts_iso:
            continue
        dt = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
        hour_start_dt = dt.replace(minute=0, second=0, microsecond=0)
        from datetime import timedelta

        hour_end_dt = hour_start_dt + timedelta(hours=1)
        h_start = hour_start_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        h_end = hour_end_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        app = safe_str(getattr(rec, "app", "unknown"))
        sent = safe_int(getattr(rec, "bytes_sent", 0), 0) or 0
        recvd = safe_int(getattr(rec, "bytes_recvd", 0), 0) or 0
        key = (h_start, app)
        if key not in hourly_agg:
            hourly_agg[key] = ParsedSrumNetworkRecord(h_start, h_end, app, sent, recvd)
        else:
            hourly_agg[key].bytes_sent += sent
            hourly_agg[key].bytes_recvd += recvd

    srum_records = list(hourly_agg.values())
    summaries.append(
        ArtifactSummary(
            "SRUM",
            "found" if srum_raw else "missing",
            len(srum_raw),
            (
                f"{len(srum_raw)} SRUM network records aggregated into {len(srum_records)} hourly UTC windows."
                if srum_raw
                else "SRUDB.dat absent or empty."
            ),
        )
    )

    # BAM
    ok_bam, bam_recs, _ = _safe_plugin_iter(target, ("bam",))
    bam_items: list[Any] = bam_recs if ok_bam else []
    for rec in bam_items[:500]:
        presence_records.append(
            ParsedPresenceRecord(
                artifact="BAM",
                timestamp=to_utc_iso(getattr(rec, "ts", None)),
                path=safe_str(getattr(rec, "path", "")),
            )
        )
    summaries.append(
        ArtifactSummary(
            "BAM",
            "found" if bam_items else "missing",
            len(bam_items),
            f"{len(bam_items)} BAM registry entries parsed." if bam_items else "BAM registry keys absent.",
        )
    )

    return summaries, presence_records, srum_records


def parse_lnk_and_jumplists(
    target: Any,
) -> tuple[list[ArtifactSummary], list[ParsedAccessRecord]]:
    """Parse Windows LNK shortcuts and JumpList (Automatic/CustomDestinations) access records."""
    summaries: list[ArtifactSummary] = []
    records: list[ParsedAccessRecord] = []

    ok_lnk, lnk_recs, _ = _safe_plugin_iter(target, ("lnk",))
    lnk_items = lnk_recs if ok_lnk else []
    for rec in lnk_items[:500]:
        ts = to_utc_iso(
            getattr(rec, "lnk_mtime", None)
            or getattr(rec, "target_mtime", None)
            or getattr(rec, "lnk_ctime", None)
            or getattr(rec, "lnk_atime", None)
        )
        target_path = safe_str(
            getattr(rec, "lnk_full_path", None)
            or getattr(rec, "local_base_path", None)
            or getattr(rec, "lnk_relativepath", None)
            or getattr(rec, "lnk_name", "")
        )
        source_file = safe_str(getattr(rec, "lnk_path", "") or getattr(rec, "lnk_name", ""))
        args = safe_str(getattr(rec, "lnk_arguments", ""))
        records.append(
            ParsedAccessRecord(
                artifact="LNK",
                timestamp=ts,
                path=target_path or source_file,
                target_path=target_path,
                arguments=args,
                source_file=source_file,
            )
        )
    summaries.append(
        ArtifactSummary(
            "LNK",
            "found" if lnk_items else "missing",
            len(lnk_items),
            (
                f"Parsed {len(lnk_items)} Windows LNK shortcut access artifacts."
                if lnk_items
                else "No LNK shortcut files found."
            ),
        )
    )

    jl_items: list[Any] = []
    for sub_method in ("automatic_destination", "custom_destination"):
        ok_jl, jl_recs, _ = _safe_plugin_iter(target, ("jumplist", sub_method))
        if ok_jl and jl_recs:
            jl_items.extend(jl_recs)
    for rec in jl_items[:500]:
        ts = to_utc_iso(
            getattr(rec, "lnk_mtime", None)
            or getattr(rec, "target_mtime", None)
            or getattr(rec, "lnk_ctime", None)
            or getattr(rec, "lnk_atime", None)
        )
        target_path = safe_str(
            getattr(rec, "lnk_full_path", None)
            or getattr(rec, "local_base_path", None)
            or getattr(rec, "lnk_relativepath", None)
            or getattr(rec, "application_name", "")
        )
        source_file = safe_str(
            getattr(rec, "lnk_path", None)
            or getattr(rec, "application_id", None)
            or getattr(rec, "application_name", "")
        )
        args = safe_str(getattr(rec, "lnk_arguments", ""))
        records.append(
            ParsedAccessRecord(
                artifact="JumpLists",
                timestamp=ts,
                path=target_path or source_file,
                target_path=target_path,
                arguments=args,
                source_file=source_file,
            )
        )
    summaries.append(
        ArtifactSummary(
            "JumpLists",
            "found" if jl_items else "missing",
            len(jl_items),
            (
                f"Parsed {len(jl_items)} JumpList (Automatic/CustomDestination) entries."
                if jl_items
                else "No JumpList files found."
            ),
        )
    )

    return summaries, records


def parse_registry_persistence(
    target: Any,
) -> tuple[ArtifactSummary, list[ParsedPersistenceRecord]]:
    """Parse Registry Run/RunOnce keys, Windows Services, and Scheduled Tasks (read-only)."""
    records: list[ParsedPersistenceRecord] = []

    ok_rk, rk_recs, _ = _safe_plugin_iter(target, ("runkeys",))
    rk_count = 0
    if ok_rk:
        for rec in rk_recs[:500]:
            rk_count += 1
            records.append(
                ParsedPersistenceRecord(
                    artifact="RunKeys",
                    timestamp=to_utc_iso(getattr(rec, "ts", None)),
                    name=safe_str(getattr(rec, "name", "")),
                    command=safe_str(getattr(rec, "command", "")),
                    location=safe_str(getattr(rec, "regf_key_path", None) or getattr(rec, "key", "")),
                    user=safe_str(getattr(rec, "username", "")),
                    enabled=True,
                )
            )

    ok_svc, svc_recs, _ = _safe_plugin_iter(target, ("services",))
    svc_count = 0
    if ok_svc:
        for rec in svc_recs[:500]:
            svc_count += 1
            img = safe_str(getattr(rec, "imagepath", ""))
            args = safe_str(getattr(rec, "imagepath_args", ""))
            cmd = f"{img} {args}".strip() if args else img
            records.append(
                ParsedPersistenceRecord(
                    artifact="Services",
                    timestamp=to_utc_iso(getattr(rec, "ts", None)),
                    name=safe_str(getattr(rec, "name", None) or getattr(rec, "displayname", "")),
                    command=cmd or safe_str(getattr(rec, "servicedll", "")),
                    location=f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{safe_str(getattr(rec, 'name', ''))}",
                    user=safe_str(getattr(rec, "objectname", "")),
                    enabled=safe_int(getattr(rec, "start", 2), 2) != 4,
                )
            )

    ok_tsk, tsk_recs, _ = _safe_plugin_iter(target, ("tasks",))
    tsk_count = 0
    if ok_tsk:
        for rec in tsk_recs[:500]:
            app_name = safe_str(getattr(rec, "app_name", None) or getattr(rec, "command", None) or getattr(rec, "action", ""))
            task_name = safe_str(getattr(rec, "task_name", None) or getattr(rec, "uri", None) or getattr(rec, "task_path", ""))
            if not (app_name or task_name):
                continue
            tsk_count += 1
            args = safe_str(getattr(rec, "args", None) or getattr(rec, "arguments", ""))
            cmd = f"{app_name} {args}".strip() if args else app_name
            enabled_val = getattr(rec, "enabled", True)
            enabled = True if enabled_val is None else bool(enabled_val)
            records.append(
                ParsedPersistenceRecord(
                    artifact="ScheduledTasks",
                    timestamp=to_utc_iso(getattr(rec, "last_run_date", None) or getattr(rec, "date", None)),
                    name=task_name or app_name,
                    command=cmd,
                    location=safe_str(getattr(rec, "task_path", None) or getattr(rec, "uri", "")),
                    user=safe_str(getattr(rec, "run_as", None) or getattr(rec, "user_id", "")),
                    enabled=enabled,
                )
            )

    total = len(records)
    note = (
        f"Parsed {total} persistence artifacts (RunKeys={rk_count}, Services={svc_count}, Tasks={tsk_count})."
        if total
        else "No RunKeys, Services, or Scheduled Task persistence entries found."
    )
    return ArtifactSummary("Persistence", "found" if total else "missing", total, note), records


def parse_forensic_image(
    image_path: Path,
    *,
    progress_cb: Callable[[str, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    target_opener: Callable[[Path], Any] | None = None,
) -> ParsedImageData:
    """Open forensic image READ-ONLY via Dissect and run normalized artifact extractors."""
    opener = target_opener or (lambda p: Target.open(p))
    try:
        target = opener(image_path)
    except Exception as exc:
        raise EvidenceOpenError(
            f"Unsupported or corrupt forensic image '{image_path.name}': {exc}"
        ) from exc

    try:
        try:
            hostname = safe_str(getattr(target, "hostname", None)) or image_path.stem
        except Exception:
            hostname = image_path.stem
        try:
            os_version = safe_str(getattr(target, "os", None)) or "Windows (Dissect Target)"
        except Exception:
            os_version = "Windows (Dissect Target)"

        if cancel_check and cancel_check():
            raise InterruptedError("Ingest cancelled")

        if progress_cb:
            progress_cb("mft", 35, "Parsing NTFS $MFT ($STANDARD_INFORMATION & $FILE_NAME)...")
        mft_sum, mft_entries = parse_mft_from_target(target)

        if cancel_check and cancel_check():
            raise InterruptedError("Ingest cancelled")

        if progress_cb:
            progress_cb("usnjrnl", 52, "Parsing NTFS $UsnJrnl:$J...")
        usn_sum, usn_records, usn_first_ts, usn_first_usn = parse_usnjrnl_from_target(target)

        if cancel_check and cancel_check():
            raise InterruptedError("Ingest cancelled")

        if progress_cb:
            progress_cb("prefetch", 68, "Parsing Windows Prefetch files...")
        pf_sum, pf_records = parse_prefetch_from_target(target)

        if cancel_check and cancel_check():
            raise InterruptedError("Ingest cancelled")

        if progress_cb:
            progress_cb("evtx", 80, "Parsing Windows Event Logs (*.evtx)...")
        evtx_sum, evtx_records = parse_evtx_from_target(target)

        if progress_cb:
            progress_cb("registry", 88, "Inspecting Amcache, ShimCache, SRUM & BAM...")
        extra_sums, presence_recs, srum_recs = parse_presence_and_srum(target)

        if progress_cb:
            progress_cb("persistence", 94, "Parsing LNK, JumpLists, RunKeys, Services & Tasks...")
        access_sums, access_recs = parse_lnk_and_jumplists(target)
        persist_sum, persist_recs = parse_registry_persistence(target)

        # Canonical 8-artifact order matching UI matrix + v1.0 access/persistence artifacts
        all_sums = [
            mft_sum,
            usn_sum,
            pf_sum,
            extra_sums[0],
            extra_sums[1],
            extra_sums[2],
            evtx_sum,
            extra_sums[3],
            *access_sums,
            persist_sum,
        ]

        if all(s.status == "missing" for s in all_sums) and not mft_entries and not evtx_records:
            raise EvidenceOpenError(
                f"Unsupported or corrupt forensic image '{image_path.name}': no supported filesystems or forensic artifacts detected."
            )

        return ParsedImageData(
            hostname=hostname,
            os_version=os_version,
            mft_entries=mft_entries,
            usn_records=usn_records,
            usn_first_record_at=usn_first_ts,
            usn_first_usn=usn_first_usn,
            prefetch_records=pf_records,
            evtx_records=evtx_records,
            presence_records=presence_recs,
            srum_records=srum_recs,
            access_records=access_recs,
            persistence_records=persist_recs,
            artifact_summaries=all_sums,
        )
    finally:
        close_fn = getattr(type(target), "close", None)
        if callable(close_fn):
            try:
                close_fn(target)
            except Exception:
                pass
