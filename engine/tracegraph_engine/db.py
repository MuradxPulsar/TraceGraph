from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA_VERSION = 1

DEFAULT_RULES = [
    {
        "id": "rule-001",
        "name": "EVTX Clear + RecordID Discontinuity",
        "description": "Detects Event ID 1102/104 paired with non-contiguous EventRecordID sequences.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.001",
        "sources": ["EVTX"],
        "language": "sigma-like",
        "code": (
            "title: EVTX Clear & Sequence Gap\n"
            "id: tg-rule-001\n"
            "severity: critical\n"
            "mitre: T1070.001\n"
            "detection:\n"
            "  selection_clear:\n"
            "    EventID: [1102, 104]\n"
            "  condition: selection_clear or record_id_gap > 1"
        ),
    },
    {
        "id": "rule-002",
        "name": "NTFS $SI vs $FN Timestomp Divergence",
        "description": "Flags files where $STANDARD_INFORMATION creation predates $FILE_NAME creation.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.006",
        "sources": ["MFT"],
        "language": "yaml",
        "code": (
            "title: MFT $SI / $FN Timestomping\n"
            "id: tg-rule-002\n"
            "severity: critical\n"
            "mitre: T1070.006\n"
            "logic:\n"
            "  si_created < fn_created - 60s"
        ),
    },
    {
        "id": "rule-003",
        "name": "Ghost Binary Reconstruction (Prefetch + USN Delete)",
        "description": "Creates an Inference Ghost Node when Prefetch exists for a binary deleted from $MFT.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.004",
        "sources": ["Prefetch", "$UsnJrnl", "MFT", "Amcache"],
        "language": "yaml",
        "code": (
            "title: Ghost Execution Reconstruction\n"
            "id: tg-rule-003\n"
            "output_kind: inference\n"
            "confidence: high\n"
            "requirements:\n"
            "  - prefetch_present == true\n"
            "  - mft_active_record == false\n"
            "  - usn_reason contains FILE_DELETE"
        ),
    },
    {
        "id": "rule-004",
        "name": "SRUM Hourly Outbound Surge",
        "description": "Flags processes exceeding 500 MB outbound within an aggregated SRUM hourly window.",
        "enabled": 1,
        "severity": "high",
        "mitre_id": "T1041",
        "sources": ["SRUM"],
        "language": "yaml",
        "code": (
            "title: SRUM Hourly Egress Threshold\n"
            "id: tg-rule-004\n"
            "granularity: hourly\n"
            "threshold_bytes: 524288000"
        ),
    },
]

MIGRATIONS: list[tuple[int, str]] = [
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            host_name TEXT NOT NULL,
            os_version TEXT NOT NULL,
            examiner TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            evidence_hash TEXT NOT NULL,
            integrity_status TEXT NOT NULL,
            summary TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            filename TEXT NOT NULL,
            source_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            acquired_at TEXT NOT NULL,
            image_type TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            artifact TEXT NOT NULL,
            status TEXT NOT NULL,
            record_count INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT,
            note TEXT NOT NULL,
            presence_only INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS mft_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            segment INTEGER NOT NULL,
            path TEXT NOT NULL,
            filesize INTEGER NOT NULL DEFAULT 0,
            inuse INTEGER NOT NULL DEFAULT 1,
            si_created TEXT,
            si_modified TEXT,
            si_changed TEXT,
            si_accessed TEXT,
            fn_created TEXT,
            fn_modified TEXT,
            fn_changed TEXT,
            fn_accessed TEXT,
            is_timestomped INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS usn_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            timestamp TEXT,
            usn INTEGER NOT NULL,
            segment_id TEXT NOT NULL,
            path TEXT NOT NULL,
            reason TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT '',
            attr TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS prefetch (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            timestamp TEXT,
            filename TEXT NOT NULL,
            prefetch_file TEXT NOT NULL,
            run_count INTEGER NOT NULL DEFAULT 1,
            linked_files_json TEXT NOT NULL DEFAULT '[]',
            previous_runs_json TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE IF NOT EXISTS evtx_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            timestamp TEXT,
            channel TEXT NOT NULL,
            provider_name TEXT NOT NULL DEFAULT '',
            event_id INTEGER NOT NULL,
            event_record_id INTEGER,
            source_file TEXT NOT NULL DEFAULT '',
            raw_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            timestamp TEXT NOT NULL,
            lane TEXT NOT NULL,
            sources_json TEXT NOT NULL,
            kind TEXT NOT NULL,
            confidence TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            mitre_id TEXT,
            title TEXT NOT NULL,
            summary TEXT NOT NULL,
            process_name TEXT,
            file_path TEXT,
            is_tamper INTEGER NOT NULL DEFAULT 0,
            is_benign INTEGER NOT NULL DEFAULT 0,
            granularity TEXT NOT NULL DEFAULT 'exact',
            srum_bytes_outbound INTEGER,
            event_record_id INTEGER,
            event_id INTEGER,
            details_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS graph_nodes (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            node_type TEXT NOT NULL,
            sources_json TEXT NOT NULL,
            kind TEXT NOT NULL,
            confidence TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            mitre_id TEXT,
            summary TEXT NOT NULL,
            is_tamper INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS graph_edges (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            source TEXT NOT NULL,
            target TEXT NOT NULL,
            label TEXT NOT NULL,
            kind TEXT NOT NULL,
            confidence TEXT NOT NULL,
            sources_json TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            sources_json TEXT NOT NULL,
            kind TEXT NOT NULL,
            confidence TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            mitre_id TEXT,
            mitre_tactic TEXT,
            affected_asset TEXT NOT NULL,
            related_node_ids_json TEXT NOT NULL DEFAULT '[]',
            related_event_ids_json TEXT NOT NULL DEFAULT '[]',
            recommendation TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log_gaps (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            channel TEXT NOT NULL,
            start_record_id INTEGER NOT NULL,
            end_record_id INTEGER NOT NULL,
            missing_count INTEGER NOT NULL,
            clear_event_id INTEGER,
            cleared_by_user TEXT,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            severity TEXT NOT NULL,
            note TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            channel TEXT NOT NULL,
            total_expected_records INTEGER NOT NULL,
            observed_records INTEGER NOT NULL,
            missing_records INTEGER NOT NULL,
            integrity_status TEXT NOT NULL,
            buckets_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            severity TEXT NOT NULL,
            mitre_id TEXT,
            sources_json TEXT NOT NULL,
            language TEXT NOT NULL,
            code TEXT NOT NULL,
            last_modified_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS chain_of_custody (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT,
            evidence_id TEXT,
            who TEXT NOT NULL,
            what TEXT NOT NULL,
            when_utc TEXT NOT NULL,
            sha256 TEXT,
            details_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE INDEX IF NOT EXISTS idx_events_case_ts ON events(case_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_mft_case_segment ON mft_entries(case_id, segment);
        CREATE INDEX IF NOT EXISTS idx_mft_case_path ON mft_entries(case_id, path);
        CREATE INDEX IF NOT EXISTS idx_usn_case_ts ON usn_records(case_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_prefetch_case_ts ON prefetch(case_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_evtx_case_channel_rec ON evtx_records(case_id, channel, event_record_id);
        CREATE INDEX IF NOT EXISTS idx_evtx_case_ts ON evtx_records(case_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_custody_case_when ON chain_of_custody(case_id, when_utc);
        """,
    ),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Database:
    """Thread-safe SQLite manager with versioned migrations."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.migrate()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if str(self.db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def migrate(self) -> None:
        with self.session() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            now = utc_now_iso()
            for version, sql in MIGRATIONS:
                if version not in applied:
                    conn.executescript(sql)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (version, now),
                    )
            self._seed_defaults(conn, now)

    def _seed_defaults(self, conn: sqlite3.Connection, now: str) -> None:
        existing_rules = conn.execute("SELECT COUNT(*) AS cnt FROM rules").fetchone()["cnt"]
        if existing_rules == 0:
            for r in DEFAULT_RULES:
                conn.execute(
                    """
                    INSERT INTO rules (id, name, description, enabled, severity, mitre_id, sources_json, language, code, last_modified_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["id"],
                        r["name"],
                        r["description"],
                        r["enabled"],
                        r["severity"],
                        r["mitre_id"],
                        json.dumps(r["sources"]),
                        r["language"],
                        r["code"],
                        now,
                    ),
                )

        existing_settings = conn.execute(
            "SELECT value_json FROM settings WHERE key = 'app'"
        ).fetchone()
        if existing_settings is None:
            default_settings = {
                "reduceMotionOverride": False,
                "timelineDensity": "comfortable",
                "defaultConfidenceFilter": "all",
                "showBenignBaseline": True,
                "autoOpenInspectorOnSelect": True,
            }
            conn.execute(
                "INSERT INTO settings (key, value_json) VALUES (?, ?)",
                ("app", json.dumps(default_settings)),
            )
