from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA_VERSION = 4

DEFAULT_RULES = [
    {
        "id": "rule-001",
        "name": "Log Gap & EVTX Clear (1102 / 104 / Service Kill)",
        "description": "Detects EventRecordID discontinuities, 1102/104 log clears, simultaneous multi-channel gaps, and complete EVTX absence during active host execution.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.001",
        "sources": ["EVTX", "Prefetch", "$UsnJrnl"],
        "language": "sigma-like",
        "is_real_detector": 1,
        "params": {
            "minRecordGap": 1,
            "multiChannelWindowSec": 300,
            "flagServiceAbsence": 1,
        },
        "code": (
            "title: EVTX Clear, Sequence Gap & Service Kill\n"
            "id: tg-rule-001\n"
            "severity: critical\n"
            "mitre: T1070.001 / T1562.002\n"
            "detection:\n"
            "  selection_clear:\n"
            "    EventID: [1102, 104]\n"
            "  condition: selection_clear or record_id_gap > minRecordGap or evtx_absent_with_activity"
        ),
    },
    {
        "id": "rule-002",
        "name": "NTFS $SI vs $FN Timestomp & Zeroed Sub-Second",
        "description": "Flags $STANDARD_INFORMATION vs $FILE_NAME divergence, zeroed sub-second precision, and cross-checks $UsnJrnl to reduce copy/installer false positives.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.006",
        "sources": ["MFT", "$UsnJrnl"],
        "language": "yaml",
        "is_real_detector": 1,
        "params": {
            "minDivergenceSec": 60,
            "flagZeroSubsecond": 1,
            "downgradeCopyHeuristics": 1,
        },
        "code": (
            "title: MFT $SI / $FN Timestomping\n"
            "id: tg-rule-002\n"
            "severity: critical\n"
            "mitre: T1070.006\n"
            "logic:\n"
            "  si_created < fn_created - minDivergenceSec or zeroed_subseconds"
        ),
    },
    {
        "id": "rule-003",
        "name": "$UsnJrnl Reset / Sequence Truncation",
        "description": "Detects when earliest $UsnJrnl record lags well behind volume $MFT history or when large USN sequence gaps indicate truncation.",
        "enabled": 1,
        "severity": "high",
        "mitre_id": "T1070",
        "sources": ["$UsnJrnl", "MFT"],
        "language": "yaml",
        "is_real_detector": 1,
        "params": {
            "maxLagMinutes": 15,
            "minUsnGapBytes": 65536,
        },
        "code": (
            "title: $UsnJrnl Reset & Sequence Gap\n"
            "id: tg-rule-003\n"
            "mitre: T1070\n"
            "logic:\n"
            "  (usn_first_at - mft_earliest_fn_at) > maxLagMinutes or usn_delta > minUsnGapBytes"
        ),
    },
    {
        "id": "rule-004",
        "name": "Logless Execution + Self-Deleted Binary",
        "description": "Reconstructs Inference Ghost Nodes when Prefetch (plus Amcache/ShimCache as presence only) shows execution absent from EVTX 4688/Sysmon 1 and/or missing from $MFT.",
        "enabled": 1,
        "severity": "critical",
        "mitre_id": "T1070.004",
        "sources": ["Prefetch", "EVTX", "MFT", "$UsnJrnl", "Amcache", "ShimCache"],
        "language": "yaml",
        "is_real_detector": 1,
        "params": {
            "requireMissingMftOrDelete": 0,
            "flagOnDiskWithout4688": 1,
        },
        "code": (
            "title: Logless Execution & Self-Deletion Reconstruction\n"
            "id: tg-rule-004\n"
            "output_kind: inference\n"
            "mitre: T1070.004 / T1204\n"
            "requirements:\n"
            "  - prefetch_present == true\n"
            "  - evtx_4688_or_sysmon1_present == false\n"
            "  - mft_absent or usn_file_delete"
        ),
    },
    {
        "id": "rule-005",
        "name": "Registry RunKeys, Services & Scheduled Task Persistence",
        "description": "Flags suspicious Run/RunOnce keys, Windows Services, Scheduled Tasks, and LNK/JumpList entries invoking script interpreters or user-writable staging paths.",
        "enabled": 1,
        "severity": "high",
        "mitre_id": "T1547.001",
        "sources": ["Persistence", "LNK", "JumpLists"],
        "language": "yaml",
        "is_real_detector": 1,
        "params": {
            "flagUserWritablePaths": 1,
            "flagScriptInterpreters": 1,
        },
        "code": (
            "title: Registry Persistence & LNK/JumpList Staging\n"
            "id: tg-rule-005\n"
            "severity: high\n"
            "mitre: T1547.001 / T1543.003 / T1053.005 / T1059\n"
            "logic:\n"
            "  persistence_command in [temp, appdata, programdata, powershell, cmd, mshta]"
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
            if 2 not in applied:
                self._apply_migration_v2(conn, now)
            if 3 not in applied:
                self._apply_migration_v3(conn, now)
            if 4 not in applied:
                self._apply_migration_v4(conn, now)
            self._seed_defaults(conn, now)

    def _ensure_column(
        self, conn: sqlite3.Connection, table: str, column: str, definition: str
    ) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _apply_migration_v2(self, conn: sqlite3.Connection, now: str) -> None:
        self._ensure_column(conn, "findings", "why", "TEXT NOT NULL DEFAULT ''")
        self._ensure_column(conn, "findings", "known_false_positives", "TEXT NOT NULL DEFAULT ''")
        self._ensure_column(conn, "findings", "detector_id", "TEXT")
        self._ensure_column(conn, "graph_nodes", "why", "TEXT NOT NULL DEFAULT ''")
        self._ensure_column(
            conn, "graph_nodes", "known_false_positives", "TEXT NOT NULL DEFAULT ''"
        )
        self._ensure_column(conn, "graph_edges", "why", "TEXT NOT NULL DEFAULT ''")
        self._ensure_column(conn, "rules", "params_json", "TEXT NOT NULL DEFAULT '{}'")
        self._ensure_column(conn, "rules", "is_real_detector", "INTEGER NOT NULL DEFAULT 0")
        for r in DEFAULT_RULES:
            conn.execute(
                """
                UPDATE rules
                SET params_json = CASE WHEN params_json = '{}' THEN ? ELSE params_json END,
                    is_real_detector = ?
                WHERE id = ?
                """,
                (json.dumps(r.get("params", {})), int(r.get("is_real_detector", 0)), r["id"]),
            )
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (2, ?)",
            (now,),
        )

    def _apply_migration_v3(self, conn: sqlite3.Connection, now: str) -> None:
        self._ensure_column(conn, "mft_entries", "si_zero_subsec", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "mft_entries", "fn_zero_subsec", "INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (3, ?)",
            (now,),
        )

    def _apply_migration_v4(self, conn: sqlite3.Connection, now: str) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS access_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
                artifact TEXT NOT NULL,
                timestamp TEXT,
                path TEXT NOT NULL,
                target_path TEXT NOT NULL DEFAULT '',
                arguments TEXT NOT NULL DEFAULT '',
                source_file TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS persistence_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
                artifact TEXT NOT NULL,
                timestamp TEXT,
                name TEXT NOT NULL,
                command TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                user TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_access_case_ts ON access_records(case_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_persist_case_ts ON persistence_records(case_id, timestamp);
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (4, ?)",
            (now,),
        )

    def _seed_defaults(self, conn: sqlite3.Connection, now: str) -> None:
        for r in DEFAULT_RULES:
            exists = conn.execute("SELECT 1 FROM rules WHERE id = ?", (r["id"],)).fetchone()
            if exists is None:
                conn.execute(
                    """
                    INSERT INTO rules (
                        id, name, description, enabled, severity, mitre_id,
                        sources_json, language, code, params_json, is_real_detector, last_modified_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        json.dumps(r.get("params", {})),
                        int(r.get("is_real_detector", 0)),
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
