# TraceGraph — Milestone Progress

## Phase 1 — Desktop GUI & Deterministic Mock Data (Complete)

| Milestone | Scope | Status | Commit | Notes |
|---|---|---|---|---|
| **Step 0** | Repo init, `.gitignore`, `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md` | Complete | `6a4ce2d` | Verified |
| **Milestone A** | Scaffold + Design System + 4-Zone Layout + API Client + Deterministic Mock Data + Honesty Tests | Complete | `6a4ce2d` / `3ee2ff8` | Native binary built; web/Playwright verified; manual native launch pending user |
| **Milestone B** | Screen 1 (Case Manager) + Screen 2 (Evidence Wizard) | Complete | `f7c8f8e` | Case Manager CRUD/search + Evidence Wizard 8-artifact matrix & SHA-256 progress |
| **Milestone C** | Screen 3 (Timeline with D3 zoom/pan, lanes, red tamper bands, 500+ events) | Complete | `2e4827d` | D3 scaleUtc/zoom timeline, 8 artifact lanes, red tamper bands, SRUM hourly bars |
| **Milestone D** | Screen 4 (Ghost Graph) + Screen 7 (Attack Replay) | Complete | `c66aee0` | Cytoscape Ghost Graph (solid vs pulsing dashed-red Ghost Nodes, +500 stress mode) + Attack Replay scrubber |
| **Milestone E** | Screens 5 (Log Integrity), 6 (Findings), 8 (Rule Editor), 9 (Report), 10 (Settings/About) + Full 10-Screen E2E Smoke | Complete | `eac693a` | All 10 screens implemented, tested, and verified across Vitest + Playwright 1280x720 |

## Phase 2 — Dissect Python Engine, SQLite, HttpClient & Sidecar Packaging

| Milestone | Scope | Status | Commit | Notes |
|---|---|---|---|---|
| **P2-0** | Custom MS monogram logo + Dissect inspection + Engine scaffold (`engine/`) | Complete | Phase 2 commit | Custom SVG `MS` monogram + favicon; `dissect-target 3.25.1` (`target-query -l` inspected) |
| **P2-1** | SQLite schema/migrations + Read-only ingest + Chain-of-custody + Dissect parsers + SSE jobs + FastAPI endpoints + Pytest | Complete | Phase 2 commit | `tests/fixtures/make_fixtures.py` synthetic fixtures; 8/8 pytest tests pass |
| **P2-2** | `HttpClient` + Demo/Real toggle + Tauri Rust sidecar manager (zero terminal, auto-restart, no orphan process) + Vitest | Complete | Phase 2 commit | `HttpClient` behind `src/api/client.ts`; Settings `Demo data / Real data` toggle; Job Object teardown |
| **P2-3** | PyInstaller packaging check + Tauri `externalBin` verification | Complete | Phase 2 commit | `tracegraph-engine.exe` (24.27 MB) + release `tracegraph.exe` built & verified standalone; manual native launch pending user |
| **P2-4** | Lab VM Image Integration Test (local benign NTFS VHD) + independent Dissect CLI count comparison | Complete | Phase 2 verified | `tracegraph-p2-lab.vhd` ingested via packaged sidecar + UI; counts match Dissect CLI; SHA-256 unchanged |
