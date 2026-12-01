# TraceGraph — Verification Evidence Log

Every milestone records command outputs, Playwright browser verification, manual native-window (`npm run tauri dev`) verification, and screenshot paths under `docs/screenshots/`.

---

## Milestone A — Scaffold, Design System, Layout & API Boundary

| Acceptance Item | Result | Evidence |
|---|---|---|
| Step 0 (`git init`, `.gitignore`, `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md`) | PASS | Git repo initialized; `.gitignore` covers node, rust, python, `*.E01`, `*.vhd*`, `*.raw`, `*.mem`, `*.evtx`, `*.db`; `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md` created. |
| Rust & C++ Toolchain (`rustc`/`cargo`, VS 2022 Build Tools C++ & Win11 SDK, WebView2) | PASS | `rustc 1.100.1`, `cargo 1.100.1`; `vswhere -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64` -> `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`; `where link.exe` -> `MSVC\14.44.35207\bin\Hostx64\x64\link.exe`; `Win11SDK 10.0.26100.0`; WebView2 `158.0.4370.45`. |
| Native Rust / Tauri 2 Compilation (`cargo check` & `npm run tauri dev` build) | PASS | `npm run tauri dev` started Vite (`http://127.0.0.1:1420/`) and compiled & linked `src-tauri\target\debug\tracegraph.exe` (`335/335` crates). |
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings). |
| Unit tests (`npm test`) including Honesty Rules & Seeded Determinism | PASS | `vitest run`: `3` test files, `10` tests passed. |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0`. |
| Playwright browser verification (`1280x720`, zero console errors, interactive controls) | PASS | `npm run test:e2e`: `1 passed` (`tests/e2e/smoke.spec.ts`); 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | MANUAL, pending user | Native binary built cleanly; window launch deferred to user's normal `WinSta0\Default` desktop terminal. |
| Screenshots saved (`docs/screenshots/milestone-a-*.png`) | PASS | `docs/screenshots/milestone-a-cases.png`, `docs/screenshots/milestone-a-nav-graph.png`. |

---

## Milestone B — Case Manager & Evidence Wizard

| Acceptance Item | Result | Evidence |
|---|---|---|
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings; `no-restricted-imports` verified). |
| Unit tests (`npm test`) including Case Manager, Evidence Wizard & Honesty Rules | PASS | `vitest run`: `4` test files, `12` tests passed (`mockClient.test.ts`, `honesty.test.tsx`, `appShell.test.tsx`, `milestoneB.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built in `6.25s`). |
| Playwright browser verification (`1280x720`, zero console errors, interactive controls) | PASS | `npm run test:e2e`: `1 passed` (`3.0s`, `tests/e2e/smoke.spec.ts`); verified case search, New Case dialog, case switching, preset image hashing (`100%`), attaching evidence, 8-artifact matrix with `Amcache`/`ShimCache` presence disclaimers, all 10 nav screens, Inspector toggle; 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | MANUAL, pending user | Native window launch to be run manually by user in normal desktop session. |
| Screenshots saved (`docs/screenshots/milestone-b-*.png`) | PASS | `docs/screenshots/milestone-b-cases.png`, `docs/screenshots/milestone-b-evidence.png` captured and visually inspected. |

---

## Milestone C — Correlated Forensic Timeline (D3)

| Acceptance Item | Result | Evidence |
|---|---|---|
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings). |
| Unit tests (`npm test`) including Timeline lanes, tamper bands, 534 events & Honesty Rules | PASS | `vitest run`: `5` test files, `14` tests passed (`mockClient.test.ts`, `honesty.test.tsx`, `appShell.test.tsx`, `milestoneB.test.tsx`, `milestoneC.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built in `4.79s`). |
| Playwright browser verification (`1280x720`, zero console errors, zoom/focus/click-to-Inspect) | PASS | `npm run test:e2e`: `1 passed` (`2.7s`, `tests/e2e/smoke.spec.ts`); verified 534 events, red tamper bands, zoom `2.0×` / focus tamper window `18.5×` / reset `1.0×`, marker click -> Inspector (`Inference` + `Amcache` presence note), SRUM `03:00–04:00 UTC` hourly bucket, Tamper Only filter; 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | MANUAL, pending user | Native window launch to be run manually by user in normal desktop session. |
| Screenshots saved (`docs/screenshots/milestone-c-*.png`) | PASS | `docs/screenshots/milestone-c-timeline.png` captured and visually inspected. |

---

## Milestone D — Ghost Graph (Cytoscape) & Attack Replay

| Acceptance Item | Result | Evidence |
|---|---|---|
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings). |
| Unit tests (`npm test`) including Ghost Graph, +500 stress toggle, Attack Replay & Honesty Rules | PASS | `vitest run`: `6` test files, `16` tests passed (`mockClient.test.ts`, `honesty.test.tsx`, `appShell.test.tsx`, `milestoneB.test.tsx`, `milestoneC.test.tsx`, `milestoneD.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built in `5.81s`). |
| Playwright browser verification (`1280x720`, zero console errors, Cytoscape 500+ nodes & Replay) | PASS | `npm run test:e2e`: `1 passed` (`3.1s`, `tests/e2e/smoke.spec.ts`); verified Ghost Graph legend, filters, +500 baseline nodes stress mode, Ghost Node `Inference` + `Amcache` presence notices in Inspector, Attack Replay step/play/pause & Step 6 SRUM `03:00–04:00 UTC`; 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | MANUAL, pending user | Native window launch to be run manually by user in normal desktop session. |
| Screenshots saved (`docs/screenshots/milestone-d-*.png`) | PASS | `docs/screenshots/milestone-d-graph.png`, `docs/screenshots/milestone-d-replay.png` captured and visually inspected. |

---

## Milestone E — Log Integrity, Findings, Rule Editor, Report, Settings & Full 10-Screen Smoke

| Acceptance Item | Result | Evidence |
|---|---|---|
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings; `no-restricted-imports` enforces `src/api/client.ts` boundary). |
| Unit tests (`npm test`) covering all 10 screens & Honesty Rules | PASS | `vitest run`: `7` test files, `19` tests passed (`mockClient.test.ts`, `honesty.test.tsx`, `appShell.test.tsx`, `milestoneB.test.tsx`, `milestoneC.test.tsx`, `milestoneD.test.tsx`, `milestoneE.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built in `5.60s`). |
| Playwright 10-screen E2E verification (`1280x720`, zero console errors) | PASS | `npm run test:e2e`: `1 passed` (`5.6s`, `tests/e2e/smoke.spec.ts`); visited and exercised all 10 screens (`cases`, `evidence`, `timeline`, `graph`, `log-integrity`, `findings`, `replay`, `rules`, `report`, `settings`); 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | MANUAL, pending user | Native window launch to be run manually by user in normal desktop session. |
| Screenshots saved (`docs/screenshots/milestone-e-*.png`) | PASS | `milestone-e-log-integrity.png`, `milestone-e-findings.png`, `milestone-e-rules.png`, `milestone-e-report.png`, `milestone-e-settings.png` captured and visually inspected. |

---

## Phase 2 (P2-0 .. P2-3) — MS Logo, FastAPI + Dissect Engine, SQLite, HttpClient & Packaged Sidecar

| Acceptance Item | Result | Evidence |
|---|---|---|
| Custom `MS` monogram logo & favicon | PASS | Replaced `GitBranch` SVG in `src/components/layout/Sidebar.tsx` (`data-testid="app-logo-ms"`) and `index.html`; visually verified in `docs/screenshots/phase2-ms-logo-settings.png`. |
| Dissect installation & plugin inspection (`target-query -l`) | PASS | Installed `dissect-target 3.25.1` in `engine/.venv`; verified `mft.records(compact=True)`, `usnjrnl()`, `prefetch(compact=True)`, `evtx()`, `amcache`, `shimcache`, `sru.network_data()`, `bam`. |
| Python engine unit & API tests (`pytest`) | PASS | `.\engine\.venv\Scripts\python.exe -m pytest engine\tests -v`: `8 passed` (`test_db_and_custody.py`, `test_parsers.py`, `test_api.py` covering synthetic fixtures, SQLite migrations, read-only SHA-256 + chain-of-custody, bearer auth, SSE stream & cancel, corrupt/missing errors). |
| Frontend Typecheck & Lint | PASS | `npm run typecheck` (`tsc --noEmit`) & `npm run lint` (`eslint .` with `no-restricted-imports`) exited with code `0`. |
| Frontend Unit Tests (`npm test`) | PASS | `vitest run`: `8` test files, `22` tests passed (including `tests/unit/httpClient.test.tsx`). |
| Frontend Production Build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0`. |
| Playwright 10-screen + MS Logo + Demo/Real Toggle E2E (`1280x720`) | PASS | `npm run test:e2e`: `1 passed`; verified `app-logo-ms`, Settings `Demo data / Real data` toggle, graceful `global-error-banner` + `Switch to Demo Data` recovery; 0 console/page errors. |
| PyInstaller sidecar packaging & standalone verification | PASS | Built `src-tauri\binaries\tracegraph-engine-x86_64-pc-windows-msvc.exe` via `engine\build_sidecar.py`; verified `--self-check` exit `0`, `/api/health` ready in `8.67s`, unauthenticated `/api/cases` returns `401`, authenticated case POST/GET works, and `0` leftover `tracegraph-engine*` processes after tree kill. |
| Tauri Release Build with bundled `externalBin` (`tauri build --no-bundle`) | PASS | Compiled `src-tauri\target\release\tracegraph.exe` (`10,734,080` bytes) and bundled `src-tauri\target\release\tracegraph-engine.exe` (`24,270,622` bytes) with `CREATE_NO_WINDOW` and Windows Job Object teardown. |
| Manual native-window verification (`npm run tauri dev` / packaged `tracegraph.exe`) | MANUAL, pending user | Native WebView2 window cannot spawn in isolated agent `WinSta0\exebox` session; verify in normal desktop session alongside Task Manager check for 0 orphan `python.exe`/`tracegraph-engine.exe` after close. |
| Screenshots saved (`docs/screenshots/phase2-*.png`) | PASS | `docs/screenshots/phase2-ms-logo-settings.png` captured and visually inspected. |
| **P2-4** Real Lab VHD Integration Test & Dissect CLI comparison | PASS | Tested packaged `tracegraph-engine-x86_64-pc-windows-msvc.exe` + Vite GUI (`127.0.0.1:1420`) at `1280x720` on 48.10 MB local NTFS lab VHD (`tracegraph-p2-lab.vhd`, hostname `TRACELAB-VM01`): Dissect raw/CLI counts matched TraceGraph UI/DB (`$MFT`: 131 compact SI/FN rows -> 69 merged `(segment, path)` entries; `$UsnJrnl`: `164 == 164`; `Prefetch`: `3 == 3`; `EVTX`: `2342 == 2342`). Zero console errors. |
| **P2-4** Read-Only Integrity & Clean Process Teardown | PASS | SHA-256 before (`9E9DB46629CEB06759C8E2363ACD5A41EFDAED6E9266626D446F065E40409234`) == SHA-256 after (`Hash unchanged: True`); `0` leftover `tracegraph-engine*` or `python*` processes after shutdown. |
| **P2-4** Real-Data UI Screenshots (`docs/screenshots/phase2-real-*.png`) | PASS | `phase2-real-wizard.png`, `phase2-real-timeline.png`, `phase2-real-graph.png`, `phase2-real-findings.png` captured and visually inspected. |

---

## Phase 3 (Detector 1) — EVTX Log Gap, Clear (1102/104), Multi-Channel & Service Kill

| Acceptance Item | Result | Evidence |
|---|---|---|
| SQLite v2 migration & Confidence Rule (`why`, `knownFalsePositives`, `params_json`) | PASS | `engine/tracegraph_engine/db.py`, `detectors/common.py`; Inspector renders `Why Flagged` & `Known False Positives` (`src/components/layout/InspectorPanel.tsx`). |
| Detector 1 unit tests (>= 3 positive, >= 3 negative) | PASS | `engine/tests/test_detector_log_gap.py`: `4` positive + `3` negative tests passed; total Python suite `15/15` green. |
| Lab VHD verification & GUI (`1280x720`, 0 console errors) | PASS | Fired `Setup` gap (`30844 -> 30861`, `medium`), `System` gap + `104` (`222702 -> 222720`, `high`), and simultaneous multi-channel `Inference` (`T1562.002`, `high`). Screenshots: `docs/screenshots/det1-log-gap.png`, `docs/screenshots/det1-log-integrity.png`. |

---

## Phase 3 (Detector 2) — NTFS Timestomp ($SI/$FN, Zeroed Sub-Second, USN Cross-Check)

| Acceptance Item | Result | Evidence |
|---|---|---|
| Sub-second precision tracking in Dissect MFT parser | PASS | `engine/tracegraph_engine/parsers.py`: captures `si_zero_subsec` and `fn_zero_subsec` prior to UTC formatting. |
| Detector 2 unit tests (>= 3 positive, >= 3 negative) | PASS | `engine/tests/test_detector_timestomp.py`: `3` positive + `3` negative tests (copy/ZIP/installer heuristics); total `21/21` pytest passed. |
| Lab VHD verification & GUI (`1280x720`, 0 console errors) | PASS | Fired `NTFS Timestomping Anomaly: timestomp-lab-sample.txt` (`high` confidence, `MFT` + `$UsnJrnl` `BASIC_INFO_CHANGE` USN `17888`, `T1070.006`). Screenshot: `docs/screenshots/det2-timestomp.png`. |

---

## Phase 3 (Detector 3) — NTFS $UsnJrnl Reset / Truncation

| Acceptance Item | Result | Evidence |
|---|---|---|
| Dynamic USN Reset status on `/api/cases/{id}/log-integrity` | PASS | `engine/tracegraph_engine/app.py` queries earliest non-meta `$MFT $FN` baseline and Detector 3 results cleanly. |
| Detector 3 unit tests (>= 3 positive, >= 3 negative) | PASS | `engine/tests/test_detector_usn_reset.py`: `3` positive + `3` negative tests (healthy & circular rollover negatives); total `27/27` pytest passed. |
| Lab VHD verification & GUI (`1280x720`, 0 console errors) | PASS | Simulated `fsutil usn deletejournal /d` + recreate on `tracegraph-p2-lab.vhd`: fired `NTFS $UsnJrnl Reset Detected` (`Inference`, `high` confidence, `$UsnJrnl`+`MFT`+`Prefetch`, `19:41:10Z` -> `20:10:08Z`). Screenshots: `docs/screenshots/det3-usn-reset.png`, `docs/screenshots/det3-log-integrity.png`. |

---

## Phase 3 (Detector 4) — Logless Execution & Self-Deleted Binary Reconstruction

| Acceptance Item | Result | Evidence |
|---|---|---|
| Detector 4 implementation + SRUM cheap hook & TODO | PASS | `engine/tracegraph_engine/detectors/logless_exec.py` (`T1070.004`/`T1204`); Amcache/ShimCache restricted to `"presence evidence, not proof of execution"`. |
| Detector 4 unit tests (>= 3 positive, >= 3 negative) | PASS | `engine/tests/test_detector_logless_exec.py`: `3` positive + `3` negative tests (4688+MFT negative & presence-only negative); total `33/33` pytest passed. |
| Lab VHD verification & GUI (`1280x720`, 0 console errors) | PASS | Fired `Reconstructed Deleted Binary Execution: LABTOOL.EXE` (`Inference`, `high` confidence, `Prefetch`+`$UsnJrnl FILE_DELETE`+`MFT`), plus `CMD.EXE` and `POWERSHELL.EXE` (`medium`). Screenshot: `docs/screenshots/det4-logless-exec.png`. |

---

## Phase 3 (P3-5) — Graph Builder (`edge.why`), Attack Replay & SQLite Rule Editor

| Acceptance Item | Result | Evidence |
|---|---|---|
| Graph Builder corroboration & `edge.why` + Confidence Rule docs | PASS | `engine/tracegraph_engine/graph_builder.py` links Ghost Nodes to corroborating Prefetch/EVTX/USN nodes with explicit `why` on every edge; Rule Editor & code document Confidence Rule (`high` 2+ families, `medium` 1 strong, `low` ambiguous). |
| Attack Replay from real Graph & SQLite Rule Params + Re-analyze | PASS | `engine/tests/test_graph_replay_rules.py` (`34/34` pytest); `PATCH /api/rules/{id}/params` + `POST /api/cases/{id}/reanalyze` tested end-to-end. |
| Live GUI verification (`1280x720`, 0 console errors) | PASS | Verified layered Ghost Graph + `Causal Edge Rationale`, Attack Replay step-by-step subgraph highlighting, and Rule Editor SQLite thresholds + Re-analyze. Screenshots: `docs/screenshots/p3-5-graph.png`, `docs/screenshots/p3-5-replay.png`, `docs/screenshots/p3-5-rules.png`. |

---

## Phase 3 (P3-6) — Template Report (HTML/PDF), 100k Timeline Performance & Full Phase 3 Regression/E2E

| Acceptance Item | Result | Evidence |
|---|---|---|
| Template Report & HTML/PDF export (`fpdf2`) | PASS | `engine/tracegraph_engine/report_builder.py` renders evidence-cited narrative, findings timeline, limitations (`SSD TRIM`, log service kill, unparsed sources), chain-of-custody table, and hashes; `engine/tests/test_report_export.py` verifies `pypdf.PdfReader` page count >= 2 and extracted content. |
| Full Lab VHD Regression Test (all 4 detectors + PDF) | PASS | `.\engine\.venv\Scripts\python.exe -m pytest engine\tests -v`: `36 passed` (0 failed, 0 skipped), including `engine/tests/test_lab_vhd_regression.py` verifying `T1070.001`/`T1562.002`, `T1070.006`, `T1070`, `T1070.004`, `inference` badges, and PDF generation on `tracegraph-p2-lab.vhd`. |
| 100k+ Event Timeline Performance & Frontend Checks | PASS | `npm run typecheck` (0 errors), `npm run lint` (0 errors), `npm test` (9 files, 23 passed), `tests/unit/timeline100kPerf.test.tsx` renders **105,000 events** via pixel-binned `<canvas>` in `TIMELINE_105K_RENDER_MS=636.7`, `npm run build` (`vite build` ok), `npm run test:e2e` (`smoke.spec.ts` `1 passed`). |
| Packaged Sidecar E2E (`1280x720`, 0 console errors) & PDF Check | PASS | Rebuilt `src-tauri/binaries/tracegraph-engine-x86_64-pc-windows-msvc.exe` (`--self-check` ok); ran full Phase 3 Playwright flow (Case -> Wizard -> Findings -> `Inference`/provenance Inspector -> Attack Replay -> Report HTML & PDF export); `pypdf` confirmed exported `TraceGraph_TRACELAB-VM01_Report.pdf` has `3` pages (`SSD TRIM`, `Chain of Custody`); SHA-256 unchanged (`B808BBE4521FB8A6FF03BD060D87F9FDA4D7823FBC75CD7FFA6C254BE4999C23`); `0` leftover `python*` / `tracegraph-engine*` processes. Screenshots: `docs/screenshots/p3-6-findings-inspector.png`, `docs/screenshots/p3-6-report.png`. |
| Tauri Release Build (`--no-bundle`) | PASS | `npm run tauri build -- --no-bundle` succeeded (`src-tauri/target/release/tracegraph.exe` rebuilt with latest Phase 3 UI & sidecar). |
| Manual native-window verification (`npm run tauri dev` / `tracegraph.exe`) | MANUAL, pending user | Native Tauri window launch with Phase 3 binaries pending user desktop run. |
