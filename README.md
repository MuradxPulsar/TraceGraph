# TraceGraph by CaspCore

<p align="left">
  <img src="public/brand/mark-color.svg" width="22" height="22" align="absmiddle" alt="CaspCore" />
  &nbsp;<strong>Official Product of CaspCore — Cybersecurity Division</strong> &nbsp;·&nbsp;
  <strong>Release:</strong> v1.0.0 &nbsp;·&nbsp;
  <strong>Installer:</strong> <a href="TraceGraph-Setup.exe">TraceGraph-Setup.exe</a> &nbsp;·&nbsp;
  <strong>Author:</strong> Murad Seferov (<a href="https://github.com/MuradxPulsar">@MuradxPulsar</a>) &nbsp;·&nbsp;
  <strong>License:</strong> Apache-2.0 + <a href="NOTICE">NOTICE</a>
</p>

> **TraceGraph by CaspCore** is the flagship Digital Forensics & Incident Response (DFIR) desktop workstation engineered by the **CaspCore Cybersecurity Division** (*Sovereign Security & Core Engineering*).

---

## Abstract

Modern intrusion campaigns routinely deploy **anti-forensic techniques**—including Windows Event Log clearing (`wevtutil cl`, Event IDs `1102`/`104`), Event Log service termination, NTFS timestamp manipulation (*timestomping*), USN Change Journal deletion (`fsutil usn deletejournal`), and self-deleting binaries—to obscure attacker dwell time and break causal incident timelines. Conventional single-source log analyzers go blind when primary telemetry is absent, whereas uncalibrated heuristic tools risk conflating inferred hypotheses with direct forensic facts.

**TraceGraph by CaspCore (v1.0.0)** is an offline-first, read-only enterprise DFIR desktop workstation packaged as a standalone Windows installer ([`TraceGraph-Setup.exe`](TraceGraph-Setup.exe)) built atop Tauri v2, React, FastAPI, SQLite, and the **Dissect** framework (`dissect.target`). It discovers local host volumes (**Your System**, read-only) and parses offline Windows forensic disk images (`E01`, `VHDX`, `VHD`, `RAW`) with automatic **SHA-256 Chain of Custody** verification to cross-correlate `$MFT`, `$UsnJrnl:$J`, `Prefetch`, `EVTX`, `Amcache`, `ShimCache`, `SRUM`, `LNK / JumpLists`, and **Registry Persistence** (`Run`/`RunOnce`, `Services`, `Scheduled Tasks`). Every detection and **Ghost Node (`Inference`)** is automatically tagged with **MITRE ATT&CK** techniques and exported via 1-click CaspCore-branded **PDF, JSON, CSV, and HTML** reports.

![TraceGraph by CaspCore v1.0 — Forensic Findings & Provenance Inspector](docs/screenshots/milestone-e-findings.png)

---

## 1. Visual Showcase (v1.0.0 — TraceGraph by CaspCore)

<p align="center">
  <img src="docs/screenshots/v1-splash.png" alt="CaspCore Official Launch Splash" width="49%" />
  <img src="docs/screenshots/caspcore-your-system-disk.png" alt="Evidence Wizard — Your System Disk Discovery, SHA-256 Chain of Custody & Read-Only Verified" width="49%" />
</p>
<p align="center">
  <img src="docs/screenshots/caspcore-real-graph.png" alt="Causality Graph with Ghost Nodes and Provenance Inspector" width="49%" />
  <img src="docs/screenshots/milestone-e-report.png" alt="1-Click CaspCore Forensic Report Export (PDF, JSON, CSV, HTML)" width="49%" />
</p>
<p align="center">
  <img src="docs/screenshots/milestone-e-log-integrity.png" alt="EVTX Sequence Heatmap and USN Journal Continuity" width="49%" />
  <img src="docs/screenshots/caspcore-newcase-dialog.png" alt="Create Forensic Case Workspace" width="49%" />
</p>

---

## 2. Research Motivation & Epistemic Design Principles

### 2.1 The Asymmetric Artifact Persistence Hypothesis
While adversaries can wipe or alter a primary log stream, Windows subsystems retain independent secondary side effects across kernel-managed metadata (`$MFT $FILE_NAME`), change journals (`$UsnJrnl:$J`), and execution caches (`Prefetch`). TraceGraph leverages both **cross-artifact corroboration** and **structural absence** (e.g., `EventRecordID` discontinuities or missing process-creation logs alongside surviving Prefetch artifacts) as first-class analytical signals.

### 2.2 Enforced Epistemic Forensic Honesty Rules
To preserve evidentiary rigor and prevent overstatement in incident reports, TraceGraph enforces four architectural invariants verified by automated tests:

1. **Strict Fact vs. Inference Separation:** Every reconstructed entity (`kind === "inference"`—Ghost Nodes, reconstructed timeline markers, or inferred findings) renders an explicit dashed-amber **`Inference`** badge.
2. **Presence vs. Execution Distinction:** `ShimCache` and `Amcache` artifacts are strictly labeled **`"presence evidence, not proof of execution"`** and never trigger standalone execution findings.
3. **Temporal Granularity Preservation:** `SRUM` telemetry is always represented as an **hourly UTC interval** (e.g., `03:00–04:00 UTC`), never fabricated to exact-second precision.
4. **Zero Live-OS False Alarms:** When scanning a live mounted system disk (**Your System**), OS-locked metadata streams (`$UsnJrnl:$J`, protected `winevt\Logs`) are cleanly distinguished from attacker deletion—producing **zero false tampering alerts** on healthy hosts while full offline images (`VHD`/`VHDX`/`E01`/`RAW`) run all four deep detectors.

### 2.3 Standardized Confidence Model
All four detectors evaluate findings using a unified corroboration policy (`engine/tracegraph_engine/detectors/common.py`):

| Confidence Tier | Evidentiary Criterion | Representative Example |
|---|---|---|
| **`High`** | $\ge 2$ independent artifact families corroborate the same anomaly | `Prefetch` execution + `$UsnJrnl FILE_DELETE` with absent active `$MFT`; or `$MFT $SI/$FN` skew + `$UsnJrnl BASIC_INFO_CHANGE` |
| **`Medium`** | $1$ strong, unambiguous artifact family supports the detection | Standalone EVTX `EventRecordID` discontinuity + `EventID 104`; or `Prefetch` execution without `4688/Sysmon 1` while binary remains on disk |
| **`Low`** | Ambiguous signal or benign heuristic match (false-positive dampening) | Timestamp divergence matching cross-volume copy, archive extraction, or installer directory heuristics |

---

## 3. Artifact Correlation Matrix

| Artifact Source | Windows Structure | Time Precision | Anti-Forensic Vulnerability | Role in TraceGraph |
|---|---|---|---|---|
| **`$MFT` (`$SI` & `$FN`)** | NTFS Master File Table (`0x10`, `0x30`) | 100 ns (UTC) | `$SI` modifiable via user-mode APIs; `$FN` kernel-managed | Detects `$SI < $FN` divergence and zeroed sub-second precision (`si_zero_subsec`) |
| **`$UsnJrnl:$J`** | NTFS Change Journal | 100 ns + 64-bit USN | Deletable via `fsutil usn deletejournal` | Corroborates `BASIC_INFO_CHANGE`, `FILE_DELETE`, and journal reset/truncation |
| **`Windows EVTX`** | `System32\winevt\Logs\*.evtx` | Exact ms + `EventRecordID` | Cleared (`1102`/`104`) or EventLog service terminated | Detects per-channel sequence discontinuities and multi-channel overlapping gaps |
| **`Prefetch (.pf)`** | `Windows\Prefetch\*.pf` | Last run UTC + run count | Survives binary self-deletion | Primary execution proof for logless/self-deleted binary reconstruction |
| **`ShimCache` / `Amcache`** | `SYSTEM` hive (`AppCompatCache`), `Amcache.hve` | Last-modified / write | Records non-executed files (copies, scans) | Contextual presence corroboration only (*presence evidence, not proof of execution*) |
| **`LNK` & `JumpLists`** | `Recent\*.lnk`, `AutomaticDestinations` | Access / target MACB | Reveals user/shell file access after deletion | Corroborates accessed payloads and shell-level user activity |
| **`Registry Persistence`** | `Run`/`RunOnce`, `Services`, `Scheduled Tasks` | Key last-write UTC | Survives reboot as stealthy persistence | Triggers `rule-005` persistence findings with MITRE ATT&CK tags (`T1547`, `T1543`, `T1053`) |
| **`SRUM`** | `System32\sru\SRUDB.dat` | Hourly UTC bucket | No exact-second timestamps | Cheap lookup on pre-parsed hourly windows (hourly UTC granularity preserved) |

---

## 4. System Architecture

TraceGraph by CaspCore operates 100% offline (zero external network calls at runtime; locally bundled `Inter` and `JetBrains Mono` typography) with strict process and API isolation:

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  Tauri v2 Desktop Workstation (React 18 + TypeScript + D3 + Cytoscape)    │
│  CaspCore Obsidian UI · UTC-Only · 100k+ Pixel-Binned Canvas Timeline     │
└─────────────────────────────────┬─────────────────────────────────────────┘
                                  │ TraceGraphClient (127.0.0.1 + session token)
                                  ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  FastAPI Localhost Sidecar (PyInstaller externalBin · Windows Job Object) │
│  • Dynamic Host Volume Discovery (/api/system/disks -> "Your System")     │
│  • Read-only intake + SHA-256 Chain of Custody + SSE job streaming/cancel │
│  • Dissect Framework (dissect.target) → SQLite v3 normalized schema       │
│  • 4 Anti-Forensic Detectors + Causal Graph Builder (edge.why)            │
│  • Deterministic Template Report Builder + Pure-Python fpdf2 PDF Export   │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Detection Algorithms & Causal Reconstruction

1. **Detector 1 — EVTX Log Gaps, Audit Clears & Service Tampering (`MITRE T1070.001`, `T1562.002`):**
   Detects per-channel `EventRecordID` discontinuities ($\Delta \text{ID} > \text{threshold}$), `EventID 1102` (Security) and `104` (System) clear records, simultaneous multi-channel gaps within an overlapping window ($\le 300\text{s}$), and complete EVTX absence alongside active host execution (`Inference`).
2. **Detector 2 — NTFS Timestomping (`MITRE T1070.006`):**
   Compares `$STANDARD_INFORMATION` against kernel-managed `$FILE_NAME` timestamps, tracks zeroed sub-second precision prior to UTC normalization, cross-checks `$UsnJrnl` `BASIC_INFO_CHANGE` records, and dampens benign cross-volume copies, archive extractions, and installer paths.
3. **Detector 3 — NTFS `$UsnJrnl` Reset & Truncation (`MITRE T1070`):**
   Distinguishes deliberate journal deletion/recreation (earliest surviving record starting near `USN 0` significantly after earliest non-meta `$MFT $FN` volume history) and internal USN byte sequence gaps from benign circular rollover (`first_usn >> 0`).
4. **Detector 4 — Logless Execution & Self-Deleted Binaries (`MITRE T1070.004`, `T1204`):**
   Correlates `Prefetch` execution records lacking matching process-creation telemetry (`EVTX 4688` / `Sysmon 1`) with `$MFT` absence and `$UsnJrnl FILE_DELETE` records to reconstruct deleted tool execution as an `Inference` Ghost Node.
5. **Detector 5 — Registry Persistence & Scheduled Tasks (`rule-005`, `MITRE T1547`, `T1543`, `T1053`):**
   Parses offline Windows Registry hives and task definitions via Dissect (`Run`/`RunOnce`, `Services`, and `Scheduled Tasks`) in strictly read-only mode, flagging anomalous persistence entries and mapping them to MITRE ATT&CK techniques.
6. **Causal Graph (`edge.why`), Attack Replay & SQLite Rule Tuning:**
   Links every Ghost Node to corroborating evidence vertices with explicit edge justifications (`edge.why`), animates connected paths on selection and chronological subgraphs in **Attack Replay**, and persists detector thresholds in SQLite with instant re-analysis (`POST /api/cases/{id}/reanalyze`).
7. **Deterministic Forensic Reporting (`PDF`, `JSON`, `CSV`, `HTML` — No LLM):**
   Generates evidence-ID-cited narratives, chronological finding timelines, MITRE ATT&CK findings, explicit analytical limitations (`SSD TRIM`, early EventLog termination, unparsed sources), cryptographic SHA-256 Chain of Custody tables, and exports 1-click CaspCore-branded reports in **PDF (`fpdf2`)**, **JSON**, **CSV**, and standalone **HTML**.

---

## 6. Experimental Evaluation & Verification Summary

Full acceptance tables, command outputs, and screenshots across all development phases are maintained in [`docs/VERIFY.md`](docs/VERIFY.md).

| Verification Dimension | Method & Scope | Observed Result |
|---|---|---|
| **Detector Synthetic Suites** | $\ge 3$ positive & $\ge 3$ negative cases per detector (4 detectors) | All positive cases detected; 0 false positives on benign copies, circular USN rollover, contiguous logs, and live-OS locked streams |
| **Python Engine Suite (`pytest`)** | Parsers, SQLite v3, FastAPI/SSE, PDF (`pypdf`), Lab VHD regression | **36 / 36 passed** (`0` failed, `0` skipped) |
| **Frontend & Honesty Suite** | `tsc --noEmit`, `eslint .`, Vitest across 10 test files | **0** type errors; **26 / 26 tests passed** |
| **High-Density Timeline Scaling** | 105,000 synthetic timeline events (`tests/unit/timeline100kPerf.test.tsx`) | **`337 – 702 ms`** initial render via pixel-binned `<canvas>` ($O(W)$ draw complexity) |
| **Read-Only Evidence Integrity** | Pre-ingest vs. post-ingest SHA-256 on 48.10 MB NTFS lab VHD | **Identical SHA-256** (`B808BBE4521FB8A6FF03BD060D87F9FDA4D7823FBC75CD7FFA6C254BE4999C23`) |
| **Dissect Count Parity** | Independent Dissect CLI queries vs. TraceGraph SQLite tables | Exact parity: `$MFT` (69 merged entries), `$UsnJrnl` (164), `Prefetch` (3), `EVTX` (2,342) |
| **Packaged Sidecar E2E & PDF** | PyInstaller `.exe` + Playwright (`1280×720`) + `pypdf.PdfReader` | **0** console errors; **3-page** verified PDF (`8,534 bytes`); **0** orphan `python*`/`tracegraph-engine*` processes |

---

## 7. Quick Start & Local Installation

Requires **Node.js 20+**, **Python 3.11+** (recommended via [`uv`](https://docs.astral.sh/uv/)), and **Rust** (optional, only for native Tauri `.exe` builds).

### Option A (Recommended) — Standalone Windows Installer (`TraceGraph-Setup.exe`)
No manual Python, Node.js, or dependency installation required:
1. Download and run [`TraceGraph-Setup.exe`](TraceGraph-Setup.exe) (`~35.2 MB`).
2. Installs into `Program Files\TraceGraph`, creates **Desktop** & **Start Menu** shortcuts named `TraceGraph`, and bundles the Tauri v2 desktop app + PyInstaller/Dissect forensic sidecar.
3. Launch **TraceGraph** directly into the CaspCore splash screen and read-only DFIR workspace.

### Option B — One-Command Local Dev Launch (Windows PowerShell)
Automatically provisions the isolated Python Dissect engine + frontend and launches **TraceGraph by CaspCore** directly in real forensic mode (`http://127.0.0.1:1420`):

```powershell
git clone https://github.com/MuradxPulsar/TraceGraph.git
cd TraceGraph
.\scripts\start-tracegraph.ps1
```

### Option C — Manual Build From Source (PyInstaller Sidecar + Tauri)
```powershell
# 1. Install frontend packages
npm install

# 2. Provision isolated Python forensic engine environment
uv venv engine\.venv
.\engine\.venv\Scripts\python.exe -m pip install -e ".\engine[dev]"

# 3. Execute full verification suites
npm run typecheck
npm run lint
npm test
.\engine\.venv\Scripts\python.exe -m pytest engine\tests -v

# 4. Build standalone PyInstaller sidecar & launch Tauri desktop app
.\engine\.venv\Scripts\python.exe engine\build_sidecar.py
npm run tauri dev
```
Upon launch, open **Evidence Wizard** to inspect your host disk (**Your System**, read-only) or attach any offline Windows `VHD`, `VHDX`, `E01`, or `RAW` forensic disk image for complete `$MFT`, `$UsnJrnl:$J`, `Prefetch`, and `EVTX` anti-forensics correlation.

---

## 8. Repository Layout & Documentation

- [`src/`](src/) — React/TypeScript CaspCore forensic workstation UI, D3 Canvas Timeline, Cytoscape Causality Graph, and `TraceGraphClient` API boundary
- [`engine/`](engine/) — Python FastAPI sidecar, Dissect parsers, local disk discovery (`system_disks.py`), SQLite v3 migrations, 4 anti-forensic detectors, graph builder, and `fpdf2` report generator
- [`src-tauri/`](src-tauri/) — Rust Tauri v2 desktop shell and Windows Job Object sidecar lifecycle manager
- [`scripts/start-tracegraph.ps1`](scripts/start-tracegraph.ps1) — One-command Windows launcher for engine + UI
- [`tests/`](tests/) & [`engine/tests/`](engine/tests/) — Vitest, Playwright E2E, synthetic positive/negative detector suites, and lab VHD regression tests
- [`docs/TraceGraph_Presentation.pptx`](docs/TraceGraph_Presentation.pptx) — 25-slide academic overview and defense presentation
- [`docs/VERIFY.md`](docs/VERIFY.md) & [`docs/PROGRESS.md`](docs/PROGRESS.md) — Milestone progress and verification evidence log

---

## 9. Citation, License & Attribution

If you reference **TraceGraph by CaspCore** in academic research, DFIR methodology studies, or coursework, please cite it via [`CITATION.cff`](CITATION.cff) or the BibTeX entry below:

```bibtex
@software{seferov2026tracegraph,
  author       = {Seferov, Murad},
  organization = {CaspCore — Cybersecurity Division},
  title        = {TraceGraph by CaspCore: Anti-Forensic Timeline and Ghost Node Reconstruction Workstation},
  year         = {2026},
  version      = {1.0.0},
  url          = {https://github.com/MuradxPulsar/TraceGraph},
  license      = {Apache-2.0}
}
```

Copyright © 2026 **Murad Seferov** ([`@MuradxPulsar`](https://github.com/MuradxPulsar)) · **CaspCore Cybersecurity Division**.  
Distributed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Downstream forks and redistributions must preserve the copyright notice, [`LICENSE`](LICENSE), and [`NOTICE`](NOTICE), document any modifications, and refrain from reusing the `TraceGraph` or **`CaspCore`** brand marks to represent modified derivatives as official releases.
