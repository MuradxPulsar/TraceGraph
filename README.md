# TraceGraph by CaspCore — Anti-Forensic Timeline Correlation & Ghost Node Reconstruction Workstation

<p align="left">
  <strong>Division:</strong> CaspCore Cybersecurity Division &nbsp;·&nbsp;
  <strong>Author:</strong> Murad Seferov (<a href="https://github.com/MuradxPulsar">@MuradxPulsar</a>) &nbsp;·&nbsp;
  <strong>License:</strong> Apache-2.0 + <a href="NOTICE">NOTICE</a> &nbsp;·&nbsp;
  <strong>Version:</strong> 0.1.0 &nbsp;·&nbsp;
  <strong>Academic Deck:</strong> <a href="docs/TraceGraph_Presentation.pptx">25-Slide Presentation (PPTX)</a>
</p>

---

## Abstract

Modern intrusion campaigns increasingly deploy **anti-forensic techniques**—including Windows Event Log clearing (`wevtutil cl`, Event IDs `1102`/`104`), Event Log service termination, NTFS timestamp manipulation (*timestomping*), USN Change Journal deletion (`fsutil usn deletejournal`), and self-deleting binaries—to obscure attacker dwell time and break causal incident timelines. Conventional single-source log analyzers frequently fail when primary telemetry is absent, whereas uncalibrated heuristic tools risk conflating inferred hypotheses with direct forensic facts.

**TraceGraph** is an offline-first, read-only digital forensics and incident response (DFIR) desktop workstation engineered to address this gap. Built atop the **Dissect** forensic framework (`dissect.target`), **SQLite**, **FastAPI**, and **Tauri/React**, TraceGraph extracts and cross-correlates independent Windows filesystem and execution artifacts (`$MFT`, `$UsnJrnl:$J`, `Prefetch`, and `EVTX`) to detect deliberate tampering and reconstruct missing execution chains as explicitly labeled **Ghost Nodes (`Inference`)** on a UTC-normalized timeline and causal evidence graph.

![TraceGraph Findings and Provenance Inspector](docs/screenshots/p3-6-findings-inspector.png)

---

## 1. Research Motivation & Design Principles

### 1.1 The Asymmetric Artifact Persistence Hypothesis
While adversaries can delete or alter a primary log stream, Windows subsystems retain independent secondary side effects across kernel-managed metadata (`$MFT $FILE_NAME`), change journals (`$UsnJrnl:$J`), and execution caches (`Prefetch`). TraceGraph leverages both **cross-artifact corroboration** and **structural absence** (e.g., `EventRecordID` discontinuities or missing process creation logs alongside surviving Prefetch artifacts) as first-class analytical signals.

### 1.2 Enforced Epistemic Forensic Honesty Rules
To preserve evidentiary rigor and prevent overstatement in incident reports, TraceGraph enforces four architectural invariants verified by automated unit tests:

1. **Strict Fact vs. Inference Separation:** Every reconstructed entity (`kind === "inference"`—Ghost Nodes, reconstructed timeline markers, or inferred findings) must render an explicit **`Inference`** badge.
2. **Presence vs. Execution Distinction:** `ShimCache` and `Amcache` artifacts are strictly restricted to **`"presence evidence, not proof of execution"`** and never trigger standalone execution findings.
3. **Temporal Granularity Preservation:** `SRUM` telemetry is always represented as an **hourly UTC interval** (e.g., `03:00–04:00 UTC`), never fabricated to exact-second precision.
4. **Mandatory Provenance Disclosure:** Selecting any timeline event, graph vertex, log gap, or finding populates the right-hand **Inspector** with its `sources[]`, standardized `confidence`, plain-language rationale (`why`), and `knownFalsePositives`.

### 1.3 Standardized Confidence Model
All four detectors evaluate findings using a unified corroboration policy (`engine/tracegraph_engine/detectors/common.py`):

| Confidence Tier | Evidentiary Criterion | Representative Example |
|---|---|---|
| **`High`** | $\ge 2$ independent artifact families corroborate the same anomaly | `Prefetch` execution + `$UsnJrnl FILE_DELETE` with absent active `$MFT`; or `$MFT $SI/$FN` skew + `$UsnJrnl BASIC_INFO_CHANGE` |
| **`Medium`** | $1$ strong, unambiguous artifact family supports the detection | Standalone EVTX `EventRecordID` discontinuity + `EventID 104`; or `Prefetch` execution without `4688/Sysmon 1` while binary remains on disk |
| **`Low`** | Ambiguous signal or benign heuristic match (false-positive dampening) | Timestamp divergence matching cross-volume copy, archive extraction, or installer directory heuristics |

---

## 2. Artifact Correlation Matrix

| Artifact Source | Windows Structure | Time Precision | Anti-Forensic Vulnerability | Role in TraceGraph |
|---|---|---|---|---|
| **`$MFT` (`$SI` & `$FN`)** | NTFS Master File Table (`0x10`, `0x30`) | 100 ns (UTC) | `$SI` modifiable via user-mode APIs; `$FN` kernel-managed | Detects `$SI < $FN` divergence and zeroed sub-second precision (`si_zero_subsec`) |
| **`$UsnJrnl:$J`** | NTFS Change Journal | 100 ns + 64-bit USN | Deletable via `fsutil usn deletejournal` | Corroborates `BASIC_INFO_CHANGE`, `FILE_DELETE`, and journal reset/truncation |
| **`Windows EVTX`** | `System32\winevt\Logs\*.evtx` | Exact ms + `EventRecordID` | Cleared (`1102`/`104`) or EventLog service terminated | Detects per-channel sequence discontinuities and multi-channel overlapping gaps |
| **`Prefetch (.pf)`** | `Windows\Prefetch\*.pf` | Last run UTC + run count | Survives binary self-deletion | Primary execution proof for logless/self-deleted binary reconstruction |
| **`Amcache` / `ShimCache`** | `Amcache.hve`, `SYSTEM` hive | Last-modified / write | Records non-executed files (copies, scans) | Contextual presence corroboration only (*not proof of execution*) |
| **`SRUM`** | `System32\sru\SRUDB.dat` | Hourly UTC bucket | No exact-second timestamps | Cheap lookup on pre-parsed hourly windows (full ESE parser on roadmap) |

---

## 3. System Architecture

TraceGraph enforces strict offline execution (zero external network calls at runtime; local `Inter` and `JetBrains Mono` fonts) and isolates UI presentation from forensic parsing behind a single typed boundary ([`src/api/client.ts`](src/api/client.ts)):

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  Tauri v2 Desktop Shell (React 18 + TypeScript + D3 + Cytoscape)          │
│  10-Screen Workstation · UTC-Only · 100k+ Pixel-Binned Canvas Timeline    │
└─────────────────────────────────┬─────────────────────────────────────────┘
                                  │ TraceGraphClient interface
               ┌──────────────────┴──────────────────┐
               ▼                                     ▼
   Demo Mode: MockClient               Real Mode: HttpClient
   (Deterministic seeded PRNG)         (127.0.0.1:<ephemeral_port> + session token)
                                                     │
                                                     ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  FastAPI Localhost Sidecar (PyInstaller externalBin · Windows Job Object) │
│  • Read-only intake + SHA-256 Chain of Custody + SSE job streaming/cancel │
│  • Dissect Framework (dissect.target) → SQLite v3 normalized schema       │
│  • 4 Anti-Forensic Detectors + Causal Graph Builder (edge.why)            │
│  • Deterministic Template Report Builder + Pure-Python fpdf2 PDF Export   │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Detection Algorithms & Causal Reconstruction

1. **Detector 1 — EVTX Log Gaps, Audit Clears & Service Tampering (`MITRE T1070.001`, `T1562.002`):**
   Detects per-channel `EventRecordID` discontinuities ($\Delta \text{ID} > \text{threshold}$), `EventID 1102` (Security) and `104` (System) clear records, simultaneous multi-channel gaps within an overlapping time window ($\le 300\text{s}$), and complete EVTX absence alongside active host execution (`Inference`).
2. **Detector 2 — NTFS Timestomping (`MITRE T1070.006`):**
   Compares `$STANDARD_INFORMATION` against kernel-managed `$FILE_NAME` timestamps, tracks zeroed sub-second precision prior to ISO-8601 normalization, cross-checks `$UsnJrnl` `BASIC_INFO_CHANGE` records, and suppresses or downgrades legitimate cross-volume copies, archive extractions, and installer paths.
3. **Detector 3 — NTFS `$UsnJrnl` Reset & Truncation (`MITRE T1070`):**
   Distinguishes deliberate journal deletion/recreation (earliest surviving record starting near `USN 0` significantly after earliest non-meta `$MFT $FN` volume history) and internal USN byte sequence gaps from benign circular rollover (`first_usn >> 0`).
4. **Detector 4 — Logless Execution & Self-Deleted Binaries (`MITRE T1070.004`, `T1204`):**
   Correlates `Prefetch` execution records lacking matching process-creation telemetry (`EVTX 4688` / `Sysmon 1`) with `$MFT` absence and `$UsnJrnl FILE_DELETE` records to reconstruct deleted tool execution as an `Inference` Ghost Node.
5. **Causal Graph (`edge.why`), Attack Replay & SQLite Rule Tuning:**
   Links every Ghost Node to corroborating evidence vertices with explicit edge justifications (`edge.why`), animates chronological subgraphs in **Attack Replay**, and persists detector enablement and numeric thresholds in SQLite with instant re-analysis (`POST /api/cases/{id}/reanalyze`) without re-parsing disk images.
6. **Deterministic Forensic Reporting (No LLM):**
   Generates evidence-ID-cited narratives, chronological finding timelines, explicit analytical limitations, cryptographic hash tables, and chain-of-custody logs exported to standalone HTML and multi-page PDF via pure-Python `fpdf2` (zero external PDF runtime dependencies on Windows).

<p align="center">
  <img src="docs/screenshots/p3-5-graph.png" alt="Causal Ghost Graph with Edge Rationale" width="49%" />
  <img src="docs/screenshots/p3-6-report.png" alt="Deterministic Forensic Report and PDF Export" width="49%" />
</p>

---

## 5. Experimental Evaluation & Verification Summary

All milestones across Phase 1 (GUI), Phase 2 (Dissect Sidecar), and Phase 3 (Detectors, Graph/Replay/Rules, Report & E2E) were verified against both synthetic positive/negative fixtures and a controlled 48.10 MB NTFS laboratory disk image (`TRACELAB-VM01`). Full evidence tables are maintained in [`docs/VERIFY.md`](docs/VERIFY.md).

| Verification Dimension | Method & Scope | Observed Result |
|---|---|---|
| **Detector Synthetic Suites** | $\ge 3$ positive & $\ge 3$ negative cases per detector (4 detectors) | All positive cases detected; 0 false positives on contiguous logs, benign copies, circular USN rollover, and presence-only Amcache |
| **Python Engine Suite (`pytest`)** | Parsers, SQLite v3, FastAPI/SSE, PDF (`pypdf`), Lab VHD regression | **36 / 36 passed** (`0` failed, `0` skipped) |
| **Frontend & Honesty Suite** | `tsc --noEmit`, `eslint .`, Vitest across 9 test files | **0** type/lint errors; **23 / 23 tests passed** |
| **High-Density Timeline Scaling** | 105,000 synthetic timeline events (`tests/unit/timeline100kPerf.test.tsx`) | **`496.1 – 636.7 ms`** initial render via pixel-binned `<canvas>` ($O(W)$ draw complexity) |
| **Read-Only Evidence Integrity** | Pre-ingest vs. post-ingest SHA-256 on 48.10 MB NTFS lab VHD | **Identical SHA-256** (`B808BBE4521FB8A6FF03BD060D87F9FDA4D7823FBC75CD7FFA6C254BE4999C23`) |
| **Dissect Count Parity** | Independent Dissect CLI queries vs. TraceGraph SQLite tables | Exact parity: `$MFT` (69 merged entries), `$UsnJrnl` (164), `Prefetch` (3), `EVTX` (2,342) |
| **Packaged Sidecar E2E & PDF** | PyInstaller `.exe` + Playwright (`1280×720`) + `pypdf.PdfReader` | **0** console errors; **3-page** verified PDF (`8,534 bytes`); **0** orphan `python*`/`tracegraph-engine*` processes |

---

## 6. Analytical Limitations & Scope

In accordance with forensic reporting standards, TraceGraph explicitly discloses its operational boundaries in every generated report:
- **SSD TRIM & Garbage Collection:** Physical blocks zeroed by flash media controllers cannot be recovered; analysis relies exclusively on surviving filesystem and OS metadata.
- **Early EventLog Service Termination:** If logging is disabled before events flush to disk, absence is reported strictly as an `Inference` corroborated by secondary artifacts rather than direct log proof.
- **Current Parser Scope:** `$MFT`, `$UsnJrnl:$J`, `Prefetch`, and `EVTX` are parsed directly via Dissect. Full `SRUDB.dat` (ESE) extraction, deep Registry hive correlation, and volatile memory (RAM) integration are scoped for future releases.

---

## 7. Reproduction & Local Installation

Requires **Node.js 20+**, **Python 3.11+** (recommended via [`uv`](https://docs.astral.sh/uv/)), and **Rust** (optional, only for native Tauri `.exe` builds).

### Option A — One-Command Local Launch (Windows PowerShell)
Automatically provisions the isolated Python Dissect engine + frontend and opens **TraceGraph by CaspCore** directly in real forensic mode (`http://127.0.0.1:1420`):

```powershell
git clone https://github.com/MuradxPulsar/TraceGraph.git
cd TraceGraph
.\scripts\start-tracegraph.ps1
```

### Option B — Full Desktop Application (Standalone PyInstaller Sidecar + Tauri)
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

- [`src/`](src/) — React/TypeScript 10-screen forensic UI, D3 Canvas Timeline, Cytoscape Ghost Graph, and `TraceGraphClient` API boundary
- [`engine/`](engine/) — Python FastAPI sidecar, Dissect parsers, SQLite v3 migrations, 4 anti-forensic detectors, graph builder, and `fpdf2` report generator
- [`src-tauri/`](src-tauri/) — Rust Tauri v2 desktop shell and Windows Job Object sidecar lifecycle manager
- [`tests/`](tests/) & [`engine/tests/`](engine/tests/) — Vitest, Playwright E2E, synthetic positive/negative detector suites, and lab VHD regression tests
- [`docs/TraceGraph_Presentation.pptx`](docs/TraceGraph_Presentation.pptx) — 25-slide academic overview and defense presentation (all 28 figures)
- [`docs/VERIFY.md`](docs/VERIFY.md) & [`docs/PROGRESS.md`](docs/PROGRESS.md) — Milestone progress and verification evidence log

---

## 9. Citation, License & Attribution

If you reference **TraceGraph** in academic research, DFIR methodology studies, or coursework, please cite it via [`CITATION.cff`](CITATION.cff) or the BibTeX entry below:

```bibtex
@software{seferov2026tracegraph,
  author       = {Seferov, Murad},
  title        = {TraceGraph: Anti-Forensic Timeline and Ghost Node Reconstruction Workstation},
  year         = {2026},
  version      = {0.1.0},
  url          = {https://github.com/MuradxPulsar/TraceGraph},
  license      = {Apache-2.0}
}
```

Copyright © 2026 **Murad Seferov** ([`@MuradxPulsar`](https://github.com/MuradxPulsar)).  
Distributed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Downstream forks and redistributions must preserve the copyright notice, [`LICENSE`](LICENSE), and [`NOTICE`](NOTICE), document any modifications, and refrain from reusing the `TraceGraph` brand or custom **`MS`** monogram emblem to represent modified derivatives as official releases.
