# TraceGraph — Anti-Forensic Timeline & Ghost Node Workstation

> **Original Author:** Murad Seferov ([`@MuradxPulsar`](https://github.com/MuradxPulsar))  
> **License:** Apache License 2.0 + [`NOTICE`](NOTICE) (Attribution & MS Brand Emblem Protected)  
> **Presentation Deck:** [`docs/TraceGraph_Presentation.pptx`](docs/TraceGraph_Presentation.pptx) (25 academic slides covering theory, architecture, algorithms, evaluation, and all 28 verified figures)

**TraceGraph** is a local, offline-first digital forensics (DFIR) desktop application that parses Windows disk images (**VHD / E01 / raw**) read-only using the **Dissect** framework, detects anti-forensic tampering across NTFS/EVTX/Prefetch artifacts, and reconstructs missing attacker activity as explicit **Ghost Nodes (`Inference`)** on a correlated UTC timeline and causal evidence graph.

![Findings & Inspector Provenance](docs/screenshots/p3-6-findings-inspector.png)

---

## Key Capabilities

| Capability | Details |
|---|---|
| **Read-Only Forensics + Chain of Custody** | Computes SHA-256 on intake without modifying evidence images and records every action (`who`, `what`, `when`, `hash`) in SQLite. |
| **4 Real Anti-Forensic Detectors** | **1.** EVTX Log Gaps, Clears (`1102`/`104`), Multi-Channel / Log-Service Kill (`T1070.001`, `T1562.002`)<br>**2.** NTFS `$SI` vs `$FN` Timestomp + zeroed sub-second precision + `$UsnJrnl` cross-check (`T1070.006`)<br>**3.** `$UsnJrnl` Reset / Sequence Truncation vs `$MFT` history (`T1070`)<br>**4.** Logless Execution (`Prefetch`) + Self-Deleted File (`$UsnJrnl FILE_DELETE`) without `4688`/`Sysmon 1` (`T1070.004`, `T1204`) |
| **Enforced Honesty Rules** | Every reconstructed item renders an **`Inference`** badge; `ShimCache`/`Amcache` are strictly labeled *"presence evidence, not proof of execution"*; `SRUM` displays hourly UTC windows; right Inspector always shows `sources[]`, `confidence`, `why`, and `knownFalsePositives`. |
| **Causal Ghost Graph & Attack Replay** | Cytoscape graph links Ghost Nodes to corroborating evidence (`edge.why` rationale on every edge) and drives step-by-step Attack Replay. |
| **100k+ Event Canvas Timeline** | D3 UTC scale + pixel-binned HTML5 `<canvas>` keeps **105,000+ events** smooth (`636.7 ms` in benchmark). |
| **Template Report (HTML & PDF)** | Evidence-cited synthesis, chronological findings, limitations (`SSD TRIM`, service kill, unparsed sources), hashes, chain-of-custody, and pure-Python `fpdf2` PDF export. |

<p align="center">
  <img src="docs/screenshots/p3-5-graph.png" alt="Ghost Graph" width="49%" />
  <img src="docs/screenshots/p3-6-report.png" alt="Forensic Report" width="49%" />
</p>

---

## Architecture

```text
Tauri Desktop Window (React + TypeScript + D3 + Cytoscape)
        │  TraceGraphClient boundary (src/api/client.ts)
        ├── Demo Mode ──▶ MockClient (deterministic seeded baseline)
        └── Real Mode ──▶ HttpClient (127.0.0.1:<random_port> + per-session token)
                                │
                          FastAPI Sidecar (PyInstaller externalBin, no console window)
                                │
                    Dissect (dissect.target) + SQLite v3 + Detectors + fpdf2 Report
```

---

## Quick Start (Easy Local Setup)

### Option 1 — Instant Demo Mode (Frontend Only, ~1 min)
Explore all 10 screens immediately with deterministic seeded telemetry (`WIN-LAB01`):
```bash
npm install
npm run dev
```
Open `http://127.0.0.1:1420` in your browser.

### Option 2 — Full Desktop + Real Python/Dissect Engine (Windows / Cross-Platform)

**Prerequisites:** Node.js 20+, Python 3.11+ (with [`uv`](https://docs.astral.sh/uv/)), Rust toolchain (for Tauri native builds).

```powershell
# 1. Frontend dependencies
npm install

# 2. Python forensic engine environment (editable install)
uv venv engine\.venv
.\engine\.venv\Scripts\python.exe -m pip install -e ".\engine[dev]"

# 3. Run all verification tests
npm run typecheck
npm run lint
npm test
.\engine\.venv\Scripts\python.exe -m pytest engine\tests -v

# 4. (Optional) Build standalone Python sidecar + Tauri desktop app
.\engine\.venv\Scripts\python.exe engine\build_sidecar.py
npm run tauri dev
```

Inside the app: go to **Settings** → switch to **Real data** → open **Evidence Wizard** and provide the path to any Windows VHD / E01 / raw lab image (read-only).

---

## Verification & Evidence

Full acceptance tables, command outputs, and screenshots across **Phase 1 (Milestones A–E)**, **Phase 2 (Dissect Sidecar + Lab VHD)**, and **Phase 3 (Detectors 1–4, Graph/Replay/Rules, Report & E2E)** are documented in:
- [`docs/PROGRESS.md`](docs/PROGRESS.md)
- [`docs/VERIFY.md`](docs/VERIFY.md)

---

## Copyright, Attribution & Fair Use Notice

Copyright © 2026 **Murad Seferov** ([`@MuradxPulsar`](https://github.com/MuradxPulsar)).  
Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

If you use, study, fork, or build upon TraceGraph:
1. Retain the original copyright headers, [`LICENSE`](LICENSE), and [`NOTICE`](NOTICE) attribution.
2. Clearly document any modifications made to downstream copies.
3. Do not reuse the `TraceGraph` name or the custom **`MS`** monogram emblem to pass off modified builds as official releases.
