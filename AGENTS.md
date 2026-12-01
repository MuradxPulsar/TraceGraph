# TraceGraph — Engineering & Agent Rules

This file is the source of truth for every engineering session in this repository. Read it before making any change.

---

## 1. Architecture & Safety Rules

- **API Boundary**: All data flows exclusively through [`src/api/client.ts`](src/api/client.ts) (`TraceGraphClient` interface). Currently backed by `MockClient` (`src/api/mockClient.ts` + deterministic seeded `src/api/mockData.ts`). A future HTTP/Tauri IPC client must drop in with **zero UI changes**.
- **No Direct Mock Imports**: UI components, hooks, and stores must **never** import `mockData` or `mockClient` directly (enforced by ESLint `no-restricted-imports`).
- **Deterministic Mock Data**: All generated mock events/nodes/edges (including the 500+ benign telemetry baseline) use a seeded PRNG (fixed seed) so Vitest and Playwright runs are 100% deterministic.
- **Timezones**: Store all timestamps as **UTC ISO-8601 strings** (e.g. `2026-11-30T03:18:10.000Z`) and label displayed times with **`UTC`** in the UI.
- **Safety**: Mock data only. No real malware binaries, no real evidence images, no external network calls at runtime (bundle `Inter` and `JetBrains Mono` locally).

---

## 2. Honesty Rules (Enforced in UI & Unit Tests)

1. **Inference Badge**: Any reconstructed item (`kind === "inference"` — Ghost Nodes, reconstructed Timeline events, or inferred Findings) MUST always render an explicit **`Inference`** badge. Unit tests MUST fail if an inference node or finding renders without its badge.
2. **Presence vs. Execution**: `ShimCache` and `Amcache` artifacts MUST always be labeled **`"presence evidence, not proof of execution"`**.
3. **SRUM Granularity**: `SRUM` network/process usage MUST always render as an **hourly window** (e.g., `03:00–04:00 UTC`), never as an exact second.
4. **Inspector Provenance**: The collapsible right **Inspector** MUST always display `sources[]` (source artifacts) and `confidence` (`high` | `medium` | `low`) for any selected item.

---

## 3. Design System

- **Theme**: Dark-only forensic workstation aesthetic.
  - Background: `#0B0D12`
  - Surface: `#12151C` (elevated hover/popover `#171B24`)
  - Border: `#1E2330`
  - Text primary: `#E6E8EE`
  - Text muted: `#8A91A3`
  - Accent (Primary): Electric Violet `#7C5CFF`
  - Tampering / Anti-forensics ONLY: `#FF4D5E` (never use red for generic warnings or non-tampering accents)
  - Medium confidence / Caution: `#FFB020`
  - Verified / High integrity: `#2ECC8F`
  - Info / Telemetry: `#35C7E8`
- **Typography**:
  - UI: `Inter`
  - Forensic values (hashes, paths, timestamps, EventRecordIDs, MITRE IDs): `JetBrains Mono`
- **Geometry & Motion**:
  - `8px` spacing grid, `10px` border radius, subtle `1px solid #1E2330` borders.
  - Glow effects ONLY on `#FF4D5E` (tampering/Ghost Nodes) and `#7C5CFF` (active focus/accent).
  - Transitions: `150ms–250ms` ease.
  - **Ghost Node Pulse**: Lightweight (CSS / Cytoscape style animation applied **only** to Ghost Nodes) so 500+ nodes remain smooth. Must respect `@media (prefers-reduced-motion: reduce)`.
- **Shell Layout (1280×720 minimum)**:
  1. Left icon sidebar (navigation across all 10 screens)
  2. Top case bar (case name, evidence SHA-256 hash, host, integrity status)
  3. Main canvas
  4. Collapsible right Inspector

---

## 4. Verification Protocol (Every Task & Milestone, No Exceptions)

1. Run: **typecheck**, **lint**, **unit tests**, and **production build**. All must pass with zero errors.
2. Launch the app (`npm run tauri dev`; if the native window cannot be driven automatically, also verify via the Vite dev server in Playwright/browser). Navigate EVERY screen touched, click every interactive element, and check the console for errors.
3. Save screenshots to `docs/screenshots/<milestone>-<screen>.png`.
4. Write a pass/fail table in [`docs/VERIFY.md`](docs/VERIFY.md): each acceptance item, result, and evidence (command output or screenshot path). Include a dedicated line for **manual native-window verification (`npm run tauri dev`)** alongside automated Playwright browser tests.
5. If anything fails: fix, re-run steps 1–4. Repeat. If still blocked after 3 attempts, **STOP** and report the exact blocker.
6. Never write `"done"` without evidence. Never skip, mock, or disable a failing check to make it pass.
7. Commit (conventional-commit style) only after all checks pass. Then update [`docs/PROGRESS.md`](docs/PROGRESS.md) and wait for user approval before starting the next milestone.
