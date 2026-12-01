# TraceGraph — Verification Evidence Log

Every milestone records command outputs, Playwright browser verification, manual native-window (`npm run tauri dev`) verification, and screenshot paths under `docs/screenshots/`.

---

## Milestone A — Scaffold, Design System, Layout & API Boundary

| Acceptance Item | Result | Evidence |
|---|---|---|
| Step 0 (`git init`, `.gitignore`, `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md`) | PASS | Git repo initialized; `.gitignore` covers node, rust, python, `*.E01`, `*.vhd*`, `*.raw`, `*.mem`, `*.evtx`, `*.db`; `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md` created. |
| Rust & C++ Toolchain Check (`rustc`/`cargo`, VS C++ Build Tools, WebView2) | PARTIAL (Blocker Noted) | `rustc 1.100.1` & `cargo 1.100.1` installed via `winget`; WebView2 `158.0.4370.45` verified; `Microsoft.VisualStudio.2022.BuildTools` (`VCTools`) exited with `1602` (UAC elevation required) so `link.exe` is missing. |
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings; `no-restricted-imports` enforces `src/api/client.ts` boundary). |
| Unit tests (`npm test`) including Honesty Rules & Seeded Determinism | PASS | `vitest run`: `3` test files, `10` tests passed (`tests/unit/mockClient.test.ts`, `tests/unit/honesty.test.tsx`, `tests/unit/appShell.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built with bundled `@fontsource/inter` and `@fontsource/jetbrains-mono`; uses `@rollup/wasm-node@4.69.2` override due to Windows Application Control policy on unsigned `.node` addons). |
| Playwright browser verification (`1280x720`, zero console errors, interactive controls) | PASS | `npm run test:e2e`: `1 passed` (`tests/e2e/smoke.spec.ts`); navigated all 10 screens, clicked SRUM/Amcache/Ghost Node inspection controls, toggled Inspector, 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | BLOCKED | `cargo check` failed at build-script link step (`error: linker link.exe not found`) because VS 2022 Build Tools (`VCTools`) failed UAC elevation (`exit code 1602`). Requires manual elevated VS Build Tools install before `npm run tauri dev` can link natively. |
| Screenshots saved (`docs/screenshots/milestone-a-*.png`) | PASS | `docs/screenshots/milestone-a-cases.png`, `docs/screenshots/milestone-a-nav-graph.png` captured and visually inspected. |
