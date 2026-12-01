# TraceGraph — Verification Evidence Log

Every milestone records command outputs, Playwright browser verification, manual native-window (`npm run tauri dev`) verification, and screenshot paths under `docs/screenshots/`.

---

## Milestone A — Scaffold, Design System, Layout & API Boundary

| Acceptance Item | Result | Evidence |
|---|---|---|
| Step 0 (`git init`, `.gitignore`, `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md`) | PASS | Git repo initialized; `.gitignore` covers node, rust, python, `*.E01`, `*.vhd*`, `*.raw`, `*.mem`, `*.evtx`, `*.db`; `AGENTS.md`, `docs/PROGRESS.md`, `docs/VERIFY.md` created. |
| Rust & C++ Toolchain (`rustc`/`cargo`, VS 2022 Build Tools C++ & Win11 SDK, WebView2) | PASS | `rustc 1.100.1`, `cargo 1.100.1`; `vswhere -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64` -> `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`; `where link.exe` -> `MSVC\14.44.35207\bin\Hostx64\x64\link.exe`; `Win11SDK 10.0.26100.0` (`dbghelp.lib` verified); WebView2 `158.0.4370.45`. |
| Native Rust / Tauri 2 Compilation (`cargo check` & `npm run tauri dev` build) | PASS | `npm run tauri dev` started Vite (`http://127.0.0.1:1420/`) and compiled & linked `src-tauri\target\debug\tracegraph.exe` (`335/335` crates, `Finished 'dev' profile`). |
| Typecheck (`npm run typecheck`) | PASS | `tsc --noEmit` exited with code `0` (zero errors). |
| Lint (`npm run lint`) | PASS | `eslint .` exited with code `0` (zero errors, zero warnings; `no-restricted-imports` enforces `src/api/client.ts` boundary). |
| Unit tests (`npm test`) including Honesty Rules & Seeded Determinism | PASS | `vitest run`: `3` test files, `10` tests passed (`tests/unit/mockClient.test.ts`, `tests/unit/honesty.test.tsx`, `tests/unit/appShell.test.tsx`). |
| Production build (`npm run build`) | PASS | `tsc --noEmit && vite build` exited with code `0` (`dist/` built with bundled `@fontsource/inter` and `@fontsource/jetbrains-mono`; uses `@rollup/wasm-node@4.69.2` override due to Windows Application Control policy on unsigned `.node` addons). |
| Playwright browser verification (`1280x720`, zero console errors, interactive controls) | PASS | `npm run test:e2e`: `1 passed` (`tests/e2e/smoke.spec.ts`); navigated all 10 screens, clicked SRUM/Amcache/Ghost Node inspection controls, toggled Inspector, 0 console/page errors. |
| Manual native-window verification (`npm run tauri dev`) | BLOCKED (Agent Sandbox Desktop) | `tracegraph.exe` built and launched, but `msedgewebview2.exe` failed with `HRESULT(0x80070578): Invalid window handle` because the agent shell runs on isolated desktop `WinSta0\exebox-I6MDHD4J33DXEVYW2HOCYXEEEN`. Needs manual run of `npm run tauri dev` in a normal `WinSta0\Default` desktop session to verify the native window and capture `docs/screenshots/native-milestone-a.png`. |
| Screenshots saved (`docs/screenshots/milestone-a-*.png`) | PASS | `docs/screenshots/milestone-a-cases.png`, `docs/screenshots/milestone-a-nav-graph.png` captured and visually inspected. |
