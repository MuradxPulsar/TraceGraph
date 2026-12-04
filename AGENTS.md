# TraceGraph by CaspCore — Project Rules (ALWAYS ACTIVE)

## Project Context & Architecture
- Standalone Digital Forensics (DFIR) application reconstructing post-mortem attack causality and provenance graphs from offline Windows disk/system artifacts.
- Core forensic targets: `\`, `\`, `Prefetch`, `Amcache`, `SRUM`/`SRUDB.dat`, timestomping detection, deleted `.evtx` event log carving, and "Ghost Nodes" visualization for missing/tampered logs.
- Ingestion: Read-only forensic image ingestion via Dissect (`.vhd`/`.vhdx` and standard DFIR images). Never mutate evidence images.

## Automatic MegaVault Routing (USE ON EVERY CHAT)
Local MegaVault: `C:\Users\Hp\Antigravity-MegaVault`
For every request in this workspace, automatically check and apply the best matching skills/agents from:
- **Cybersecurity / DFIR / Forensics / Hardening:** `C:\Users\Hp\Antigravity-MegaVault\01-agentic-awesome-skills-3200plus`, `C:\Users\Hp\Antigravity-MegaVault\05-rmyndharis-antigravity-307`
- **Systems / Backend / Python / Architecture / QA:** `C:\Users\Hp\Antigravity-MegaVault\03-voltagent-subagents-126plus`, `C:\Users\Hp\Antigravity-MegaVault\04-wshobson-multi-agents`, `C:\Users\Hp\Antigravity-MegaVault\02-voltagent-official-skills-1000plus`
- **Graph Visualization & UI:** `C:\Users\Hp\Antigravity-MegaVault\08-awesome-design-systems`

Do NOT wait to be asked: before designing parsers, graph algorithms, UI views, or security checks, read 1-3 relevant `SKILL.md` or subagent `.md` files from the MegaVault and follow their methodology. Always include edge-case handling (corrupted/truncated artifacts) and verification tests.
