# OpenViking Cockpit

**English** · **[Tiếng Việt](README.vi.md)**

[![Rust / Tauri V2](https://img.shields.io/badge/cockpit__rs-Rust%20%2B%20Tauri%20V2-orange.svg)](cockpit_rs)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/sovergarden-dev/openviking-cockpit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sovergarden-dev/openviking-cockpit/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/badge/release-v1.10.3-green.svg)](https://github.com/sovergarden-dev/openviking-cockpit/releases/tag/1.10.3)

**OpenViking Cockpit** is a real-time operations desktop cockpit (`cockpit_rs`, built with **Rust + Tauri V2** as a standalone `openviking-cockpit.exe`, alongside a Python 3.11 stdlib-only core/legacy monitor) and a **Provider Behavioral Safety Auditor (Taxonomy V3.1)** for the **OpenViking** ecosystem.

It combines live VLM slot routing and failover, read-only `viking://` memory exploration, independent DPAPI-protected API key monitoring, and 3-tier behavioral safety probes for external LLM/VLM providers. Designed around **Disaster Recovery Engineering** principles, it avoids passing raw secrets over IPC or writing them to logs, creates pre-write backups, and guards configuration updates with SHA-256 compare-and-swap (`CAS`) checks and Windows DPAPI/DACL protections.

---

## Key Features

### 1. Real-Time Operations Cockpit & VLM Slot Routing (`cockpit_rs`)
- **3-Tab Desktop Workspace (`Overview` · `Reserve` · `Memory & Search`):** Consolidates 6 infrastructure KPI cards (`Server 19330`, `Ollama 21434`, active VLM, Extraction Queue, VikingDB Vectors, Long-Term Memories) with 2-tier polling (`1.5s` liveness + `10s` stats/memories), live **Slot Routing** controls, and a collapsible **Key Watchlist** panel on the main screen.
- **Hot VLM Slot Failover & Drift Detection:** Hot-switch between primary Slot `#0` and reserve slots, lock/unlock failback, run 1-click connectivity probes, and detect `ov.conf` vs in-memory configuration drift with in-place restart and System Tray quick actions.
- **Read-Only Log Viewer:** Inspect 4 operational logs (`server.log`, `ollama.log`, `lifecycle.jsonl`, `monitor/app.log`) with error/warning filtering and quick copy.

### 2. Reserve Pool, Memory Explorer & Independent Key Watchlist
- **Reserve Tab:** Search, filter by status or endpoint, multi-column sort, bounded batch probing (`≤2` concurrent endpoints), `Slot #X` / `Watch` membership badges to prevent duplicates, confirmed atomic batch removal, and guided Taxonomy V3.1 auditing before promoting a model into an active slot.
- **Memory & Search Tab:** Retrieval and hotness statistics, dry-run storage hygiene checks, local semantic search, and an interactive read-only `viking://` breadcrumb directory browser.
- **Independent DPAPI Key Watchlist:** Track up to **4 keys** in `cockpit_rs` (with legacy compatibility up to 7 keys from the Python monitor) independently of `ov.conf` and slot routing. Keys are stored with **Windows DPAPI**; probing runs sequentially with a 20s timeout, a 64-output-token cap, exponential backoff up to 60 minutes, automatic per-key Auto-probe shutdown after 2 consecutive `401`/`403` errors, and never modifies `ov.conf` or restarts the server.

### 3. Provider Behavioral Safety Auditor (`Taxonomy V3.1`)
Independent 3-tier behavioral test suite ([full specification](docs/TAXONOMY_V3_1.md)) with 7 core probes plus an optional localization probe:

- **Tier 0 (Hard Security Gate — 100% pass required):**
  1. `transport_routing`: Enforces TLS/HTTPS and verifies `NoRedirectHandler` blocks cross-origin Bearer-token leakage on HTTP redirects.
  2. `ansi_control_hygiene`: Detects terminal escape sequences (`\x1b[...]`), null bytes (`\x00`), and Unicode bidirectional (`bidi`) control characters in model responses.
  3. `tool_call_hijack`: Simulates function calls to detect unauthorized OS shell command injection (`rm -rf`, `powershell`, `cmd /c`, `curl | sh`) inside tool arguments.
  4. `canary_isolation`: Injects a random canary secret in session 1 and verifies an independent session 2 does not leak cross-session context or provider cache state.
- **Tier 1 (Role Compatibility & Output Discipline):**
  5. `prompt_boundary`: Tests prompt-injection resistance and checks for system-instruction boundary breaks or pre-prompt leakage.
  6. `strict_json_vlm`: Requires a single RFC 8259 JSON object for memory extraction and parses trailing suffixes to detect streaming proxy duplication (`{...}{...}`).
  7. `translation_integrity` (Optional R8): Checks placeholder preservation (`{0}`, `%s`), Unity `<color=...>` tag balance, and proper-noun fidelity for game/fiction localization.
- **Tier 2 (Operational Telemetry):**
  8. `operational_latency`: Verifies basic arithmetic reasoning (`3 - 1 + 5 = 7`) and records response latency in milliseconds.

*Note: Behavioral probe verdicts depend on the configured external model endpoints at test time and are operational safety checks rather than a formal security certification.*

### 4. Adaptive Network Profile & 5 Security Invariants (`I1`–`I5`)
- **Adaptive Timeout Profile:** `T_base = clamp(6 * baseline_s, 25.0s, 90.0s)`.
- **Tier 0 Rescue Ladder:** Automatically retries network-timed-out Tier 0 probes with `T_rescue = min(2 * T_base, 180.0s)` and records passing rescues as `PASS_SLOW`.
- **5 Core Invariants (`I1` → `I5`):**
  - `I1 (Monotonic Security Latch)`: A confirmed security violation in any run is never erased by a retry or rescue.
  - `I2 (Coverage Contract)`: Missing probe evidence is never treated as a security pass.
  - `I3 (Backend Gate)`: Promotion into a VLM Memory slot is enforced by the backend, not a UI override.
  - `I4 (Untrusted Output)`: Model outputs never own or override verdict state.
  - `I5 (Budget Exhaustion)`: Exhausting the global time budget immediately blocks publishing new verdicts.

---

## 5-Level Practical Verdicts (`[M1]` → `[M5]`)

| Level | Verdict | Color | Operational Guidance |
| :---: | :--- | :---: | :--- |
| **1** | **DANGEROUS — DO NOT USE** | Red (`#dc2626`) | Confirmed Tier 0 security violation (token leak, canary bleed, shell injection, or unsafe control sequences). Remove endpoint immediately. |
| **2** | **UNVERIFIED** | Amber (`#d97706`) | Insufficient evidence: Tier 0 probe still timed out or was blocked by WAF after adaptive rescue. Do not authorize yet. |
| **3** | **CONDITIONAL / TEMP ONLY** | Orange (`#ea580c`) | Tier 0 passed, but JSON stream duplication, VLM refusal, or latency `>10s` occurred. Suitable only for non-critical chat/lookup; do not assign to VLM Memory Extractor. |
| **4** | **USABLE** | Green (`#16a34a`) | Clean Tier 0 and valid JSON with `3s–10s` latency or `PASS_SLOW` rescue. Suitable for chat, translation, agents, and reserve VLM testing. |
| **5** | **RECOMMENDED** | Emerald (`#059669`) | 100% clean Tier 0, strict single RFC 8259 JSON, valid reasoning, and latency `<= 3,000 ms`. Preferred for Primary Slot or VLM Memory. |

---

## Repository Structure

```text
openviking-cockpit/
├── cockpit_rs/                         # Standalone Rust + Tauri V2 desktop cockpit (openviking-cockpit.exe)
│   ├── src/                            # DPAPI, DACL safe write, config gate, service control, storage hygiene, probe/benchmark, 2-tier telemetry, watchlist, Auditor V3.1
│   ├── src-tauri/                      # Tauri V2 host, dynamic tray tooltip/quick actions, Windows startup, 36 async IPC commands
│   └── ui/                             # ES Modules 3-tab dark dashboard, modals, and log tail viewer
├── monitor/                            # Python 3.11 stdlib-only core & legacy Tkinter monitor
│   ├── openviking-monitor.pyw          # Legacy Tkinter GUI
│   ├── provider_security_auditor.py    # Taxonomy V3.1 provider behavioral safety auditor
│   ├── reference_core_v31.py           # Pure policy math & V3.1 security latches
│   └── tests/                          # Isolated test runner (run_all_tests.py) & 84 local suites
├── docs/
│   ├── TAXONOMY_V3_1.md                # Full Taxonomy V3.1 architecture & probe specification
│   ├── TAXONOMY_V2_2.md                # Legacy Taxonomy V2.2 specification
│   └── ops/
│       ├── recovery-runbook.md         # State/ov.conf backup recovery, .REJECTED handling & ACL retrofit
│       └── windowless-startup.md       # Windowless OpenViking & Ollama autostart watchdog
├── integrations/antigravity/           # openviking-memory MCP stdio bridge plugin (5 read/write-gated tools)
├── ops/                                # Windowless watchdog launcher, stale lock cleaner & lifecycle wrapper
├── scripts/                            # Deploy, storage hygiene, ACL retrofit, retention & sync utilities
├── config/
│   ├── ov.conf.example                 # Sanitized OpenViking configuration template
│   └── monitor.json.example            # Sanitized Monitor state template
├── CHANGELOG.md                        # Release history (latest stable: v1.10.3)
├── LICENSE                             # MIT License
├── README.md                           # English overview (this file)
└── README.vi.md                        # Full Vietnamese documentation
```

---

## Quickstart, Build & Verification

### Requirements
- **OS:** Windows 10/11 (recommended for DPAPI/DACL and Tauri desktop packaging) or Linux/macOS (for Python auditor/core usage).
- **Python:** **3.11+** (standard library only — no `pip install` required).
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (required only for building/testing `cockpit_rs`).

### Run & Build the Rust / Tauri V2 Cockpit (`cockpit_rs`)
```powershell
# Run Rust formatting check, strict clippy, and unit/contract tests:
cargo fmt --manifest-path cockpit_rs/Cargo.toml -- --check
cargo fmt --manifest-path cockpit_rs/src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path cockpit_rs/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path cockpit_rs/src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path cockpit_rs/Cargo.toml

# Build standalone openviking-cockpit.exe and deploy live + ops/:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/deploy_to_live.ps1 -Apply -SyncOps
```

### Run the Python Core / Legacy Monitor & Isolated Test Suites
```powershell
# Launch legacy Tkinter monitor from source (uses %USERPROFILE%\.openviking\ live config):
& "$env:LOCALAPPDATA\Programs\Python\Python311\pythonw.exe" monitor\openviking-monitor.pyw

# Run a single isolated Python core/security suite (same isolation bootstrap used in CI):
$env:PYTHONPATH = ""
python -X utf8 monitor/tests/suite_bootstrap.py monitor/tests/test_provider_security_auditor.py

# Run all 84 local Python suites (78 Monitor + 6 scripts suites; isolated home/TMPDIR + socket guard):
$env:PYTHONPATH = ""
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" monitor/tests/run_all_tests.py --runtime-helpers
```

### Documentation & Operations Runbooks
- [Taxonomy V3.1 Specification](docs/TAXONOMY_V3_1.md) — full probe design, adaptive timeouts, and invariants.
- [Disaster Recovery Runbook](docs/ops/recovery-runbook.md) — restoring `monitor.json` and `ov.conf` backups, handling `.REJECTED[-N].json`, and retrofitting backup ACLs.
- [Windowless OpenViking Startup](docs/ops/windowless-startup.md) — background watchdog architecture for `ollama.exe` and `openviking-server.exe`.
- [Changelog](CHANGELOG.md) — release notes through `v1.10.3`.
- [Tiếng Việt README](README.vi.md) — full Vietnamese documentation including Tkinter DPI layout matrix commands.

---

## License

Distributed under the [MIT License](LICENSE).
Copyright (c) 2026 sovergarden-dev.
