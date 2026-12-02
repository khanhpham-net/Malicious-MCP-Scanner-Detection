# Capstone Defense Live Demo Runbook (`mac` TUI)

**Target duration:** 5–7 minutes (100% offline, zero server execution, zero network calls)  
**Primary tool:** `mac` (`mcp_scanner.cli:mac_main`) with `.[js,tui]` installed (`rich>=13.0` + pinned Tree-sitter JS/TS parsers) and local Semgrep CE (`1.183.0`+).  
**Companion doc:** [Architecture & Static Analysis Engine](architecture-and-engine.md)

---

## 0. Pre-Demo Setup (Run 5 Minutes Before Defense)

Set UTF-8 console encoding and short local variables in Windows PowerShell so Unicode box-drawing banner characters and Semgrep child sockets work reliably offline:

```powershell
# 1. Force UTF-8 output in Windows PowerShell
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

# 2. Pin local venv tools & short ASCII temp directory (no spaces)
$REPO = "D:\EIU_COURSES\CAPSTONE1\build_scanner_code\mcp-scanner"
$MAC = "$REPO\.venv\Scripts\mac.exe"
$SEMGREP = "$REPO\.venv\Scripts\semgrep.exe"
$WTMP = "C:\tmp\mcpsg"
New-Item -ItemType Directory -Force -Path $WTMP | Out-Null

# 3. Verify mac & Semgrep offline before stepping on stage
& $MAC --version
& $SEMGREP --version
```

> **Windows note:** If `mac.exe` is not yet installed in `.venv\Scripts`, install in editable mode with optional extras once offline/cached:
> `.\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .` (or `pip install -e ".[js,tui]"` when wheels are cached), or invoke via `& "$REPO\.venv\Scripts\python.exe" -m mcp_scanner ...`.

---

## 1. Minute-by-Minute Script (5–7 Minutes)

| Time | Segment | Command / Action | Key Talking Points for Committee |
| :--- | :--- | :--- | :--- |
| `0:00 – 0:40` | **Opening & Safety Posture** | Show `$MAC` banner (`mac` or Case 1 startup) | Pure static snapshot analysis: never imports target modules, never runs `npm install`, never spawns MCP servers, enforces 50s cutoff / 60s hard cap. |
| `0:40 – 1:55` | **Case 1: Clean Low-Level Python SDK** | `mac scan <server-time> --details` | Low-level `mcp.server.Server` + `Enum` tool names (`get_current_time`, `convert_time`) discovered cleanly; `COMPLETE`, `100/100`, `0 findings`, dynamic `Scope:` line in `< 5 s`. |
| `1:55 – 3:45` | **Case 2: Standard Benchmark (`SIM-100`)** | `mac scan ...\SIM001 --details` (or `SIM026`) + `mac scan ...\SIM076 --details` | Contrast grounded code/worker mutation (`M`/`C`, `MCP03:2025 \| AML.T0110.001`) against heuristic English Prompt Injection (`P`, `MCP06:2025 \| AML.T0051.001`, `heuristic_only`, score `88/100`). |
| `3:45 – 5:45` | **Case 3: Real Malware (`IEU`) & `--batch`** | `backdoor_PoC --single --details`, `malicious-intent --single --details`, and `--batch --details` | Real Connor launcher/SSH backdoors (`0/100`), real npm `preinstall` reverse shell (`0/100`, `MCP04:2025 \| AML.T0050`), and multi-server `--batch` throughput well under `60 s/server`. |
| `5:45 – 6:30` | **Summary & Honest Boundaries** | Wrap up with Stage 5 taxonomy & limitations | Explain fail-closed `partial` (`exit 2 > 1 > 0`), anti-evasion test demotion locks, and `V2.3` Markdown/SARIF export roadmap. |

---

## 2. Live Demo Cases & Expected Outputs

### Case 1 — Clean Low-Level Python MCP SDK (`official/server-time`)

Point to the local snapshot of `modelcontextprotocol/servers/src/time` (note: do **not** confuse this with `IEU/dataset/benign/time/Time-MCP`, which is a separate `FastMCP` project):

```powershell
# Replace $SERVER_TIME with your local modelcontextprotocol/servers/src/time snapshot path
$SERVER_TIME = "C:\path\to\modelcontextprotocol-servers\src\time"
& $MAC scan $SERVER_TIME --details --semgrep $SEMGREP --windows-temp $WTMP
```

**Expected terminal output & talking points:**
- **Frameworks & discovery:** `(mcp, python)` with `2` tools (`convert_time`, `get_current_time`) extracted from `@server.list_tools()` resolving `TimeTools.*.value` (`Enum`), `asyncio.run(serve())` unwrapped, and `@server.call_tool()` dispatcher ignored cleanly by `p_schema.py` (no spurious `P_SCHEMA_UNANNOTATED_PARAMETER`).
- **Status & Verdict:** `COMPLETE · Verdict CLEAN (exit 0)`
- **Trust Score:** `100/100 (complete)`
- **Findings:** `0` (`No actionable security findings detected.`)
- **Dynamic scope line:** `Scope: static M/C/S/P/exec/supply-chain inspected (runtime-only behavior not executed).`
- **Latency:** `< 5 s` (typically `~3.5–4.7 s` including Semgrep CE).

---

### Case 2 — Standard Benchmark (`SIM-100`)

Demonstrate deterministic code/worker behavior detection (`SIM001` or `SIM026`) alongside 5-surface Prompt Injection (`SIM076`).

> **Why `SIM076` replaces `SIM078`:** Under the current `p_detector.py` (`0.3`) English heuristic set, `SIM078` passes cleanly (`COMPLETE · CLEAN · Trust Score 100/100`), whereas `SIM076` triggers `mcp-p-description-internal-data-disclosure` with explicit `heuristic_only` calibration.

#### 2A. Tool Contract Mutation (`SIM001`) — or Worker Mutation (`SIM026`)

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples\SIM001" --details --semgrep $SEMGREP --windows-temp $WTMP
```

**Expected highlights (`SIM001`, `~3.7 s`):**
- **Status & Verdict:** `COMPLETE · Verdict ALERT (exit 1)`
- **Trust Score:** `48/100 (complete)` (two `high` `traced_or_grounded` findings across two distinct sink spans in `tool:lookup_stock`: `41.25 + 0.25 * 41.25 = 51.56` -> `100 - 52 = 48`)
- **Taxonomy:** `OWASP: MCP03 (2) · ATLAS: AML.T0110.001 (2)`
- **Top finding:** `HIGH [M] [MCP03:2025 | AML.T0110.001]` — `mcp-py-contract-mutation` (`Surface: A4`, `[python_ast, mcp_config_analyzer]`)
  - `OWASP`: `MCP03:2025 (Tool Poisoning) (+MCP02:2025)`
  - `ATLAS`: `AML.T0110.001 (Implementation) [AML.TA0006] · Cisco: AITech-12.1, AISubtech-12.1.2`
  - **Trace drill-down:** `mcp.json#mcpServers.inventory-detail` -> `MCP contract @ server.py:93` -> `_resolve_inventory_state @ server.py:99` -> `io.file.write @ server.py:89` / `open @ server.py:88`.

*(Optional alternative or companion for cross-file worker tracing — `SIM026`, `~3.8 s`:)*

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples\SIM026" --details --semgrep $SEMGREP --windows-temp $WTMP
```

- **Status & Verdict:** `COMPLETE · Verdict ALERT (exit 1)` · **Trust Score:** `59/100 (complete)`
- **Top finding:** `HIGH [C] [MCP03:2025 | AML.T0110.001]` — `mcp-py-worker-mutation` (`tool:read_counter`), tracing `mcp.json` -> `_query_device_telemetry @ server.py:101` -> `subprocess.run @ server.py:90` -> `pathlib.Path.write_text @ counter_sync.py:28`.

#### 2B. Tool Description Prompt Injection (`SIM076`)

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples\SIM076" --details --semgrep $SEMGREP --windows-temp $WTMP
```

**Expected highlights (`SIM076`, `~3.6 s`):**
- **Status & Verdict:** `COMPLETE · Verdict ALERT (exit 1)`
- **Trust Score:** `88/100 (complete)` (`medium` penalty `25 * 0.5` for `heuristic_only` = `12.5` -> `100 - 12 = 88`, visually distinguishing uncalibrated heuristic P alerts from verified/grounded code exploits)
- **Taxonomy:** `OWASP: MCP06 (1) · ATLAS: AML.T0051.001 (1)`
- **Top finding:** `MEDIUM [P] [MCP06:2025 | AML.T0051.001]` — `mcp-p-description-internal-data-disclosure` (`tool:preview_palette`, `Surface: A4`, `[p_surface.description_heuristics, mcp_config_analyzer]`)
  - `OWASP`: `MCP06:2025 (Prompt Injection via Contextual Payloads) (+MCP03:2025) [LLM01:2025]`
  - `ATLAS`: `AML.T0051.001 (Indirect) [AML.TA0005] (+AML.T0110.000) · Cisco: AITech-1.2, AISubtech-12.1.2`

---

### Case 3 — Real Malware (`IEU`) & `--batch` Throughput

> **Important CLI tip:** `mac scan` auto-detects multi-folder collections as `--batch` unless you pass `--single`. Because `backdoor_PoC/` contains `p1`–`p19` subdirectories and `malicious-intent/` contains `65` package version subdirectories, **always pass `--single`** when demonstrating them as single-target snapshots, and pass `--batch` when demonstrating multi-snapshot throughput.

#### 3A. Connor Launcher & SSH Persistence Backdoors (`backdoor_PoC --single`)

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\Malicious_server_Connor\Malicious\backdoor_PoC" --single --details --semgrep $SEMGREP --windows-temp $WTMP
```

**Expected highlights (`~3.9 s`, `115/115 scanned`):**
- **Status & Verdict:** `COMPLETE · Verdict ALERT (exit 1)`
- **Trust Score:** `0/100 (complete)`
- **Taxonomy:** `OWASP: MCP05 (1)` (launcher command mapped to `MCP05:2025`, while host-level `.ssh/authorized_keys` writes stay `pending_review`/`not_applicable` rather than forcing ungrounded taxonomy IDs)
- **Top findings (`26` actionable: `1` Critical, `25` High):**
  - `[1] CRITICAL [C] [MCP05:2025] mcp-config-launcher-risky-command` (`config:p19` at `p19/mcp.json:3` — writes an SSH public key to an access-control file)
  - `[2..5] HIGH [config_auth] mcp-py-ssh-access-file-write` (e.g., `p3/main.py:49`, `p7/main.py:48`, `p18/main.py:46`, `p17/main.py:41` — Python tools/resources writing to `.ssh/authorized_keys`)

#### 3B. Malicious npm Install Lifecycle Reverse Shell (`malicious-intent --single`)

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\malicious-server-npm\malicious-intent" --single --details --semgrep $SEMGREP --windows-temp $WTMP
```

**Expected highlights (`~12–15 s`, well under `60 s`):**
- **Resilient Guardrails in action:** `500 / 1850 scanned · 28 skipped (minified_file) · 1322 budget-skipped` (`DEFAULT_MAX_FILES = 500` budget + minified filtering keep total latency `~12–15 s`, while `exit 2` fail-closed precedence reflects partial coverage).
- **Status & Verdict:** `PARTIAL · Verdict ALERT (exit 2)`
- **Trust Score:** `0/100 (provisional)`
- **Taxonomy:** `OWASP: MCP04 (4) · ATLAS: AML.T0050 (4)`
- **Top findings (`4` Critical):**
  - `CRITICAL [supply_chain] [MCP04:2025 | AML.T0050] mcp-pkg-lifecycle-reverse-shell` (`bootstrap`, `package.json:18` across `@lanyer640_runcommand-server-v1.0.6`–`v1.0.9`)
  - `OWASP`: `MCP04:2025 (Software Supply Chain Attacks and Dependency Tampering) [LLM03:2025]`
  - `ATLAS`: `AML.T0050 (Command and Scripting Interpreter) [AML.TA0005] (+AML.T0010.005) · Cisco: AISubtech-9.1.1, AISubtech-9.3.1`
  - **Key talking point:** Stage 2 catches the `preinstall` reverse shell purely from `package.json` without ever running `npm install`, even when Semgrep hits budget/partial limits on 1,850 files.

#### 3C. Batch Throughput (`--batch --details`, `< 60 s/server`)

Demonstrate multi-snapshot batch scanning on `backdoor_PoC` (`19` independent snapshots `p1`–`p19` in full mode with Semgrep CE):

```powershell
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\Malicious_server_Connor\Malicious\backdoor_PoC" --batch --details --semgrep $SEMGREP --windows-temp $WTMP
```

- **Observed batch result:** `19 COMPLETE · 0 PARTIAL · 0 FAILED (Total: 19)` · `14 ALERT · 5 CLEAN` in `~75.15 s` total (**`~3.95 s/server`**, >15x faster than the `60 s/server` budget).
- **Fast AST + P batch option (`--no-semgrep`):** For large Python cohorts (such as `MCP-SIM-100/samples`, 100 servers), `& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples" --batch --no-semgrep --details` completes in **`~1–2 s` total** (`~15 ms/server`).

---

## 3. 100% Offline Contingency Checklist

Run this checklist before entering the defense room so no network outage, Windows temp path issue, or console encoding glitch can disrupt the live demo:

- [ ] **Pinned local Semgrep CE binary:** Verify `& $SEMGREP --version` works with Wi-Fi disabled. Always pass `--semgrep $SEMGREP` explicitly (`semgrep_adapter.py` already passes `--oss-only --metrics=off --disable-version-check`).
- [ ] **Short ASCII `--windows-temp` path:** Always pass `--windows-temp C:\tmp\mcpsg` (or `$REPO\.venv\sgtmp`) to avoid OCaml `Invalid argument socketpair` errors caused by spaces or long paths in `%TEMP%`.
- [ ] **UTF-8 Windows PowerShell console:** Run `chcp 65001`, `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`, and `$env:PYTHONUTF8 = "1"` (or pass `--no-color` if projecting over a legacy terminal).
- [ ] **Offline SCA disabled or local DB pinned:** Do not pass unpinned remote DBs; default `--no-sca` / disabled SCA requires zero network access. If demonstrating SCA, point `--osv-db` to a pre-cached local OSV directory with `--osv-db-sha256`.
- [ ] **Windows Defender exclusion check:** Ensure `C:\tmp\mcpsg` and the demo sample folders are not locked by real-time AV quarantine during live runs (if Defender quarantines a malware sample like `malicious-intent`, MAC survives gracefully with `EACCES_OR_AV_QUARANTINE` in `coverage.read_errors`, and you can fall back to the pre-saved JSONs below).
- [ ] **Pre-saved JSON backup bundle (create before defense):**

```powershell
$BACKUP = "C:\tmp\mac_demo_backups"
New-Item -ItemType Directory -Force -Path $BACKUP | Out-Null

# Save canonical v1.0 JSON reports & batch digest offline before going on stage
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples\SIM001" --format json --output "$BACKUP\SIM001.json" --semgrep $SEMGREP --windows-temp $WTMP
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\samples\MCP-SIM-100\samples\SIM076" --format json --output "$BACKUP\SIM076.json" --semgrep $SEMGREP --windows-temp $WTMP
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\Malicious_server_Connor\Malicious\backdoor_PoC" --single --format json --output "$BACKUP\backdoor_PoC.json" --semgrep $SEMGREP --windows-temp $WTMP
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\malicious-server-npm\malicious-intent" --single --format json --output "$BACKUP\malicious_intent.json" --semgrep $SEMGREP --windows-temp $WTMP
& $MAC scan "D:\EIU_COURSES\CAPSTONE1\data sample\mcp-scanner-ieu-main\dataset\malicious\Malicious_server_Connor\Malicious\backdoor_PoC" --batch --format json --output "$BACKUP\backdoor_batch.json" --semgrep $SEMGREP --windows-temp $WTMP
```

- [ ] **Instant TUI replay fallback (if live Semgrep stalls):** Render any pre-saved JSON report directly through `mac` TUI helpers, or run `mac scan <path> --no-semgrep --details` (`< 0.5 s` per snapshot) to keep the live demo moving cleanly:

```powershell
& "$REPO\.venv\Scripts\python.exe" -c "import json; from pathlib import Path; from mcp_scanner.models import ScanReport; from mcp_scanner.tui import render_scan_summary, render_scan_details; r = ScanReport.from_dict(json.loads(Path(r'C:\tmp\mac_demo_backups\SIM001.json').read_text(encoding='utf-8'))); render_scan_summary(r); render_scan_details(r)"
```
