# MAC (`mcp-scanner`) Developer & Operations Handoff

## Integrated v1.0 Pipeline

`mcp-scanner` (CLI alias `mac` for interactive TUI and batch workflows) performs purely offline static analysis without importing target modules, starting servers, or installing target dependencies:

- **Unified CLI & TUI (`scan`, `mac`):** Single-snapshot and `--batch` repository scanning with bounded file count (`500`), file size (`1 MiB`), and monotonic cutoff/timeout budgets (`--cutoff` 50s / `--timeout` 60s), skipping symlinks/junctions and capturing IO/AV read errors cleanly in `coverage.read_errors`. `mac` renders taxonomy tags, dynamic scope lines, and optional `rich` styling via `.[tui]`.
- **Python AST Engine (`M`, `C`, `S`, `dynamic_code_execution`, `config_auth`):** Discovers FastMCP and low-level `mcp.server.Server` (`@server.list_*`, `@server.call_tool`/`read_resource`/`get_prompt`, `Enum` capability names, class wrappers, `asyncio.run`/`anyio.run`/`trio.run`); traces cross-file calls, bounded fixed-point recursive summaries, `prefix_items` variable-length `*cmd` joins, worker scripts, and obfuscated/decoded dynamic execution sinks while marking `dynamic_dispatch`, `external_lib`, and `budget_exceeded` boundaries honestly.
- **1-Pass Semgrep CE Engine & Anti-Evasion Demotion (Python & JS/TS):** Stages inventory-approved files once with a clean `.semgrepignore` into Semgrep OSS (`rules/mcp-code.yaml`, `rules/mcp-js-ts.yaml`) using framework guards and UTF-8 staging. Unreferenced pattern-only JS/TS sink matches in `tests/`/`spec/`/`e2e/` are contextually demoted in Stage 5 (`low`, `heuristic_only`, `not_required`) only when locked against `package.json` install hooks, `mcp.json` launcher targets/dynamic vars, package entrypoints, and runtime relative imports.
- **Package Manifests, Launcher Config & Optional Offline SCA:** Inspects `package.json` lifecycle scripts, `binding.gyp` expansions, remote/floating dependencies, and `mcp.json`/`claude_desktop_config.json`/selective `.vscode/mcp.json`/`.claude/settings*.json` launchers (`mcp_config_analyzer.py`); optionally checks pinned dependencies (`package-lock.json`, `npm-shrinkwrap.json`, `requirements*.txt`, `poetry.lock`, `uv.lock`) strictly offline against local OSV JSON advisories or `osv-scanner` (`--osv-db`, `--osv-db-sha256`, `--osv-scanner`). The frozen `v1.0.0-rc1` benchmark baseline (`D4.1`) runs with `--no-sca`.
- **5-Surface P Detector & Passive Snapshot Diff:** Analyzes English MCP text across 7 surface keys (`p_tool_description`, `p_input_schema_description`, `p_resource_metadata`, `p_resource_body`, `p_prompt_metadata`, `p_prompt_message`, `p_tool_result`) plus `p_offline_relations`, including low-level `list_*` metadata (`p_lowlevel.py`), MCP03 control-character/concealed-field checks, and optional JS/TS Tree-sitter extraction (`p_js.py` via `.[js]`). Suppresses `SyntaxWarning` cleanly across all `ast.parse` calls. Mutually exclusive profile controls (`static-default`, `--strict-p`, `--no-p-detector`) and hash-only comparisons (`snapshot-p`, `diff-p-snapshots`) remain intact.
- **Stage 5 Taxonomy Mapping, Trust Score & Reporting (`taxonomy_mapper.py`, `markdown_exporter.py`):** Applies deterministic predicate mapping across all 98 built-in rules after deduplication and provenance attachment to **OWASP MCP Top 10:2025** (`MCP01:2025`–`MCP10:2025`) + **OWASP LLM Top 10:2025** (`LLM01:2025`, `LLM03:2025`), **MITRE ATLAS `v2026.10`** (`mapped` / `pending_review` / `not_applicable` with verified `tactic_ids`), and the **Cisco AI Security Framework** crosswalk (`AITech-*` / `AISubtech-*`), followed by deduplicated baseline Trust Score `0–100`, Executive Summary Top 5, Review Queue routing, and standalone Markdown reporting (`--format markdown` CLI + `[M] Save Markdown` TUI via `export_report_markdown`). *(Note: SARIF 2.1.0 export remains deferred post-RC.)*

## Frozen v1.0 Contract

- **Schema & Models:** [schema-v1.0.json](schema-v1.0.json) and `src/mcp_scanner/models.py` (`contract_version = "1.0"`, `policy_version = "trust-policy-v1.0"`, `owasp_profile = "OWASP-MCP-Top-10-2025-beta"`, `atlas_profile = "MITRE-ATLAS-v2026.10"`, `ScannerIdentity.version = __version__` = `"1.0.0-rc1"`). Optional Stage 5 ATLAS fields (`scanner.atlas_profile`, `executive_summary.atlas_counts`, `findings[].mitre_atlas_mapping`) remain backward-compatible with earlier v1.0 artifacts. See [data-contract-v1.0.md](data-contract-v1.0.md) and [taxonomy-mapping.md](taxonomy-mapping.md).
- **Exit Code Precedence (`2 > 1 > 0`):**
  - `2`: `scan_status` is `partial`, `failed`, or `unsupported` (takes precedence even when findings fail policy).
  - `1`: `scan_status == "complete"` and `policy_status == "fail"`.
  - `0`: `scan_status == "complete"` and `policy_status` is `pass` or `not_evaluated`.

## Clean Install & Verification

```sh
# Core scanner & dev test dependencies (Python >= 3.10; keeps core free of mandatory rich)
python -m pip install .
python -m pip install -e ".[dev]"

# Optional Rich TUI styling (Python >= 3.10)
python -m pip install ".[tui]"

# Optional JS/TS P-surface tree-sitter parser extra (Python >= 3.11) and combined JS + TUI install
python -m pip install ".[js]"
python -m pip install ".[js,tui]"

# Full test suite (set MCP_SCANNER_TEST_SEMGREP to include real Semgrep CE tests)
python -m pytest
```

On Windows, if Semgrep CE hits `socketpair` errors in default temp paths, pass `--windows-temp PATH` (short local ASCII path without spaces) or set `MCP_SCANNER_TEST_WINDOWS_TEMP` during test runs.

## Architecture & Capstone Defense Docs

- [Architecture & Static Analysis Engine](capstone_defense/architecture-and-engine.md) — 5-stage Mermaid flowchart, module-by-module design matching `scanner.py`, 98-rule gap traceability table, anti-FP verification summary, `--no-sca` baseline notes, and limitations/threats to validity.
- [Capstone Defense Live Demo Runbook](capstone_defense/defense-demo-runbook.md) — 5–7 minute `mac` TUI script covering clean low-level Python SDK (`official/server-time`), `SIM-100` (`SIM001`/`SIM026` + `SIM076`), `IEU` real malware + `--batch`, and a 100% offline Windows contingency checklist.

## Legacy v0.1 Compatibility

The legacy `v0.1` subcommands (`inventory`, `discover`, and `scan-code`) remain intact and preserve their original schemas and exit-code behavior. See [data-contract-v0.1.md](data-contract-v0.1.md) and [code-rule-evaluation.md](code-rule-evaluation.md).
