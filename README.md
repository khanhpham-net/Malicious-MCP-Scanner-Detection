# MAC — Maintain an Auspicious Cloud

MAC is a static security scanner for local Model Context Protocol (MCP) server
snapshots. It accepts a source file, a repository directory, or a collection of
snapshots. It analyzes approved source and dependency files without starting
the server, installing target dependencies, or running target scripts.

## Quick start

Core installation supports Python 3.10 or later. Install MAC from this checkout:

```sh
# Core scanner (Python >= 3.10)
python -m pip install .

# Development & test suite (Python >= 3.10)
python -m pip install -e ".[dev]"

# Optional JS/TS P-surface parser (Python >= 3.11; pins tree-sitter==0.27.0,
# tree-sitter-javascript==0.25.0, tree-sitter-typescript==0.23.2)
python -m pip install ".[js]"

# Optional Rich styling for the interactive `mac` TUI (core remains lightweight without rich)
python -m pip install ".[tui]"

# Combined JS/TS P parser + styled `mac` TUI (Python >= 3.11)
python -m pip install ".[js,tui]"
```

Install Semgrep CE separately for full scans. MAC was verified with Semgrep CE
1.183.0. Put `semgrep` on PATH or pass `--semgrep PATH`. With `.[tui]`
installed, `mac` renders the purple banner and color-coded terminal UI (falling
back cleanly to plain text when `rich` is not installed):

```sh
mac
```

Running `mac` in a terminal opens the English interactive menu. It shows scan
progress and findings, supports fast and full batch scans, and lets you export
JSON when needed. For direct use:

```sh
mac scan ./snapshot --details
mac scan ./snapshot --no-semgrep
mac scan ./collection --batch --details
mac scan ./collection --single
```

`mac ./snapshot` is shorthand for `mac scan ./snapshot`. `mac scan` defaults to
the current directory if no target is supplied. It detects batch collections
automatically. `--single` scans the target as one snapshot. `mcp-scanner scan`
requires a target and defaults to a single snapshot unless you pass `--batch`.
Use `--no-color` for plain terminal output.

## What MAC checks

- **Source inventory** enforces file-size, file-count, and time budgets, skips
  symlinks and junctions, and records unreadable files and coverage limits.
- **Python AST analysis** discovers FastMCP and low-level `mcp.server.Server`
  tools, resources, and prompts. It follows first-party calls and bounded
  recursive summaries to report unexpected mutation, command execution,
  sensitive-data flow, dynamic code execution or obfuscation, OAuth/API token
  passthrough (`MCP07:2025`), audit/telemetry logging suppression
  (`MCP08:2025`), and shared mutable global context across multi-session HTTP
  MCP servers (`MCP10:2025`). It can trace subprocess effects into local Python
  workers. Unresolved first-party dispatch can make the scan partial.
- **Semgrep CE** applies 17 bundled rules across
  [Python](rules/mcp-code.yaml) (5 rules) and
  [JavaScript/TypeScript](rules/mcp-js-ts.yaml) (12 rules) in one pass over
  staged source, covering SQL injection, path traversal, shell/command
  execution, obfuscated/dynamic execution, secret/env exfiltration, sensitive
  log output, token passthrough, insecure wildcard network/CORS binds, and
  disabled TLS/JWT verification, with evasion-locked test-path demotion for
  unreferenced pattern-only Python and JS/TS test sinks (blocking demotion when
  test files are runtime-imported by production Python or JS/TS code). Fast
  mode (`--no-semgrep`) keeps the Python AST, P, launcher config, and manifest
  checks.
- **Package manifests & launcher configurations** inspect `package.json`,
  `mcp.json`, `claude_desktop_config.json`, selective `.vscode/mcp.json`
  (JSONC-aware), and `.claude/settings.json` / `.claude/settings.local.json`
  for risky npm lifecycle scripts, `binding.gyp` expansions, remote or
  floating `package.json` dependencies (`latest`, `*`, `next`, `canary`, `dev`,
  `main`, `master`), risky launcher commands, hardcoded credentials, poisoned
  approval/API-override settings, unpinned `npx`/`bunx`/`uvx` runners, and
  plaintext non-loopback `http://` remote MCP URLs. Optional offline software
  composition analysis (SCA) checks pinned dependencies against a local advisory
  snapshot.
- **Stage 5 taxonomy mapping & Trust Score** deterministically maps deduplicated
  findings across 98 built-in rules (80 baseline rules + 17 new static OWASP
  rules + `mcp-p-hidden-text-obfuscation`) to **OWASP MCP Top 10:2025**,
  **OWASP LLM Top 10:2025**, **MITRE ATLAS `v2026.10`**, and the **Cisco AI
  Security Framework** crosswalk per the
  [taxonomy specification](docs/taxonomy-mapping.md), alongside a 0–100
  review-priority Trust Score and Executive Summary Top 5.

### OWASP Top 10 for MCP (2025) static rules

The latest update adds 17 static security rules covering all ten `OWASP Top 10 for MCP` categories (`MCP01:2025`–`MCP10:2025`):

| # | Rule ID | Engine | OWASP MCP Top 10 |
| ---: | --- | --- | --- |
| 1 | `mcp-config-hardcoded-secret` | `mcp_config_analyzer` | `MCP01:2025` |
| 2 | `mcp-config-poisoned-settings` | `mcp_config_analyzer` | `MCP01:2025` (+ `MCP02:2025`) |
| 3 | `mcp-config-unpinned-runner` | `mcp_config_analyzer` | `MCP04:2025` |
| 4 | `mcp-config-insecure-remote-url` | `mcp_config_analyzer` | `MCP09:2025` (+ `MCP07:2025`) |
| 5 | `mcp-pkg-floating-version` | `package_json_analyzer` | `MCP04:2025` |
| 6 | `mcp-py-sql-injection` | `semgrep_ce` (`rules/mcp-code.yaml`) | `MCP05:2025` |
| 7 | `mcp-py-insecure-network-bind` | `semgrep_ce` (`rules/mcp-code.yaml`) | `MCP07:2025` (+ `MCP04:2025`) |
| 8 | `mcp-py-auth-verify-disabled` | `semgrep_ce` (`rules/mcp-code.yaml`) | `MCP07:2025` |
| 9 | `mcp-js-sql-injection` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP05:2025` |
| 10 | `mcp-js-path-traversal` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP05:2025` (+ `MCP02:2025`) |
| 11 | `mcp-js-insecure-network-bind` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP07:2025` (+ `MCP04:2025`) |
| 12 | `mcp-js-auth-verify-disabled` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP07:2025` |
| 13 | `mcp-js-sensitive-log-output` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP01:2025` (+ `MCP08:2025`) |
| 14 | `mcp-js-token-passthrough` | `semgrep_ce` (`rules/mcp-js-ts.yaml`) | `MCP07:2025` |
| 15 | `mcp-py-token-passthrough` | `python_ast` | `MCP07:2025` |
| 16 | `mcp-py-audit-logging-disabled` | `python_ast` | `MCP08:2025` |
| 17 | `mcp-py-shared-global-context` | `python_ast` | `MCP10:2025` |

Coverage is static. Runtime tool metadata changes, remote content, and behavior
outside the inspected code require separate evaluation. A coverage gap can
produce a `partial` report even when MAC has actionable findings.

## Reports and automation

`mac scan` displays text by default and only saves a file when requested.
`mcp-scanner scan` emits JSON by default. Use `--output` to save the report to a
file and `--format text`, `--format json`, or `--format markdown` to select
terminal or file output (`--format markdown` applies to single-snapshot scans;
interactive `mac` also offers `[M] Save Markdown`).

```sh
mac scan ./snapshot --details --output report.json
mac scan ./snapshot --format markdown --output report.md
mcp-scanner scan ./snapshot --output report.json
mcp-scanner scan ./snapshot --format markdown --output report.md
mcp-scanner scan ./collection --batch --output batch.json
```

Single-snapshot JSON follows the [v1.0 report schema](docs/schema-v1.0.json)
and includes coverage, redacted evidence, finding traces, OWASP/MITRE ATLAS/Cisco
mappings (`owasp_mapping`, optional `mitre_atlas_mapping`, `atlas_profile`,
`atlas_counts`), a trust score, and review status. See the
[report contract](docs/data-contract-v1.0.md),
[taxonomy mapping specification](docs/taxonomy-mapping.md),
[example reports](examples/schema-v1.0),
[architecture & engine guide](docs/capstone_defense/architecture-and-engine.md),
and [Capstone defense demo runbook](docs/capstone_defense/defense-demo-runbook.md).
Batch JSON contains a summary and per-snapshot verdicts, finding counts,
categories, and rule IDs.

| Exit code | Meaning for unified scan |
| --- | --- |
| 0 | Scan completed without a policy failure. |
| 1 | Scan completed with actionable findings that failed policy. |
| 2 | Scan was partial, failed, or unsupported. This takes precedence over a policy failure. |

## Offline dependency advisories

SCA is opt-in through `--osv-db PATH` or `MCP_SCANNER_OSV_DB`. It reports
`unmeasured` when disabled. Pass `--no-sca` to disable an environment-provided
configuration; the frozen `v1.0.0-rc1` benchmark baseline (`D4.1`) runs with
`--no-sca`.

```sh
mac scan ./snapshot --osv-db ./osv-json
mac scan ./snapshot --osv-db ./osv-cache --osv-scanner /path/to/osv-scanner
```

Without a binary, MAC reads a directory of local OSV advisory JSON files. It
checks supported pinned npm and Python dependencies from files such as
`package-lock.json`, `npm-shrinkwrap.json`, `requirements*.txt`,
`poetry.lock`, and `uv.lock`. The optional binary mode was verified with OSV
Scanner 2.5.1 and uses an offline cache such as
`osv-cache/osv-scalibr/PyPI/all.zip`. Use `--osv-db-sha256` to verify an
expected database digest. Unresolved dependencies or missing coverage make
SCA partial. Database or engine errors can make it fail.

## Legacy commands

Inventory and discover static MCP configurations with the existing commands:

```sh
mcp-scanner inventory --config /path/to/mcp.json --output inventory.json
mcp-scanner discover --input inventory.json --output discovery.json
```

Inventory omits environment-variable values. The standalone Semgrep
`scan-code` command still emits a [v0.1 finding artifact](docs/data-contract-v0.1.md)
with its own exit codes (0 complete, 1 partial, 2 failed). See
[code rule scope and evaluation](docs/code-rule-evaluation.md).

## Tests and Windows notes

```sh
python -m pip install -e ".[dev]"
python -m pytest
```

Set `MCP_SCANNER_TEST_SEMGREP` to the Semgrep executable path to include the
real-engine tests. On Windows, if Semgrep reports `Invalid argument socketpair`,
pass `--windows-temp PATH` with a short local ASCII path without spaces, or
set `MCP_SCANNER_TEST_WINDOWS_TEMP` for the tests. Files blocked by antivirus
can leave a scan partial.

## Python P detector

P runs by default in single and batch scans. `--no-p-detector` and `--strict-p`
are mutually exclusive options, and both are independent of `--no-sca` and
`--no-semgrep`:

- `static-default` (default): enables P across all 7 coverage keys
  (`p_tool_description`, `p_input_schema_description`, `p_resource_metadata`,
  `p_resource_body`, `p_prompt_metadata`, `p_prompt_message`, `p_tool_result`)
  and `p_offline_relations`. Overall `scan_status` drops to `partial` only on
  P budget/analysis errors or incomplete static metadata surfaces, while
  `p_tool_result` runtime limits, missing optional `.[js]` parsers, and JS
  relation limits are still reported honestly in `coverage.surfaces`,
  `scanner.engines`, `diagnostics`, and `analysis_boundaries`.
- `static-p-strict` (`--strict-p`): requires complete coverage across all P
  surfaces (including `p_tool_result`) and `p_offline_relations`; any
  incomplete P surface or relation lowers `scan_status` to `partial`
  (`exit_code = 2`).
- `--no-p-detector`: disables P analysis for explicitly scoped ablations.

P examines tool descriptions, parameter schema descriptions, resource
metadata/content, prompt metadata/messages, and tool results. English rules
cover explicit instruction overrides, concealed actions, requests to disclose
earlier conversation or internal records, redirection of unrelated future
answers, and concealed substitutions. Findings are heuristic review signals;
their confidence is not statistically calibrated.

The tool/resource return extractor follows bounded first-party functions and
simple instance methods across inventory-approved Python files. Supported
expressions include finite collections/comprehensions, common numeric and string
operations, simple data-only Pydantic models, literal input alternatives, and
read-only JSON/text access through the approved UTF-8 inventory. It follows
if/else paths, bounded for/while loops, break/continue, container updates and
supported async calls. Calls stop at recursion/depth 12; exploration is bounded
to 32 alternatives/paths, 64 loop items, and the shared complexity/deadline budget.

P distinguishes modeled numeric/Boolean results from unobserved text. This uses
the declared, validated FastMCP input contract. Custom validators/serializers,
shadowed framework modules, unknown external calls and other unsupported behavior
retain gaps. Return annotations alone never establish that an output is numeric.
File presence/type checks are grounded only in the immutable approved snapshot;
runtime replacement or modification of those files is not observed.

An unresolved condition is not automatically a coverage gap if all feasible
return branches can be inspected. Their text is marked as statically possible.
Unsupported branches, unbounded effects, runtime-dependent text, external
worker/API output, and exceeded budgets keep coverage partial. A P finding can
coexist with scan_status=partial and exit_code=2.

P_OUTPUT_COVERAGE_SUMMARY diagnostics provide per-component status, observed text
field paths, proven non-text fields, and unresolved field locations/reasons.
A single unresolved component still makes the aggregate surface partial; the
component summaries show which other tools were fully inspected.

Schema extraction follows supported import re-exports, reads explicit model
descriptions, and reports custom model-schema hooks/configuration as unmeasured.
Non-English detection remains out of scope, while optional JS/TS P extraction is
enabled by installing the `.[js]` extra on Python 3.11+ (without `.[js]`, JS/TS
P surfaces are reported as `unmeasured`). Text spans locate original
expressions/artifacts, not exact normalized character offsets.
The English instruction rules are review heuristics with uncalibrated confidence;
complete coverage within this bounded profile is not a benign verdict.

Regression checks are in tests/test_p_coverage.py and tests/test_p_output_flow.py,
alongside the other tests/test_p_*.py extraction and integration checks.


## P development, JS/TS metadata and passive comparison

The optional `.[js]` extra adds bounded JS/TS MCP metadata extraction to the
English P pipeline. `snapshot-p` and `diff-p-snapshots` provide hash-only static
metadata artifacts with explicit scope and reviewed baselines. See the
[P development and handoff guide](docs/p-detector-development.md) for supported
profiles, limits, audit commands and the pending independent evaluation.
