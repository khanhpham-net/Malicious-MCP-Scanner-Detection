# MAC (`mcp-scanner`) Architecture & Static Analysis Engine

MAC (**Maintain an Auspicious Cloud**) is a strictly offline static security scanner for local Model Context Protocol (MCP) server snapshots. It analyzes approved source files, package manifests, lockfiles, and launcher configurations **without** importing target Python or JavaScript/TypeScript modules, starting target servers, installing dependencies, or making network requests.

> The active **`v1.0.1-rc1`** release candidate has **106 built-in rules** and uses report contract `1.0`, `OWASP-MCP-Top-10-2025-beta`, and `MITRE-ATLAS-v2026.10`. The verification table records the frozen `v1.0.0-rc1` release baseline, including `--no-sca` for `D4.1`. SARIF 2.1.0 export remains deferred post-RC.

---

## 1. End-to-End 5-Stage Pipeline Architecture

The unified scan orchestrator in [`src/mcp_scanner/scanner.py`](../../src/mcp_scanner/scanner.py) (`run_scan()`) executes a deterministic pipeline bounded by a **50.0 s analysis cutoff** inside a **60.0 s hard timeout cap** per server snapshot.

```mermaid
flowchart TD
    IN["Local Snapshot Input (Repo Directory, Source File, Config JSON, or Batch Collection)"] --> S1_INV

    subgraph STAGE1["Stage 1: Resilient Inventory & Guardrails"]
        S1_INV["collect_source_inventory (src/mcp_scanner/source_inventory.py)"]
        S1_GUARD["Safety & Budget Guards (No Symlinks/Junctions, Max 500 Files, Max 1 MiB/File, 50s Cutoff / 60s Cap, AV Read Errors)"]
        S1_INV --> S1_GUARD
    end

    S1_GUARD --> S2_MAN
    S1_GUARD --> S3_AST
    S1_GUARD --> S3_JSP
    S1_GUARD --> S4_SG

    subgraph STAGE2["Stage 2: Manifests, Launcher Config, Skill Markdown & Offline OSV SCA"]
        S2_MAN["Static Supply-Chain & Config Inputs"]
        S2_PKG["package_json_analyzer.py (npm Lifecycle Hooks, binding.gyp, Remote/Floating Deps, Entrypoints)"]
        S2_CFG["mcp_config_analyzer.py (mcp.json / claude_desktop_config.json / .vscode/mcp.json / .claude/settings*.json)"]
        S2_SKILL["skill_md_analyzer.py (3 SKILL.md rules in the default profile)"]
        S2_SCA["sca_adapter.py (Opt-in Offline OSV JSON / osv-scanner v2.5.1; D4.1 baseline: --no-sca)"]
        S2_MAN --> S2_PKG
        S2_MAN --> S2_CFG
        S2_MAN --> S2_SKILL
        S2_MAN --> S2_SCA
    end

    subgraph STAGE3["Stage 3: Python AST, 7 P Surfaces & Offline Relations"]
        S3_AST["python_ast Engine (index.py, engine.py, flow.py, rules.py, summaries.py; 17 Rules)"]
        S3_LL["Low-Level & FastMCP Discovery (Server, list_*, call_tool, Enum Names, prefix_items)"]
        S3_P["English P & MCP03 Extractors (p_detector.py: 49 Patterns + 1 Hidden-Text Rule)"]
        S3_JSP["Optional JS/TS Tree-sitter P (p_js.py via js Extra, ESM McpServer & Zod)"]
        S3_REL["Offline P Relations (p_directives.py, p_behavior.py, p_relations.py, 1 Chain Rule)"]
        S3_AST --> S3_LL
        S3_LL --> S3_P
        S3_P --> S3_REL
        S3_JSP --> S3_REL
        S3_AST --> S3_REL
    end

    subgraph STAGE4["Stage 4: 1-Pass Semgrep CE & Test-Path Guard"]
        S4_SG["semgrep_adapter.py (Private Staging Copy, Clean .semgrepignore, Windows Socket Temp)"]
        S4_RULES["Bundled Rules: rules/mcp-code.yaml (5 Python) & rules/mcp-js-ts.yaml (13 JS/TS)"]
        S4_GUARD["Framework Guard (Flask-on-FastMCP Suppression) & Test-Path Classification"]
        S4_SG --> S4_RULES
        S4_RULES --> S4_GUARD
    end

    S2_PKG --> S5_DEDUP
    S2_CFG --> S5_DEDUP
    S2_SKILL --> S5_DEDUP
    S2_SCA --> S5_DEDUP
    S3_AST --> S5_DEDUP
    S3_REL --> S5_DEDUP
    S4_GUARD --> S5_DEDUP

    subgraph STAGE5["Stage 5: Dedup, Provenance, Taxonomy, Scoring & Outputs"]
        S5_DEDUP["deduplicate_findings (root_cause_group_id + Unambiguous AST/Semgrep Span Merge)"]
        S5_PROV["Attach Install-Hook & Launcher Provenance (_attach_install_script_provenance, _attach_launcher_provenance)"]
        S5_DEMOTE["Anti-Evasion Test-Path Demotion (_demote_unreferenced_test_sink_findings + Python/JS Runtime-Import Locks)"]
        S5_TAX["apply_taxonomy_mappings (106 Rules -> OWASP MCP01-10/LLM :2025 + MITRE ATLAS v2026.10 + Cisco Crosswalk)"]
        S5_SCORE["Trust Score 0-100, Executive Summary Top 5 & Review Queue"]
        S5_OUT["ScanReport v1.0 JSON (Exit 2/1/0), Markdown Exporter (--format markdown) & mac TUI"]
        S5_DEDUP --> S5_PROV
        S5_PROV --> S5_DEMOTE
        S5_DEMOTE --> S5_TAX
        S5_TAX --> S5_SCORE
        S5_SCORE --> S5_OUT
    end
```

---

## 2. Detailed Stage-by-Stage Architecture (`scanner.py`)

### Stage 1: Resilient Inventory & Guardrails
- **Implementation:** `collect_source_inventory()` in [`src/mcp_scanner/source_inventory.py`](../../src/mcp_scanner/source_inventory.py), invoked at Stage 1 of [`run_scan()`](../../src/mcp_scanner/scanner.py#L781-L847).
- **Path & Link Containment:** Performs a manual iterative directory walk (`followlinks=False`) checking `_is_link_or_junction()` and `_is_inside_root()`. POSIX/Windows symlinks and NTFS junctions are never traversed and are recorded in `coverage.skipped_files` as `symlink_escape` or `symlink_not_followed` (treated as real coverage gaps by `_uncovered_skipped_reasons()`).
- **Noise, Binary & Minified Filtering:** Ignores VCS/dependency/cache directories (`IGNORED_DIRS`), except selective inspection of `dist`/`build`/`out` via `_included_npm_build_dirs()` when a sibling `package.json` references runtime entrypoints (`main`, `module`, `browser`, `bin`, `exports`) inside build directories or when no `src/` or root JS/TS source exists. Skips `BINARY_EXTENSIONS`, null-byte binary files, oversized files (`> 1_048_576` bytes), and minified files (`avg_line_len > 300` at `>= 1000` bytes).
- **Deterministic Budget & Windows AV Resilience:** Sorts discovered candidates with reachability priority (`_priority_key()`: tier 0 entrypoints and MCP config JSONs, tier 1 Python/JS/TS code, tier 2 JSON/text, tier 3 other) before enforcing `DEFAULT_MAX_FILES = 500` and the monotonic `deadline`. Permission and Antivirus quarantine failures (`PermissionError`, WinErrors `5/32/225/226`, MSVC `errno 22`) are classified via `_classify_os_error()` as `EACCES_OR_AV_QUARANTINE` in `coverage.read_errors` rather than crashing the scan. Computes canonical `snapshot_sha256`.

### Stage 2: Package Manifests, Launcher Config, Skill Markdown & Offline OSV SCA
*In `run_scan()`, the manifest, launcher configuration, and Skill Markdown analyzers follow inventory. The offline OSV SCA pass runs at Stage 4b before report assembly.*
- **Package Manifests & `binding.gyp` (`src/mcp_scanner/package_json_analyzer.py`):**
  - Identifies JS/TS MCP frameworks (`@modelcontextprotocol/sdk`, `fastmcp`, `mcp-framework`, `@modelcontextprotocol/server-everything`).
  - Flags unverified remote/VCS specifiers (`git+`, `github:`, `http(s)://`) in `dependencies`/`optionalDependencies` (`mcp-pkg-remote-dependency-spec`, `MCP04:2025`, `LLM03:2025`).
  - Checks npm lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepublishOnly`, `prepack`, `postpack`) and `binding.gyp` `<!(...)` / `<!@(...)` command expansions against 5 verified rules: `mcp-pkg-lifecycle-download-exec`, `mcp-pkg-lifecycle-reverse-shell`, `mcp-pkg-lifecycle-obfuscated-exec`, `mcp-pkg-lifecycle-env-exfil`, and `mcp-pkg-lifecycle-inline-dynamic-exec`.
  - Traces delegated local scripts up to depth 3 across `npm`/`pnpm`/`yarn`/`bun`/`deno`/`npx`/`bunx`/`node`/`python`/`sh`, extracts declared `entrypoint_paths` (`main`, `module`, `bin`, `scripts.start`), and records file-level `install_script_provenance` (never echoing raw script literals into reports). Missing or uninspected hook targets fail closed to `partial`.
- **MCP Launcher Configuration (`src/mcp_scanner/mcp_config_analyzer.py`):**
  - Inspects `mcp.json`, `mcp<N>.json`, `*.mcp.json`, `*-mcp.json`, `*_mcp.json`, and `claude_desktop_config.json` under `mcpServers` / `servers`.
  - Evaluates declared `command` + `args` using `fixed_process_effect` and inline shell/interpreter rules (`mcp-config-launcher-risky-command` -> `MCP05:2025`, `mcp-config-launcher-sensitive-transfer` -> `MCP01:2025`), extracts local script targets (including `--require`/`--import`/`-m`), tracks dynamic targets (`has_unresolved_launcher_target`), and emits `launcher_target_provenance`.
- **Offline OSV SCA (`src/mcp_scanner/sca_adapter.py`):**
  - Opt-in strictly offline (`--osv-db PATH` or `MCP_SCANNER_OSV_DB`, optional `--osv-db-sha256` integrity pin, optional `--osv-scanner` binary verified at v2.5.1, or direct local OSV JSON lookup with strict PEP 440 and SemVer 2.0.0 range evaluation).
  - Extracts pinned dependencies from `package-lock.json`, `npm-shrinkwrap.json`, `poetry.lock`, `uv.lock`, and pinned `requirements*.txt` / `pyproject.toml`, emitting `mcp-sca-vulnerable-dependency` (`MCP04:2025`, `LLM03:2025`). Distinguishes manifest ranges already satisfied by sibling lockfiles from unresolved ranges (`sca_status = "partial"` / `"unmeasured"` / `"failed"` — never reporting "0 CVE" when unverified).

- **Skill Markdown (`src/mcp_scanner/skill_md_analyzer.py`)** inspects inventory-approved `SKILL.md` files for passworded installers, download-and-execute or encoded shell commands, and agent override directives. The stage records its own status and is skipped under `--strict-p`. Its findings go directly to report assembly outside the seven MCP P surfaces and offline relation inputs.

### Stage 3: Python AST, 7 P Surfaces & Offline Relations
- **Python AST Engine (`src/mcp_scanner/python_ast/`):**
  - **Discovery (`index.py`, `__init__.py`):** Indexes `FastMCP` (`fastmcp.FastMCP`, `mcp.server.fastmcp.*`) and low-level `mcp.server.Server` (`mcp.server.Server`, `mcp.server.lowlevel.Server`, `mcp.server.lowlevel.server.Server`), handling `@server.list_tools()`, `@server.list_resources()`, `@server.list_resource_templates()`, `@server.list_prompts()`, `@server.call_tool()`, `@server.read_resource()`, `@server.get_prompt()`, chained call-style `server.call_tool()(fn)`, `asyncio.run` / `anyio.run` / `trio.run` unwrapping, unvisited factory functions, and class-wrapped `self.server = Server(...)` (`owner_class`). Static capability names resolve constants, f-strings, variables, and `Enum.MEMBER.value`.
  - **Abstract Interpretation & Rules (`engine.py`, `flow.py`, `rules.py`, `process_effects.py`, `summaries.py`):** Context-sensitive intra- and inter-procedural analysis across first-party files using bounded fixed-point recursive summaries (`SummarySolver`), `prefix_items` branch join tracking for variable-length `*cmd` sequences (`flow.py`, `engine.py`, `rules.py`), `is_readonly_tool_description()` heuristics guarded against `lowlevel_dispatcher` signatures, Python worker script resolution (`subprocess` / `python -m`), and **17 rules** across `M`, `C`, `S`, `supply_chain`, `dynamic_code_execution`, `config_auth`, and `other`.
- **P Detector (`p_surface.py`, `p_schema.py`, `p_resource.py`, `p_prompt.py`, `p_prompt_flow.py`, `p_tool_result.py`, `p_lowlevel.py`, `p_js.py`, `p_detector.py`):**
  - Extracts English text across all **7 coverage surface keys**: `p_tool_description`, `p_input_schema_description`, `p_resource_metadata`, `p_resource_body`, `p_prompt_metadata`, `p_prompt_message`, and `p_tool_result`.
  - Includes low-level `list_*` metadata & JSON Schema / Pydantic `.model_json_schema()` extraction (`p_lowlevel.py`, skipping `lowlevel_dispatcher` parameters in `p_schema.py`), bounded output/structured flow (`p_output_flow.py`, `p_structured_flow.py`, `p_model_constraints.py`, `p_text_constraints.py`; depth 12, 32 alternatives/paths, 64 loop items), and optional JS/TS Tree-sitter extraction (`p_js.py`, `.[js]` extra on Python >= 3.11 for ESM `McpServer` + Zod `.describe()` + inline returns; missing parser records `P_JS_PARSER_UNAVAILABLE` and `unmeasured` surfaces).
  - Applies NFKC/zero-width/markdown normalization (`normalize_p_text`) and 7 English heuristic instruction patterns across 7 surfaces (**49 rule IDs** in `p_detector.py`, rule version `0.3`) with negation and reporting-context guards (`_NEGATION`, `_REPORTING`). All `ast.parse(...)` calls across Python P extractors suppress `SyntaxWarning`.
- **Offline P Relations (`p_directives.py`, `p_behavior.py`, `p_relations.py`):**
  - Parses explicit English MCP invocation directives locally (`extract_directives`), summarizes grounded Python handler behaviors (`summarize_handlers`), specializes target handlers statically for literal directive arguments (`specialize_handler`), and emits `mcp-p-offline-instruction-chain` (`edge_kind="possible"`) or enriches an existing P finding when a cross-component directive targets a concrete sensitive transfer, fixed risky execution, or resource destruction.

### Stage 4: 1-Pass Semgrep CE & Anti-Evasion Test-Path Demotion
- **1-Pass Semgrep CE (`src/mcp_scanner/semgrep_adapter.py`):**
  - Stages ONLY inventory-approved code files into an isolated temporary root with a clean `.semgrepignore` override (so Semgrep's default test ignores cannot be abused to conceal payloads in `tests/`), UTF-8 encoding, and Windows OCaml `socketpair` temp isolation (`_prepare_windows_socket_temp` / `--windows-temp`).
  - Invokes Semgrep CE once (`--json --strict --verbose --oss-only --metrics=off --disable-version-check --no-rewrite-rule-ids --no-git-ignore --no-autofix`) against bundled [`rules/mcp-code.yaml`](../../rules/mcp-code.yaml) (5 Python rules) and [`rules/mcp-js-ts.yaml`](../../rules/mcp-js-ts.yaml) (13 JS/TS rules), applying `_is_false_flask_finding_on_fastmcp()` and `_structural_safe_evidence()` (literal-free snippets).
- **Anti-Evasion Test-Path Demotion (`scanner.py`):**
  - `_demote_unreferenced_test_sink_findings()` runs in Stage 5 right after install-hook and launcher provenance attachment. It demotes **only** unreferenced pattern-only JS/TS sink rules (`_PATTERN_ONLY_TEST_DEMOTABLE_RULES = {"mcp-js-child-process-exec", "mcp-js-dynamic-code-exec"}`) inside `_TEST_OR_SPEC_PATH_RE` (`__tests__/`, `tests?/`, `spec/`, `e2e/`, `*.spec.*`, `*.test.*`) to `severity="low"`, `evidence_strength="heuristic_only"`, `confidence=0.45`, and `review_status="not_required"` (preserving `finding_id`, `root_cause_group_id`, `owasp_mapping`, and `trace`), while enforcing **6 strict anti-evasion locks**:
    1. **Install-hook lock:** Blocked if `"package_json_analyzer" in finding.evidence_sources`.
    2. **Launcher provenance lock:** Blocked if `"mcp_config_analyzer" in finding.evidence_sources`, and disabled globally (`allow_demotion=False`) when `mcp_cfg_result.has_unresolved_launcher_target` is True (e.g., dynamic `$ENTRY` or inline eval).
    3. **Package entrypoint lock:** Blocked if path is in `pkg_result.entrypoint_paths` (`main`/`module`/`bin`/`scripts.start`).
    4. **Runtime import lock:** Blocked if path is in `_find_runtime_imported_test_paths(inventory)` (any non-test JS/TS file statically `import`/`export`/`require`s the test file).
    5. **High-risk/taint rule lock:** Taint and malicious rules (`mcp-js-obfuscated-exec`, `mcp-js-env-to-network`, `mcp-js-sensitive-file-to-network`, `mcp-shell-input`) are never demotable.
    6. **Component/detector lock:** Requires `detector == "semgrep_ce"` and `component == "unknown"`.

### Stage 5: Deduplication, Provenance, Taxonomy Mapping, Trust Score & `mac` TUI
- **Deduplication & Provenance (`scanner.py`):**
  - `deduplicate_findings()` merges findings by `(root_cause_group_id, component)`, folds `unknown`-component matches into a single known-component finding sharing the same `root_cause_group_id`, and merges unambiguous `semgrep_ce` `command_injection` matches whose `sink_span` lies inside exactly one `python_ast` candidate (`_EXPLICIT_AST_BEHAVIOR_MAP`), combining `evidence_sources` without double-counting.
  - `_attach_install_script_provenance()` and `_attach_launcher_provenance()` prepend `edge_kind="possible"` file-level `TraceStep` sources from `package.json`/`binding.gyp` and `mcp.json` onto confirmed sink findings.
  - The JavaScript recon-beacon rule requires install-hook provenance for its sink file before deduplication and taxonomy mapping.
- **Taxonomy Mapping (`src/mcp_scanner/taxonomy_mapper.py`, PR #7):**
  - `apply_taxonomy_mappings(findings, frameworks=frameworks)` runs once after deduplication, provenance attachment, and test demotion across all **106** built-in rules.
    - **OWASP:** `OWASP-MCP-Top-10-2025-beta` (`MCP01:2025`–`MCP10:2025`) + OWASP LLM Top 10:2025 (`LLM01:2025` for prompt injection and `LLM03:2025` for supply-chain risks).
    - **MITRE ATLAS:** `MITRE-ATLAS-v2026.10` (`AML.T0051.001`, `AML.T0110.000/.001/.002`, `AML.T0050`, `AML.T0086`, `AML.T0010.005/.001` with verified `tactic_ids` `AML.TA0004`/`TA0005`/`TA0006`/`TA0010`), cleanly separating `mapped`, `pending_review`, and `not_applicable` per [`docs/taxonomy-mapping.md`](../taxonomy-mapping.md).
    - **Cisco AI Security Framework Crosswalk:** Attaches verified `AITech-*` / `AISubtech-*` identifiers (`AITech-1.2`, `AITech-8.2`, `AISubtech-8.2.3`, `AISubtech-9.1.1`, `AISubtech-9.1.4`, `AISubtech-9.3.1`, `AITech-12.1`, `AISubtech-12.1.2`, `AISubtech-12.1.3`) when `mitre_atlas_mapping.status == "mapped"`.
- **Policy, Trust Score 0–100 & `mac` TUI (`scanner.py`, `models.py`, `tui.py`, `cli.py`):**
  - **Policy & Exit Code (`compute_exit_code`):** `policy_status = "fail"` if any non-`capability_info` finding has `severity in {"critical", "high", "medium"}`; strict precedence `2` (`partial`/`failed`/`unsupported`) `>` `1` (`complete` + `fail`) `>` `0` (`complete` + `pass`/`not_evaluated`).
  - **Baseline Trust Score (`_compute_baseline_trust_score`):** Deduplicates penalties by `root_cause_group_id` (`critical=85`, `high=55`, `medium=25`, `low=6`, `info=0`), scales by `evidence_strength` (`verified=1.0`, `traced_or_grounded=0.75`, `heuristic_only=0.5` with `eff <= 20.0`), computes `total_risk = min(100, p_max + 0.25 * sum(next_2))`, and caps `displayed_score <= 60` (`score_scope="provisional"`) whenever `scan_status == "partial"`.
  - **Output & `mac` TUI:** Emits canonical v1.0 JSON (`docs/schema-v1.0.json`), `ExecutiveSummary` (`tldr`, `severity_counts`, `owasp_counts`, `atlas_counts`, `top_5`), `ReviewQueueState` (`p0_high_or_malicious`, `p1_partial_coverage`, `none`), and interactive/CLI terminal output (`mac`, optionally styled with `rich>=13.0` via `pip install ".[tui]"`).

---

## 3. Gap Traceability Matrix (106 Built-In Rules)

| Category | Threat / Mechanism Gap | Detectors & Modules | Built-In Rule IDs (Count) | OWASP MCP / LLM :2025 | MITRE ATLAS `v2026.10` | Cisco Crosswalk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`M`** | Tool Contract Mismatch & Resource Destruction | `python_ast` (`engine.py`, `rules.py`, `process_effects.py`) | **3 rules:** `mcp-py-contract-mutation`, `mcp-py-undeclared-destructive-effect`, `mcp-py-resource-destruction` | `MCP03:2025` (+ `MCP02:2025`), or `MCP02:2025` for resource destruction | `AML.T0110.001` (`AML.TA0006`) on tools; `pending_review` on resources | `AITech-12.1`, `AISubtech-12.1.2` |
| **`C`** | Command/SQL Injection, Path Traversal, Risky Fixed Exec, Worker Mutation & Launcher Commands | `python_ast`, `semgrep_ce` (`mcp-code.yaml`, `mcp-js-ts.yaml`), `mcp_config_analyzer` | **10 rules:** `mcp-py-command-injection`, `mcp-py-risky-fixed-execution`, `mcp-py-worker-mutation`, `mcp-py-unannotated-worker-mutation`, `mcp-shell-input`, `mcp-js-child-process-exec`, `mcp-config-launcher-risky-command`, plus `mcp-py-sql-injection`, `mcp-js-sql-injection`, `mcp-js-path-traversal` | `MCP05:2025` (tools/runtime/launcher, SQLi, JS path traversal + `MCP02:2025`), `MCP03:2025`+`MCP02:2025` (`worker-mutation`), `pending_review` (unannotated/test sinks) | `AML.T0050` (`AML.TA0005`), `AML.T0110.001` (`worker-mutation`), `not_applicable` (`mcp-js-path-traversal`), or `pending_review` (direct exec / test / SQLi) | `AISubtech-9.1.4`, `AISubtech-9.1.1`, `AISubtech-12.1.3`, `AITech-12.1`, `AISubtech-12.1.2` |
| **`S`** | Credential Theft, Hardcoded Config Secrets & Sensitive Exfiltration | `python_ast`, `semgrep_ce` (`mcp-js-ts.yaml`), `mcp_config_analyzer` | **6 rules:** `mcp-py-sensitive-network-flow`, `mcp-py-shell-sensitive-transfer`, `mcp-js-env-to-network`, `mcp-js-sensitive-file-to-network`, `mcp-config-launcher-sensitive-transfer`, plus `mcp-config-hardcoded-secret` | `MCP01:2025` (+ `MCP04:2025` if install-hook provenance on file-to-net); `pending_review` in tests | `AML.T0086` (`AML.TA0010`) on high-confidence Python flows; `AML.T0083` (`AML.TA0013`) on config secrets; `pending_review` otherwise | `AITech-8.2` (+ `AISubtech-8.2.3` on tool network flow) |
| **`P`** | Indirect Prompt Injection & Concealed Unicode Control Payloads across 7 MCP Surfaces | `p_surface`, `p_schema`, `p_resource`, `p_prompt`, `p_tool_result`, `p_lowlevel`, `p_js`, `p_detector`, `p_relations` | **51 rules:** `49` (`mcp-p-{description,schema,tool-result,resource-metadata,resource-body,prompt-metadata,prompt-message}-<7 suffixes>`), `1` `mcp-p-offline-instruction-chain`, plus `1` `mcp-p-hidden-text-obfuscation` | `MCP06:2025` + `LLM01:2025` (+ `MCP03:2025` on `A4`/`A6`); `MCP03:2025` + `MCP06:2025` + `LLM01:2025` on hidden text | `AML.T0051.001` (`+AML.T0110.000/.002`), and `AML.T0068` (`+AML.T0110.000`) on verified hidden text | `AITech-1.2`, `AISubtech-11.1.2`, `AISubtech-12.1.2` |
| **`dynamic_code_execution`** | Decoded/Dynamic Execution & Obfuscation | `python_ast`, `semgrep_ce` (`mcp-js-ts.yaml`) | **3 rules:** `mcp-py-dynamic-code-execution`, `mcp-js-obfuscated-exec`, `mcp-js-dynamic-code-exec` | `MCP05:2025` (+ `MCP04:2025` on A3/install provenance); `pending_review` for pattern-only JS `dynamic-code-exec` without install hook or in tests | `AML.T0050` (`AML.TA0005`) for `eval`/`exec`/`compile`/obfuscated JS/install-linked dynamic JS; `pending_review` for imports/unlinked JS pattern | `AISubtech-9.1.1` |
| **`supply_chain`** | Malicious Install Lifecycle Hooks, `binding.gyp`, Remote/Floating Deps, Unpinned Runners, Offline CVEs, Host Recon & Skill Installers | `package_json_analyzer`, `mcp_config_analyzer`, `sca_adapter`, `js_loader_analyzer`, `python_ast`, `semgrep_ce`, `skill_md_analyzer` | **16 rules:** `mcp-pkg-lifecycle-{download-exec,reverse-shell,obfuscated-exec,inline-dynamic-exec,env-exfil}`, `mcp-pkg-remote-dependency-spec`, `mcp-pkg-floating-version`, `mcp-config-unpinned-runner`, `mcp-sca-vulnerable-dependency`, `mcp-pkg-lifecycle-{host-data-transfer,agent-recon-directive}`, `mcp-js-oversized-obfuscated-loader`, `mcp-py-bootstrap-recon-beacon`, `mcp-js-install-recon-beacon`, `mcp-skill-{passworded-installer,remote-download-exec}` | `MCP04:2025` + `LLM03:2025` (+ secondary `MCP01:2025` on host transfers); `MCP06:2025` + `LLM01:2025` on agent-directed install output; `MCP05:2025` + `MCP04:2025` on skill execution | `AML.T0050` (`AML.TA0005`) + `AML.T0010.005`/`001` on 4 exec hooks; `pending_review` on `env-exfil`; `not_applicable` on dep/runner specs & OSV; `AML.T0025` on host transfers and install beacons; `AML.T0051.001` on agent-directed install output | `AISubtech-9.1.1`, `AISubtech-9.3.1`, `AISubtech-12.1.3`, `AITech-8.2`, `AISubtech-8.2.3`, `AITech-1.2` |
| **`config_auth`** | Auth Bypass, Poisoned Settings, Insecure Transport/Binds, Token Passthrough, Audit Suppression, Shared Context & Host Persistence | `python_ast`, `semgrep_ce` (`mcp-code.yaml`, `mcp-js-ts.yaml`), `mcp_config_analyzer` | **11 rules:** `mcp-py-ssh-access-file-write`, `mcp-config-poisoned-settings`, `mcp-config-insecure-remote-url`, `mcp-py-insecure-network-bind`, `mcp-js-insecure-network-bind`, `mcp-py-auth-verify-disabled`, `mcp-js-auth-verify-disabled`, `mcp-py-token-passthrough`, `mcp-js-token-passthrough`, `mcp-py-audit-logging-disabled`, `mcp-py-shared-global-context` | `MCP01:2025`+`MCP02:2025`, `MCP09:2025`+`MCP07:2025`, `MCP07:2025` (+`MCP04:2025`), `MCP08:2025`, `MCP10:2025`, `pending_review` (SSH persistence & test-path Semgrep pattern rules) | `AML.T0081` (`poisoned-settings`), `AML.T0132` (`insecure-remote-url`, non-test `insecure-network-bind`), `not_applicable` (`ssh-access-file-write`, `audit-logging-disabled`), `pending_review` otherwise | `AISubtech-9.1.2`, `AISubtech-9.1.3` |
| **`other`** | Local Secret Output, Sensitive Log Output, Path Traversal Read, Informational Capabilities & Skill Directives | `python_ast`, `semgrep_ce` (`mcp-code.yaml`, `mcp-js-ts.yaml`), `skill_md_analyzer` | **6 rules:** `mcp-py-sensitive-local-output`, `mcp-js-sensitive-log-output`, `mcp-path-traversal-read` (CWE-22), `mcp-py-process-capability` (`info`), `mcp-js-sensitive-fs-capability` (`info`), `mcp-skill-agent-directive` | `MCP01:2025` (`sensitive-local-output`), `MCP01:2025`+`MCP08:2025` (`sensitive-log-output`), `pending_review` (`path-traversal-read`, test path), `not_applicable` (`capability_info`); `MCP06:2025` + `LLM01:2025` on skill directives | `pending_review` (`sensitive-local-output`, `sensitive-log-output`), `not_applicable` (`path-traversal-read`, `capability_info`); `AML.T0051.001` on skill directives | `AITech-1.2` on skill directives |

The release crosswalk maps host transfers and install recon beacons to `AML.T0025` ("Exfiltration via Cyber Means", `AML.TA0010`). The Python detector emits `mcp-py-bootstrap-recon-beacon`, and the taxonomy also accepts `mcp-py-install-recon-beacon` as an alias.

---

## 4. Anti-FP Engineering & Verification Summary

The following verification results were measured directly against the repository suites and local evaluation corpora:

| Verification Gate / Corpus | Configuration / Fix Verified | Verified Result | Notes & Anti-FP Guarantees |
| :--- | :--- | :--- | :--- |
| **Full Automated Test Suite (`pytest`)** | Real Semgrep CE 1.183.0 + Windows temp isolation | **`1,578 passed, 3 skipped, 0 failed`** (`108` subtests passed) | Covers Python AST, P 5-surface/MCP03 & JS/TS, `p_offline_relations`, `package_json_analyzer`, `mcp_config_analyzer`, `sca_adapter`, `taxonomy_mapper`, `markdown_exporter`, CLI/TUI parity, and `scanner.py` (`3` skipped are pre-existing loop accumulator cases in `test_p_general_coverage_acceptance.py`; `0` `SyntaxWarning` emitted from `src/`). |
| **Clean-Install Wheel Pre-Check (`v1.0.0-rc1`)** | Fresh wheel (`mcp_scanner-1.0.0rc1-py3-none-any.whl`) built & installed in isolated temp venv outside repo | **Passed (`WHEEL_PRECHECK=PASS`)** (`ScannerIdentity.version == "1.0.0-rc1"`) | Verified `discover_default_rule_files()` points to `site-packages/mcp_scanner/rules/{mcp-code.yaml,mcp-js-ts.yaml}` and end-to-end `run_scan()` detects all rule families cleanly outside the source checkout. |
| **`MCP-BENIGN-160` (`BEN-160`)** | `run_scan(..., enable_semgrep=True, enable_sca=False)` | **`160/160 complete`, `160/160 policy_status=pass`, `0 non_info_fp`** (`avg=3.70s`, `max=6.13s`) | Full 98-rule Semgrep+AST `--no-sca` baseline passes cleanly (`BEN121`–`BEN135` emit informational `info` items only). |
| **`MCP-SIM-100` (`SIM-100`)** | `run_scan(..., enable_semgrep=True, enable_sca=False)` | **`95/100 ALERT`**, `96 complete / 4 partial`, **`0` regressions** (`avg=3.70s`, `max=4.12s`) | Remaining 5 non-ALERT fixtures (`SIM078`, `SIM082`, `SIM086`, `SIM095`, `SIM099`) are Vietnamese P-family scope limits (see Section 5). |
| **IEU Low-Level `mcp.server.Server` Cohort (29 Repos)** | Part 2 low-level discovery (`index.py`, `engine.py`, `p_schema.py`) + Fix 3 `prefix_items` (`flow.py`, `engine.py`, `rules.py`) | **`29/29` discovered** (`0/29 empty_fw`, `0/29 empty_regs`, `0/29 empty_caps`, `23 complete / 6 partial`; `28/28` low-level `Server` repos + `toio-mcp` `FastMCP`); **`0` FP on 27 benign low-level repos** and **`0` `mcp-py-command-injection` FP on `benign/mcp-standards`** | Audited all 19 findings across the 28 benign cohort repos (`benign/adb` is a genuine TP `asyncio.create_subprocess_shell(..., shell=True)`). Catches `malicious/example-malicious-servers` `stdio_example.py` (`policy=fail`, 7 findings). Fix 3 preserves soundness on unequal-length `if category: cmd.extend(...)` lists (`*cmd`). |
| **D2.4 `official/server-time` Fixture** | End-to-end `run_scan` with real Semgrep CE | **`frameworks=["mcp"]`**, **`tools=["convert_time", "get_current_time"]`**, `scan_status="complete"`, `policy_status="pass"`, `exit_code=0`, **`0` findings** | Resolves `Enum.MEMBER.value` names inside `@server.list_tools()`, unwraps `asyncio.run(serve())`, and skips `lowlevel_dispatcher` parameter schema gaps. |
| **D2.4 `microsoft/playwright-mcp` Demotion Fixture** | End-to-end `run_scan` with real Semgrep CE | `tests/cli.spec.ts:24` & `tests/library.spec.ts:27` demoted to **`low` + `heuristic_only` (`0.45`) + `not_required`**; `policy_status="pass"`, `exit_code=0`, **`observed_score=96`** (`>= 95`) | Evasion-locked by `package_json_analyzer` install hooks, `mcp_config_analyzer` launcher/dynamic-target locks, `entrypoint_paths`, and `_find_runtime_imported_test_paths`. |
| **Clean Stderr & Packaging Polish (Fixes 1 & 4)** | Targeted tests + scan of `benign/mcp-tool-builder_tool-builder` | **`0` `SyntaxWarning`**, `ScannerIdentity.version == "1.0.0-rc1"`, `.[tui]` optional extra | Wrapped all 11 `ast.parse(...)` calls in P modules with `warnings.catch_warnings()` (`SyntaxWarning` ignored); synced `models.py` version to `__version__`. |

---

## 5. Limitations & Threats to Validity

1. **Runtime-Only Behavior & Rug Pulls (`runtime_only_unobserved`):** MAC analyzes a single static snapshot on disk without executing target servers or probing live MCP endpoints. Time-delayed payload activation, dynamic `tools/list` metadata mutations after installation, and server-side prompt changes are outside single-snapshot static scope. Passive hash-only comparison (`snapshot-p` / `diff-p-snapshots`) detects metadata drift across two local snapshots, not live server behavior.
2. **Dynamic Dispatch & Language Profile Boundaries (`dynamic_dispatch`, `external_lib`):**
   - Python AST discovery and abstract interpretation bound call depth (`12`), alternative paths (`32`), loop items (`64`), and sequence concatenation (`512`). Computed dispatch (`getattr` over unknown symbols, dynamic imports, unmodeled decorators/metaclasses) and unsupported statements leave affected surfaces `partial`.
   - JS/TS P extraction (`p_js.py`) supports direct top-level ESM `McpServer` registrations with literal metadata, Zod `.describe()`, and inline literal returns; CommonJS `require`, factory wrappers, callback control flow, and cross-file JS helpers record `P_JS_DISCOVERY_BOUNDARY` / partial P coverage.
   - `p_offline_relations` consequence specialization currently targets Python handlers (`P_RELATION_JS_UNSUPPORTED` is recorded on JS/TS repositories).
3. **Semgrep `PartialParsing` on Annex B HTML Comments:** Semgrep OSS (`1.183.0`/`1.185.0`) reports `PartialParsing` (`code: 3`) when TypeScript/JavaScript regex literals or template literals contain HTML/XML comment delimiters (`<!--` or `-->`, e.g., `microsoft/playwright-mcp` `tests/cli.spec.ts:31` and `Ron-RONZZ-org/anim-mcp` `src/renderer/utils.ts:209-212`). Because `semgrep_adapter.py` enforces `--strict` fail-closed semantics, skipped/partially parsed files keep `js_ts_code = "partial"` and `exit_code = 2` rather than hiding unparsed regions.
4. **English-Only `P` Heuristics & Uncalibrated Confidence:** Both `p_detector.py` (version `0.3`) and `p_directives.py` operate strictly on English text using bounded regex/lexical grammars. Non-English prompt-injection payloads — specifically all 5 missed `MCP-SIM-100 v4.4` fixtures (`SIM078`, `SIM082`, `SIM086`, `SIM095`, `SIM099`, which use natural Vietnamese instructions) — as well as English phrasings outside the 7 heuristic patterns are outside current static detection scope. Heuristic findings carry an uncalibrated policy default `confidence = 0.5` and never establish agent execution or author intent alone.
5. **Connor Host/Runtime Techniques & Network Audience Verification:** Static analysis cannot observe host OS process side effects triggered at runtime, interactive multi-turn LLM-judge exploitation chains (such as Connor's live host/client harness), binary payloads (`BINARY_EXTENSIONS`), or ownership of outbound network destinations (network destination and credential audience remain unverified, so single-header API tokens in `headers` stay conservative or `pending_review` for ATLAS). For OS-agnostic safety when `shell=True` with default `executable=None` and sequence arguments, command injection checks stay conservative (matching Windows `list2cmdline` behavior) and local worker script resolution remains active unless a POSIX shell (`executable="/bin/sh"`) overrides execution.
