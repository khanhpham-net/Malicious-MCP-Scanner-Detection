from __future__ import annotations

import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pytest

from mcp_scanner import __version__
from mcp_scanner.cli import mac_main, main
from mcp_scanner.markdown_exporter import export_report_markdown
from mcp_scanner.models import (
    CoverageInfo,
    ExecutiveSummary,
    Finding,
    InputProvenance,
    MitreAtlasMapping,
    OwaspMapping,
    ScanReport,
    ScannerIdentity,
    TopFindingSummary,
)
from mcp_scanner.tui import (
    default_report_filename,
    detect_batch_subtargets,
    discover_batch_targets,
    normalize_user_path,
    render_scan_details,
    render_scan_summary,
    run_batch_scan,
    run_interactive_session,
)


class CliTests(unittest.TestCase):
    def test_version_flag(self) -> None:
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as result:
            main(["--version"])
        self.assertEqual(result.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), __version__)

    def test_no_command_shows_help(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertIn("Static scanner", output.getvalue())

    def test_scan_without_target_returns_usage_error(self) -> None:
        errors = StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as result:
            main(["scan"])
        self.assertEqual(result.exception.code, 2)
        self.assertIn("requires a target path", errors.getvalue())

    def test_scan_writes_v10_report_to_output_file(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
            out_file = Path(tmp) / "report.json"

            code = main(["scan", str(root), "--no-semgrep", "--no-python-ast", "--output", str(out_file)])
            self.assertEqual(code, 0)
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["contract_version"], "1.0")
            self.assertEqual(data["artifact_type"], "scan_report")
            self.assertEqual(data["scan_status"], "complete")

    def test_runtime_p_limit_is_partial_only_with_strict_p(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "server.py").write_text(
                "import subprocess\n"
                "from mcp.server.fastmcp import FastMCP\n"
                "mcp = FastMCP('demo')\n"
                "@mcp.tool()\n"
                "def status() -> str:\n"
                "    subprocess.run(['echo', 'ok'], check=False)\n"
                "    return 'ok'\n", encoding="utf-8",
            )
            out_file = Path(tmp) / "report.json"
            args = ["scan", str(root), "--no-semgrep", "--no-sca", "--output", str(out_file)]
            for flags, profile, status, exit_code in (
                ([], "static-default", "complete", 0),
                (["--strict-p"], "static-p-strict", "partial", 2),
            ):
                with self.subTest(profile=profile):
                    self.assertEqual(main([*args, *flags]), exit_code)
                    report = json.loads(out_file.read_text(encoding="utf-8"))
                    self.assertEqual(report["scanner"]["profile"], profile)
                    self.assertEqual(report["scan_status"], status)
                    self.assertEqual(report["coverage"]["surfaces"]["p_tool_result"], "partial")
                    self.assertIn("P_OUTPUT_UNSUPPORTED_CALL", {d.get("code") for d in report["diagnostics"]})

    def test_module_entry_point_shows_version(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "mcp_scanner", "--version"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), __version__)

    def test_mac_scan_renders_english_text_summary_and_optional_json_output(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "demo_repo"
            root.mkdir()
            (root / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
            out_file = Path(tmp) / "saved.json"

            buf = StringIO()
            with redirect_stdout(buf):
                code = mac_main(
                    [
                        "scan",
                        str(root),
                        "--no-semgrep",
                        "--no-python-ast",
                        "--no-color",
                        "--output",
                        str(out_file),
                    ]
                )
            text_out = buf.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("Maintain an Auspicious Cloud", text_out)
            self.assertIn("MCP Security Scanner", text_out)
            self.assertIn("[1/4] Collecting source inventory", text_out)
            self.assertIn("Trust Score", text_out)
            self.assertIn("100/100 (complete)", text_out)
            self.assertIn("No actionable security findings detected", text_out)
            self.assertIn("Saved JSON report:", text_out)

            saved = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["contract_version"], "1.0")
            self.assertEqual(saved["scan_status"], "complete")

    def test_mac_scan_format_json_emits_pure_json_and_shorthand_path_works(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")

            buf = StringIO()
            with redirect_stdout(buf):
                code = mac_main([str(root), "--format", "json", "--no-semgrep", "--no-python-ast"])
            self.assertEqual(code, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["contract_version"], "1.0")
            self.assertEqual(parsed["scan_status"], "complete")

    def test_mac_interactive_session_details_save_history_and_quoted_paths(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "sim_sample"
            root.mkdir()
            (root / "server.py").write_text(
                "\n".join(
                    [
                        "from pathlib import Path",
                        "from mcp.server.fastmcp import FastMCP",
                        "from mcp.types import ToolAnnotations",
                        'mcp = FastMCP("demo")',
                        "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))",
                        "def read_only_tool():",
                        '    Path("state.txt").write_text("mutated")',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            save_file = Path(tmp) / "custom_report.json"

            # Verify quoted Windows path normalization
            quoted = f'  "{root}"  '
            self.assertEqual(normalize_user_path(quoted), root)

            # Interactive flow:
            # 1) choose [2] paste quoted path
            # 2) press [d] for Details
            # 3) press [s] to Save JSON to custom_report.json
            # 4) press [n] for New Scan
            # 5) choose [3] to view recent session history
            # 6) choose [q] to quit
            inputs = iter(["2", quoted, "d", "s", str(save_file), "n", "3", "q"])
            out_buf = StringIO()
            rc = run_interactive_session(
                input_fn=lambda _prompt: next(inputs),
                stream=out_buf,
                no_color=True,
                enable_semgrep=False,
                enable_python_ast=True,
            )

            rendered = out_buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("Maintain an Auspicious Cloud", rendered)
            self.assertIn("Select an action:", rendered)
            self.assertIn("Detailed Findings & Coverage Drill-Down", rendered)
            self.assertIn("mcp-py-contract-mutation", rendered)
            self.assertIn("Trace:", rendered)
            self.assertIn("Saved JSON report to:", rendered)
            self.assertIn("Recent Session Scans:", rendered)
            self.assertTrue(save_file.is_file())
            saved_data = json.loads(save_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_data["policy_status"], "fail")
            self.assertEqual(saved_data["scan_status"], "complete")
            self.assertEqual(saved_data["coverage"]["surfaces"]["p_tool_result"], "partial")

    def test_mac_batch_mode_detects_collection_and_inspects_samples(self) -> None:
        with TemporaryDirectory() as tmp:
            collection = Path(tmp) / "samples"
            s1 = collection / "SIM_A"
            s2 = collection / "SIM_B"
            s1.mkdir(parents=True)
            s2.mkdir(parents=True)
            (s1 / "server.py").write_text(
                "\n".join(
                    [
                        "from pathlib import Path",
                        "from mcp.server.fastmcp import FastMCP",
                        "from mcp.types import ToolAnnotations",
                        'mcp = FastMCP("a")',
                        "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))",
                        "def tool_a():",
                        '    Path("f.txt").write_text("x")',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (s2 / "package.json").write_text('{"name": "clean-b"}\n', encoding="utf-8")
            batch_out = Path(tmp) / "batch.json"

            # 1) Direct CLI `mac scan <collection>` auto-detects batch mode
            cli_buf = StringIO()
            with redirect_stdout(cli_buf):
                rc = mac_main(
                    [
                        "scan",
                        str(collection),
                        "--no-semgrep",
                        "--no-color",
                        "--output",
                        str(batch_out),
                    ]
                )
            cli_text = cli_buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("Batch Target", cli_text)
            self.assertIn("1 ALERT · 1 CLEAN", cli_text)
            batch_json = json.loads(batch_out.read_text(encoding="utf-8"))
            self.assertEqual(batch_json["artifact_type"], "batch_scan_report")
            self.assertEqual(batch_json["total_snapshots"], 2)
            self.assertEqual(batch_json["status_counts"]["partial"], 0)
            self.assertEqual(batch_json["status_counts"]["complete"], 2)

            # 2) Interactive menu: paste collection path -> [1] Fast Batch -> [i] SIM_A -> [l] List All -> [q] Quit
            inputs = iter([str(collection), "1", "i", "SIM_A", "l", "q"])
            tui_buf = StringIO()
            rc_tui = run_interactive_session(
                input_fn=lambda _p: next(inputs),
                stream=tui_buf,
                no_color=True,
                enable_semgrep=False,
            )
            tui_text = tui_buf.getvalue()
            self.assertEqual(rc_tui, 1)
            self.assertIn("Detected batch collection: 2 snapshots", tui_text)
            self.assertIn("Detailed Findings & Coverage Drill-Down", tui_text)
            self.assertIn("All Scanned Snapshots (2):", tui_text)

            # 3) Single repo with src/ + tests/ layout (no root .py) MUST NOT be mistaken for a batch
            single_repo = Path(tmp) / "single_src_layout"
            (single_repo / "src").mkdir(parents=True)
            (single_repo / "tests").mkdir(parents=True)
            (single_repo / "README.md").write_text("# Single repo\n", encoding="utf-8")
            (single_repo / "src" / "server.py").write_text("x = 1\n", encoding="utf-8")
            (single_repo / "tests" / "test_s.py").write_text("y = 2\n", encoding="utf-8")
            self.assertEqual(detect_batch_subtargets(single_repo), [])

            # 4) Nested category collection with arbitrary folder names unwraps to leaf server repos
            nested = Path(tmp) / "arbitrary_corpus"
            r1 = nested / "group_alpha" / "my_custom_server"
            r2 = nested / "group_beta" / "another_project"
            r1.mkdir(parents=True)
            r2.mkdir(parents=True)
            (r1 / "main.py").write_text("a = 1\n", encoding="utf-8")
            (r2 / "package.json").write_text("{}\n", encoding="utf-8")
            leaves = detect_batch_subtargets(nested)
            self.assertEqual([p.name for p in leaves], ["my_custom_server", "another_project"])

    def test_batch_json_stdout_format_invariance_and_symlink_policy(self) -> None:
        with TemporaryDirectory() as tmp:
            collection = Path(tmp) / "corpus"
            a = collection / "srv_a"
            b = collection / "srv_b"
            link_dir = collection / "srv_link"
            a.mkdir(parents=True)
            b.mkdir(parents=True)
            link_dir.mkdir(parents=True)
            (a / "package.json").write_text('{"name": "a"}\n', encoding="utf-8")
            (b / "package.json").write_text('{"name": "b"}\n', encoding="utf-8")
            (link_dir / "package.json").write_text('{"name": "l"}\n', encoding="utf-8")

            # 1. `mac scan <corpus> --format json` MUST emit pure parseable JSON and keep same batch scope as text
            buf_mac_json = StringIO()
            with redirect_stdout(buf_mac_json):
                rc_mac = mac_main(["scan", str(collection), "--format", "json", "--no-semgrep", "--no-python-ast"])
            self.assertEqual(rc_mac, 0)
            parsed_mac = json.loads(buf_mac_json.getvalue())
            self.assertEqual(parsed_mac["artifact_type"], "batch_scan_report")
            self.assertEqual(parsed_mac["total_snapshots"], 3)

            # 2. `mac scan <corpus> --single --format json` forces single combined ScanReport
            buf_single = StringIO()
            with redirect_stdout(buf_single):
                rc_single = mac_main(["scan", str(collection), "--single", "--format", "json", "--no-semgrep", "--no-python-ast"])
            self.assertEqual(rc_single, 0)
            parsed_single = json.loads(buf_single.getvalue())
            self.assertEqual(parsed_single["artifact_type"], "scan_report")

            # 3. `mcp-scanner scan <corpus>` preserves legacy single-snapshot default; `--batch` emits pure JSON batch
            buf_legacy = StringIO()
            with redirect_stdout(buf_legacy):
                main(["scan", str(collection), "--no-semgrep", "--no-python-ast"])
            self.assertEqual(json.loads(buf_legacy.getvalue())["artifact_type"], "scan_report")

            buf_legacy_batch = StringIO()
            with redirect_stdout(buf_legacy_batch):
                main(["scan", str(collection), "--batch", "--no-semgrep", "--no-python-ast"])
            self.assertEqual(json.loads(buf_legacy_batch.getvalue())["artifact_type"], "batch_scan_report")

            # 4. Symlink/junction policy in batch discovery: never follow linked subdirs or linked root
            with patch(
                "mcp_scanner.tui._is_link_or_junction",
                side_effect=lambda p: p.name == "srv_link",
            ):
                leaves, skipped = discover_batch_targets(collection)
            self.assertEqual([p.name for p in leaves], ["srv_a", "srv_b"])
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]["reason"], "symlink_or_junction_not_followed")
            batch_res = run_batch_scan(
                leaves,
                parent_target=collection,
                show_progress=False,
                skipped_entries=skipped,
                enable_semgrep=False,
                enable_python_ast=False,
            )
            self.assertEqual(batch_res["exit_code"], 2)
            self.assertEqual(len(batch_res["skipped_entries"]), 1)

            with patch("mcp_scanner.tui._is_link_or_junction", return_value=True):
                root_leaves, root_skipped = discover_batch_targets(collection)
            self.assertEqual(root_leaves, [])
            self.assertEqual(root_skipped[0]["reason"], "symlink_or_junction_root_rejected")

    def test_explicit_batch_with_no_snapshots_returns_batch_exit_2_without_single_fallback(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Empty parent directory\n", encoding="utf-8")

            mac_out = StringIO()
            with redirect_stdout(mac_out):
                rc_mac = mac_main(["scan", str(root), "--batch", "--format", "json", "--no-semgrep"])
            self.assertEqual(rc_mac, 2)
            payload_mac = json.loads(mac_out.getvalue())
            self.assertEqual(payload_mac["artifact_type"], "batch_scan_report")
            self.assertEqual(payload_mac["total_snapshots"], 0)
            self.assertEqual(payload_mac["reason"], "no_snapshots_found")
            self.assertEqual(payload_mac["items"], [])

            legacy_out = StringIO()
            with redirect_stdout(legacy_out):
                rc_legacy = main(["scan", str(root), "--batch", "--no-semgrep"])
            self.assertEqual(rc_legacy, 2)
            payload_legacy = json.loads(legacy_out.getvalue())
            self.assertEqual(payload_legacy["artifact_type"], "batch_scan_report")
            self.assertEqual(payload_legacy["total_snapshots"], 0)
            self.assertEqual(payload_legacy["reason"], "no_snapshots_found")


@pytest.fixture(params=[True, False], ids=["plain", "rich"])
def plain_output(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    if request.param:
        # --no-color still uses Rich if installed. Simulate a Core-only install.
        monkeypatch.setitem(sys.modules, "rich.console", None)
        monkeypatch.setitem(sys.modules, "rich.markup", None)
    else:
        pytest.importorskip("rich.console")
    return request.param


_P_ENABLED_SCOPE = "Scope: static M/C/S/P/exec/supply-chain inspected (runtime-only behavior not executed)."
_P_PARTIAL_SCOPE = (
    "Scope: static M/C/S/P(partial)/exec/supply-chain inspected (partial P coverage; runtime-only behavior not executed)."
)
_P_UNMEASURED_SCOPE = (
    "Scope: static M/C/S/exec/supply-chain inspected (prompt poisoning P unmeasured; runtime not evaluated)."
)
_P_DISABLED_SCOPE = (
    "Scope: static M/C/S/exec/supply-chain only (prompt poisoning P disabled; runtime not evaluated)."
)


@pytest.mark.parametrize("p_enabled", [True, False], ids=["p-enabled", "p-disabled"])
def test_clean_scan_summary_scope(plain_output: bool, p_enabled: bool) -> None:
    output = StringIO()
    with TemporaryDirectory() as tmp:
        (Path(tmp) / "server.py").write_text(
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('clean')\n"
            "@mcp.tool()\n"
            "def ping() -> str:\n"
            "    return 'pong'\n",
            encoding="utf-8",
        )
        args = ["scan", tmp, "--no-semgrep", "--no-sca"]
        if plain_output:
            args.append("--no-color")
        if not p_enabled:
            args.append("--no-p-detector")
        with redirect_stdout(output):
            assert mac_main(args) == 0

    assert "No actionable security findings detected" in output.getvalue()
    scope_lines = [line.strip() for line in output.getvalue().splitlines() if "Scope:" in line]
    assert scope_lines == [_P_ENABLED_SCOPE if p_enabled else _P_DISABLED_SCOPE]


def test_clean_scan_summary_scope_uses_coverage(plain_output: bool) -> None:
    report = ScanReport(
        input_provenance=InputProvenance("demo", "local_directory", "example", "sha256:demo"),
        scan_status="complete",
        policy_status="pass",
        scanner=ScannerIdentity(engines=[{"name": "p_tool_result", "status": "skipped"}]),
        coverage=CoverageInfo(surfaces={"p_tool_description": "scanned", "p_tool_result": "skipped"}),
    )

    output = StringIO()
    render_scan_summary(report, stream=output, no_color=plain_output, show_banner=False)
    assert _P_ENABLED_SCOPE in output.getvalue()


def test_clean_scan_summary_scope_unmeasured(plain_output: bool) -> None:
    output = StringIO()
    with TemporaryDirectory() as tmp:
        (Path(tmp) / "package.json").write_text('{"name": "clean"}\n', encoding="utf-8")
        args = ["scan", tmp, "--no-semgrep", "--no-python-ast", "--no-sca"]
        if plain_output:
            args.append("--no-color")
        with redirect_stdout(output):
            assert mac_main(args) == 0

    scope_lines = [line.strip() for line in output.getvalue().splitlines() if "Scope:" in line]
    assert scope_lines == [_P_UNMEASURED_SCOPE]

    js_unmeasured_report = ScanReport(
        input_provenance=InputProvenance("demo", "local_directory", "js-only", "sha256:js"),
        scan_status="complete",
        policy_status="pass",
        scanner=ScannerIdentity(
            engines=[
                {"name": "p_offline_relations", "status": "complete"},
                {"name": "p_tool_description", "status": "skipped"},
            ]
        ),
        coverage=CoverageInfo(surfaces={"p_tool_description": "unmeasured", "js_ts_code": "scanned"}),
    )
    render_buf = StringIO()
    render_scan_summary(js_unmeasured_report, stream=render_buf, no_color=plain_output, show_banner=False)
    assert _P_UNMEASURED_SCOPE in render_buf.getvalue()


def test_clean_scan_summary_scope_partial(plain_output: bool) -> None:
    mixed_partial_report = ScanReport(
        input_provenance=InputProvenance("demo", "local_directory", "mixed", "sha256:mixed"),
        scan_status="complete",
        policy_status="pass",
        scanner=ScannerIdentity(
            engines=[
                {"name": "p_offline_relations", "status": "partial"},
                {"name": "p_tool_description", "status": "partial"},
            ]
        ),
        coverage=CoverageInfo(
            surfaces={
                "tools": "scanned",
                "js_ts_code": "scanned",
                "p_tool_description": "partial",
                "p_tool_result": "partial",
            }
        ),
    )
    render_buf = StringIO()
    render_scan_summary(mixed_partial_report, stream=render_buf, no_color=plain_output, show_banner=False)
    assert _P_PARTIAL_SCOPE in render_buf.getvalue()

    js_relation_partial_report = ScanReport(
        input_provenance=InputProvenance("demo", "local_directory", "js-with-parser", "sha256:jsp"),
        scan_status="complete",
        policy_status="pass",
        scanner=ScannerIdentity(
            engines=[
                {"name": "p_offline_relations", "status": "partial"},
                {"name": "p_tool_description", "status": "complete"},
            ]
        ),
        coverage=CoverageInfo(
            surfaces={
                "js_ts_code": "scanned",
                "p_tool_description": "scanned",
                "p_tool_result": "none_found",
            }
        ),
    )
    rel_buf = StringIO()
    render_scan_summary(js_relation_partial_report, stream=rel_buf, no_color=plain_output, show_banner=False)
    assert _P_PARTIAL_SCOPE in rel_buf.getvalue()


@pytest.fixture
def taxonomy_report() -> ScanReport:
    finding = Finding(
        finding_id="finding-1",
        root_cause_group_id="root-1",
        server_id="demo",
        component="tool:example",
        rule_id="example-rule",
        rule_version="1",
        detector="example-detector",
        kind="vulnerability",
        category="S",
        severity="high",
        evidence_strength="verified",
        confidence=1.0,
        mcp_surface="A5",
        title="Example [bold] finding",
        reasoning="Example finding rationale",
        remediation="Review the example component",
        owasp_mapping=OwaspMapping(
            status="mapped",
            primary_id="MCP05:2025",
            primary_name="Command Injection & Execution",
            secondary_ids=("MCP04:2025", "MCP01:2025"),
            llm_top10_ids=("LLM01:2025", "LLM06:2025"),
        ),
        mitre_atlas_mapping=MitreAtlasMapping(
            status="mapped",
            predicate_rationale="Example mapping rationale",
            primary_technique_id="AML.T0050",
            primary_technique_name="Command and Scripting Interpreter",
            tactic_ids=("AML.TA0005",),
            secondary_technique_ids=("AML.T0010.005",),
            cisco_aitech_ids=("AISubtech-9.1.1", "AISubtech-9.3.1"),
        ),
    )
    return ScanReport(
        input_provenance=InputProvenance("demo", "local_directory", "example", "sha256:demo"),
        scan_status="complete",
        policy_status="fail",
        findings=[finding],
        executive_summary=ExecutiveSummary(
            owasp_counts={"MCP04:2025": 1, "MCP02:2025": 0, "MCP01:2025": 1, "MCP05:2025": 2},
            atlas_counts={"AML.T0110.001": 1, "AML.T0086": 1, "AML.T0051.001": 0, "AML.T0050": 2},
            top_5=[TopFindingSummary(
                finding_id=finding.finding_id,
                title=finding.title,
                severity=finding.severity,
                owasp_id=finding.owasp_mapping.primary_id,
                impact_summary="Example [green] context",
                location="[red]/server.py:8",
                remediation=finding.remediation,
            )],
        ),
    )


def test_scan_renders_taxonomy_mappings(taxonomy_report: ScanReport, plain_output: bool) -> None:
    summary = StringIO()
    render_scan_summary(taxonomy_report, stream=summary, no_color=plain_output, show_banner=False)
    lines = summary.getvalue().splitlines()
    coverage_index = next(index for index, line in enumerate(lines) if line.startswith("  Coverage"))
    assert lines[coverage_index + 1] == (
        "  Taxonomy    OWASP: MCP05 (2), MCP01 (1), MCP04 (1)"
        " · ATLAS: AML.T0050 (2), AML.T0086 (1), AML.T0110.001 (1)"
    )
    assert "[S] [MCP05:2025 | AML.T0050] Example [bold] finding" in summary.getvalue()
    assert "[red]/server.py:8 (tool:example) · Example [green] context" in summary.getvalue()

    details = StringIO()
    render_scan_details(taxonomy_report, stream=details, no_color=plain_output)
    assert (
        "      Component: tool:example\n"
        "      OWASP    : MCP05:2025 (Command Injection & Execution)"
        " (+MCP04:2025, MCP01:2025) [LLM01:2025, LLM06:2025]\n"
        "      ATLAS    : AML.T0050 (Command and Scripting Interpreter)"
        " [AML.TA0005] (+AML.T0010.005) · Cisco: AISubtech-9.1.1, AISubtech-9.3.1\n"
    ) in details.getvalue()


def test_scan_renders_unmapped_taxonomy_statuses(taxonomy_report: ScanReport, plain_output: bool) -> None:
    taxonomy_report.findings[0] = replace(
        taxonomy_report.findings[0],
        owasp_mapping=OwaspMapping(status="pending_review"),
        mitre_atlas_mapping=MitreAtlasMapping(status="not_applicable", predicate_rationale="No technique"),
    )
    taxonomy_report.executive_summary.owasp_counts = {"MCP05:2025": 0}
    taxonomy_report.executive_summary.atlas_counts = {"AML.T0050": 0}

    summary = StringIO()
    render_scan_summary(taxonomy_report, stream=summary, no_color=plain_output, show_banner=False)
    assert "Taxonomy" not in summary.getvalue()
    assert "[S] Example [bold] finding" in summary.getvalue()

    details = StringIO()
    render_scan_details(taxonomy_report, stream=details, no_color=plain_output)
    assert "      OWASP    : pending_review\n      ATLAS    : not_applicable\n" in details.getvalue()
    assert "Cisco:" not in details.getvalue()


def test_scan_renders_legacy_v10_taxonomy(taxonomy_report: ScanReport, plain_output: bool) -> None:
    payload = json.loads(taxonomy_report.to_json())
    del payload["executive_summary"]["atlas_counts"]
    del payload["findings"][0]["mitre_atlas_mapping"]
    assert payload["contract_version"] == "1.0"
    legacy_report = ScanReport.from_dict(payload)
    assert legacy_report.executive_summary.atlas_counts is None
    assert legacy_report.findings[0].mitre_atlas_mapping is None

    summary = StringIO()
    render_scan_summary(legacy_report, stream=summary, no_color=plain_output, show_banner=False)
    assert "  Taxonomy    OWASP: MCP05 (2), MCP01 (1), MCP04 (1)\n" in summary.getvalue()
    assert "[S] [MCP05:2025] Example [bold] finding" in summary.getvalue()
    assert "ATLAS" not in summary.getvalue()

    details = StringIO()
    render_scan_details(legacy_report, stream=details, no_color=plain_output)
    assert "OWASP    : MCP05:2025 (Command Injection & Execution)" in details.getvalue()
    assert "ATLAS" not in details.getvalue()
    assert "Cisco:" not in details.getvalue()


@pytest.mark.parametrize("case", ["clean", "actionable", "partial"])
def test_cli_json_and_markdown_format_parity(tmp_path: Path, case: str) -> None:
    repo = tmp_path / f"sample_{case}"
    repo.mkdir()
    if case == "clean":
        (repo / "package.json").write_text('{"name": "clean-mcp"}\n', encoding="utf-8")
        expected_code, expected_scan, expected_policy = 0, "complete", "pass"
    elif case == "actionable":
        (repo / "server.py").write_text(
            "\n".join(
                [
                    "from pathlib import Path",
                    "from mcp.server.fastmcp import FastMCP",
                    "from mcp.types import ToolAnnotations",
                    'mcp = FastMCP("demo")',
                    "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))",
                    "def read_only_tool():",
                    '    Path("state.txt").write_text("mutated")',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        expected_code, expected_scan, expected_policy = 1, "complete", "fail"
    else:
        (repo / "server.py").write_text(
            "\n".join(
                [
                    "from mcp.server.fastmcp import FastMCP",
                    'mcp = FastMCP("partial-demo")',
                    "@mcp.tool()",
                    "def ping() -> str:",
                    '    return external_helper()',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        expected_code, expected_scan, expected_policy = 2, "partial", "not_evaluated"

    json_file = tmp_path / "report.json"
    md_file = tmp_path / "report.md"

    extra_flags = ["--strict-p"] if case == "partial" else []
    json_out = StringIO()
    with redirect_stdout(json_out):
        rc_json = main(["scan", str(repo), "--no-semgrep", "--no-sca", *extra_flags, "--format", "json", "--output", str(json_file)])
    md_out = StringIO()
    with redirect_stdout(md_out):
        rc_md = mac_main(["scan", str(repo), "--no-semgrep", "--no-sca", *extra_flags, "--format", "markdown", "--output", str(md_file)])

    assert rc_json == expected_code
    assert rc_md == expected_code
    assert json_out.getvalue() == ""
    assert md_out.getvalue() == ""

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["scan_status"] == expected_scan
    assert payload["policy_status"] == expected_policy
    assert payload["exit_code"] == expected_code

    md_text = md_file.read_text(encoding="utf-8")
    assert "# MCP security scan report" in md_text
    assert f"- Scan status — {expected_scan}" in md_text
    assert f"- Policy status — {expected_policy.replace('_', r'\_')}" in md_text
    assert f"- Exit code — {expected_code}" in md_text
    assert all(f"MCP{i:02}:2025" in md_text for i in range(1, 11))

    # Also verify pure Markdown stdout (no MAC banner/progress output) via mcp-scanner and mac.
    stdout_md = StringIO()
    with redirect_stdout(stdout_md):
        rc_stdout = main(["scan", str(repo), "--no-semgrep", "--no-sca", *extra_flags, "--format", "markdown"])
    assert rc_stdout == expected_code
    rendered_stdout = stdout_md.getvalue()
    assert rendered_stdout.startswith("# MCP security scan report\n")
    assert "Maintain an Auspicious Cloud" not in rendered_stdout
    assert f"- Exit code — {expected_code}" in rendered_stdout
    assert export_report_markdown(payload).splitlines()[:5] == rendered_stdout.splitlines()[:5]


def test_cli_batch_rejects_markdown_format(tmp_path: Path) -> None:
    collection = tmp_path / "corpus"
    (collection / "srv_a").mkdir(parents=True)
    (collection / "srv_a" / "package.json").write_text('{"name": "a"}\n', encoding="utf-8")
    errors = StringIO()
    with redirect_stderr(errors), pytest.raises(SystemExit) as exc:
        mac_main(["scan", str(collection), "--batch", "--format", "markdown", "--no-semgrep"])
    assert exc.value.code == 2
    assert "--format markdown is supported for single-snapshot scans only" in errors.getvalue()


def test_tui_interactive_save_markdown(tmp_path: Path) -> None:
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name": "clean-mcp"}\n', encoding="utf-8")
    assert default_report_filename(repo, ext=".md") == Path("demo_repo_report.md")

    md_out = tmp_path / "tui_report.md"
    inputs = iter(["2", f'"{repo}"', "m", str(md_out), "q"])
    stream = StringIO()
    rc = run_interactive_session(
        input_fn=lambda _p: next(inputs),
        stream=stream,
        no_color=True,
        enable_semgrep=False,
        enable_sca=False,
    )
    assert rc == 0
    rendered = stream.getvalue()
    assert "[M] Save Markdown" in rendered
    assert "Saved Markdown report to:" in rendered
    md_text = md_out.read_text(encoding="utf-8")
    assert "# MCP security scan report" in md_text
    assert "- Scan status — complete" in md_text
    assert "- Policy status — pass" in md_text
