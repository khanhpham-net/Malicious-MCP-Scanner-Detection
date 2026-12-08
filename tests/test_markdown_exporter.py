from pathlib import Path
import json

import pytest

from mcp_scanner.markdown_exporter import export_report_markdown
from mcp_scanner.models import ScanReport


def example(name):
    file = Path(__file__).parents[1] / "examples" / "schema-v1.0" / f"sample_{name}.json"
    return json.loads(file.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["malicious", "clean", "partial"])
def test_export_legacy_report_and_model_equally(name):
    report = example(name)
    markdown = export_report_markdown(report)
    assert markdown == export_report_markdown(ScanReport.from_dict(report))
    assert all(f"MCP{i:02}:2025" in markdown for i in range(1, 11))
    assert "Intent Flow Subversion" in markdown
    assert "Trust Score" in markdown and "Coverage limits and review queue" in markdown
    if name == "partial":
        assert "Not observed in available static coverage" in markdown


def test_export_redacts_and_renders_report_text_literally():
    report = example("malicious")
    finding = next(item for item in report["findings"]
                   if item["finding_id"] == report["executive_summary"]["top_5"][0]["finding_id"])
    finding["redacted_evidence"] = {"snippet": 'token = "fixture-secret-123"\n<i>raw HTML</i> | \u202e',
                                    "secrets_redacted": False}
    finding["mitre_atlas_mapping"] = {
        "primary_technique_id": "AML.T0051.001", "primary_technique_name": "Indirect",
        "cisco_aitech_ids": ["AITech-1.2"],
    }
    report["coverage"]["skipped_budget"] = [{"path": "slow.py", "reason": "budget"}]
    rendered = export_report_markdown(report)
    assert "fixture-secret-123" not in rendered
    assert "<i>" not in rendered and "&lt;i&gt;" in rendered
    assert "\u202e" not in rendered and "U+202E" in rendered
    assert "AML.T0051.001" in rendered and "AITech-1.2" in rendered
    assert "Skipped by budget slow.py" in rendered

