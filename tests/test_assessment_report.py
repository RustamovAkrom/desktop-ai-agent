import json

import pytest

from secagent.actions.assessment_report import (
    build_assessment_report,
    render_markdown,
    write_report,
)


def _scan_results():
    return {
        "httpx": [{"url": "https://example.com", "status_code": 200, "tech": ["nginx"]}],
        "whatweb": [{"plugins": {"nginx": {}}}],
    }


def test_build_report_correlates_scans_and_keeps_observations_informational():
    report = build_assessment_report("example.com", _scan_results())
    payload = report.to_dict()

    assert payload["schema_version"] == "1.0"
    assert payload["target"] == "example.com"
    assert set(payload["scans"]) == {"httpx", "whatweb"}
    assert payload["vulnerability_intelligence"] is None
    nginx = next(
        item for item in payload["analysis"]["findings"]
        if item["title"].endswith("nginx")
    )
    assert nginx["confidence"] == "high"
    assert nginx["severity"] == "informational"
    assert nginx["vulnerability_confirmed"] is False


def test_build_report_includes_only_explicit_intelligence_candidates():
    class Lookup:
        def to_dict(self):
            return {
                "cpe": "cpe:2.3:a:nginx:nginx:1.26.0:*:*:*:*:*:*:*",
                "total_results": 1,
                "returned_results": 1,
                "candidates": [{"cve_id": "CVE-2025-12345"}],
            }

    report = build_assessment_report("example.com", _scan_results(), vulnerability_lookup=Lookup())

    assert report.vulnerability_intelligence["candidates"][0]["cve_id"] == "CVE-2025-12345"
    assert "not confirmed" in report.limitations[1]


def test_build_report_rejects_empty_or_invalid_inputs():
    with pytest.raises(ValueError, match="non-empty"):
        build_assessment_report(" ", _scan_results())
    with pytest.raises(ValueError, match="At least one"):
        build_assessment_report("example.com", {})


def test_markdown_report_contains_evidence_and_candidate_caveat():
    class Lookup:
        def to_dict(self):
            return {
                "cpe": "cpe:2.3:a:nginx:nginx:1.26.0:*:*:*:*:*:*:*",
                "total_results": 1,
                "returned_results": 1,
                "candidates": [
                    {
                        "cve_id": "CVE-2025-12345",
                        "cvss_score": 8.1,
                        "cvss_severity": "HIGH",
                        "status": "Analyzed",
                        "published": "2025-01-01",
                        "description": "Example candidate.",
                        "assessment_note": "Review applicability.",
                    }
                ],
            }

    report = build_assessment_report("example.com", _scan_results(), vulnerability_lookup=Lookup())
    markdown = render_markdown(report)

    assert "Evidence-backed observations" in markdown
    assert "CVE-2025-12345" in markdown
    assert "not confirmed vulnerabilities" in markdown
    assert "httpx" in markdown


def test_write_report_creates_json_and_does_not_overwrite(tmp_path):
    report = build_assessment_report("example.com", _scan_results())
    output = tmp_path / "assessment.json"

    assert write_report(output, report) == output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["target"] == "example.com"
    assert output.stat().st_mode & 0o777 == 0o600

    with pytest.raises(FileExistsError):
        write_report(output, report)


def test_write_report_creates_markdown(tmp_path):
    report = build_assessment_report("example.com", _scan_results())
    output = tmp_path / "assessment.md"

    write_report(output, report, output_format="markdown")

    assert "# SecAgent Assessment Report" in output.read_text(encoding="utf-8")


def test_write_report_rejects_unknown_format(tmp_path):
    report = build_assessment_report("example.com", _scan_results())
    with pytest.raises(ValueError, match="Output format"):
        write_report(tmp_path / "assessment.txt", report, output_format="text")



def test_report_preserves_nvd_lookup_failure_without_discarding_scan_data():
    report = build_assessment_report(
        "example.com",
        _scan_results(),
        vulnerability_error="NVD timeout\\nplease retry",
    )

    assert report.scans == _scan_results()
    assert report.vulnerability_intelligence is None
    assert report.vulnerability_intelligence_error == "NVD timeout please retry"
    assert "NVD lookup failed" in render_markdown(report)
