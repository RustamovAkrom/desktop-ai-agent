"""Unified, evidence-preserving assessment report generation and export."""

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class AssessmentReport:
    schema_version: str
    generated_at: str
    target: str
    scans: dict[str, Any]
    analysis: dict[str, Any]
    vulnerability_intelligence: dict[str, Any] | None
    vulnerability_intelligence_error: str | None
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report payload."""
        return {**asdict(self), "limitations": list(self.limitations)}


def build_assessment_report(
    target: str,
    scan_results: dict[str, object],
    *,
    vulnerability_lookup: object | None = None,
    vulnerability_error: str | None = None,
) -> AssessmentReport:
    """Combine parsed scan data, deterministic analysis and optional NVD candidates."""
    from secagent.actions.security_analysis import analyze_scan_results

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Report target must be a non-empty string")
    if not isinstance(scan_results, dict) or not scan_results:
        raise ValueError("At least one parsed scan result is required")

    analysis = analyze_scan_results(target.strip(), scan_results)
    if vulnerability_lookup is not None and vulnerability_error is not None:
        raise ValueError("Provide either a vulnerability lookup or an error, not both")
    intelligence = None
    if vulnerability_lookup is not None:
        serializer = getattr(vulnerability_lookup, "to_dict", None)
        if not callable(serializer):
            raise ValueError("Vulnerability lookup must provide a to_dict() method")
        intelligence = serializer()
        if not isinstance(intelligence, dict):
            raise ValueError("Vulnerability lookup returned an invalid report structure")

    return AssessmentReport(
        schema_version="1.0",
        generated_at=datetime.now(UTC).isoformat(),
        target=target.strip(),
        scans=scan_results,
        analysis=analysis.to_dict(),
        vulnerability_intelligence=intelligence,
        vulnerability_intelligence_error=(
            " ".join(vulnerability_error.split())[:500] if vulnerability_error else None
        ),
        limitations=(
            "Scanner observations are not vulnerability verdicts.",
            "NVD CVE entries are candidates for operator review, not confirmed asset exposure.",
            "CPE values are operator-supplied and are not inferred from service banners.",
            "Review vendor advisories, full applicability statements and deployment context.",
        ),
    )


def render_markdown(report: AssessmentReport) -> str:
    """Render a human-readable report without treating candidates as findings."""
    payload = report.to_dict()
    analysis = payload["analysis"]
    lines = [
        "# SecAgent Assessment Report",
        "",
        f"- **Target:** {report.target}",
        f"- **Generated:** {report.generated_at}",
        f"- **Schema:** {report.schema_version}",
        "",
        "## Executive summary",
        "",
        str(analysis.get("summary", "No summary available.")),
        "",
        "## Scan results",
        "",
    ]

    for tool_name, result in sorted(report.scans.items()):
        lines.extend(
            [
                f"### {tool_name}",
                "",
                "JSON payload:",
                "",
                json.dumps(result, ensure_ascii=False, indent=2),
                "",
            ]
        )

    lines.extend(["## Evidence-backed observations", ""])
    findings = analysis.get("findings", [])
    if not isinstance(findings, list) or not findings:
        lines.extend(["No observations were generated.", ""])
    else:
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            lines.extend(
                [
                    f"### {finding.get('title', 'Untitled observation')}",
                    "",
                    f"- **ID:** {finding.get('finding_id', 'unknown')}",
                    f"- **Category:** {finding.get('category', 'unknown')}",
                    f"- **Severity:** {finding.get('severity', 'unknown')}",
                    f"- **Confidence:** {finding.get('confidence', 'unknown')}",
                    f"- **Asset:** {finding.get('asset', 'unknown')}",
                    f"- **Status:** {finding.get('status', 'observed')}",
                    (
                        "- **Vulnerability confirmed:** "
                        f"{finding.get('vulnerability_confirmed', False)}"
                    ),
                    "",
                    str(finding.get("summary", "")),
                    "",
                    f"**Impact:** {finding.get('impact', '')}",
                    "",
                    f"**Remediation:** {finding.get('remediation', '')}",
                    "",
                    "**Evidence:**",
                    "",
                ]
            )
            evidence = finding.get("evidence", [])
            if isinstance(evidence, list) and evidence:
                for item in evidence:
                    if isinstance(item, dict):
                        lines.append(
                            f"- {item.get('source', 'unknown')} "
                            f"[{item.get('locator', '')}]: {item.get('value', '')}"
                        )
            else:
                lines.append("- No evidence records.")
            lines.append("")

    lines.extend(["## Vulnerability intelligence", ""])
    intelligence = report.vulnerability_intelligence
    if intelligence is None:
        if report.vulnerability_intelligence_error:
            lines.extend(
                [
                    f"NVD lookup failed: {report.vulnerability_intelligence_error}",
                    "The scan observations are still included; no CVE candidates were attached.",
                    "",
                ]
            )
        else:
            lines.extend(["No NVD lookup was requested.", ""])
    else:
        lines.extend(
            [
                f"- **CPE:** {intelligence.get('cpe', 'unknown')}",
                f"- **Candidates returned:** {intelligence.get('returned_results', 0)}",
                f"- **Total matching records:** {intelligence.get('total_results', 0)}",
                "",
                "These records are intelligence candidates, not confirmed vulnerabilities.",
                "",
            ]
        )
        candidates = intelligence.get("candidates", [])
        if isinstance(candidates, list):
            for candidate in candidates:
                if not isinstance(candidate, dict):
                    continue
                score = candidate.get("cvss_score")
                score_text = (
                    f"{score} ({candidate.get('cvss_severity') or 'unrated'})"
                    if score is not None
                    else "Not scored"
                )
                lines.extend(
                    [
                        f"### {candidate.get('cve_id', 'Unknown CVE')}",
                        "",
                        f"- **CVSS:** {score_text}",
                        f"- **NVD status:** {candidate.get('status', 'unknown')}",
                        f"- **Published:** {candidate.get('published', 'unknown')}",
                        "",
                        str(candidate.get("description", "")),
                        "",
                        f"Assessment note: {candidate.get('assessment_note', '')}",
                        "",
                    ]
                )

    lines.extend(["## Limitations and review requirements", ""])
    lines.extend(f"- {item}" for item in report.limitations)
    lines.append("")
    return "\n".join(lines)


def write_report(
    path: str | Path,
    report: AssessmentReport,
    *,
    output_format: str = "json",
) -> Path:
    """Create a report without overwriting an existing path; use owner-only mode."""
    if output_format not in {"json", "markdown"}:
        raise ValueError("Output format must be 'json' or 'markdown'")
    destination = Path(path).expanduser()
    content = (
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"
        if output_format == "json"
        else render_markdown(report)
    )
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    return destination


__all__ = [
    "AssessmentReport",
    "build_assessment_report",
    "render_markdown",
    "write_report",
]
