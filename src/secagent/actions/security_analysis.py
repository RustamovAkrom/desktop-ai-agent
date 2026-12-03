"""Evidence-based analysis of structured scanner output.

This module creates observations, not vulnerability verdicts. Service banners and
technology fingerprints are never treated as proof of an exploitable weakness.
"""

import hashlib
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class FindingSeverity(StrEnum):
    """Severity for observed security-relevant facts, not inferred vulnerabilities."""

    INFORMATIONAL = "informational"


class FindingConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"


@dataclass(frozen=True, slots=True)
class Evidence:
    source: str
    locator: str
    value: str


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    finding_id: str
    title: str
    category: str
    severity: FindingSeverity
    severity_rationale: str
    confidence: FindingConfidence
    asset: str
    summary: str
    impact: str
    remediation: str
    evidence: tuple[Evidence, ...]
    status: str = "observed"
    vulnerability_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    target: str
    sources: tuple[str, ...]
    findings: tuple[SecurityFinding, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "target": self.target,
            "sources": list(self.sources),
            "summary": self.summary,
            "findings": [
                {
                    **asdict(finding),
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "evidence": [asdict(item) for item in finding.evidence],
                }
                for finding in self.findings
            ],
        }


def _safe_text(value: object, *, limit: int = 240) -> str:
    """Bound and strip control characters from untrusted scanner metadata."""
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return ""
    text = str(value)
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    return " ".join(text.split())[:limit]


def _finding_id(category: str, asset: str, discriminator: str) -> str:
    raw = f"{category}\0{asset}\0{discriminator}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _evidence(source: str, locator: str, value: object) -> Evidence:
    return Evidence(source, locator, _safe_text(value))


def _finding(
    *,
    category: str,
    title: str,
    asset: str,
    discriminator: str,
    summary: str,
    impact: str,
    remediation: str,
    evidence: tuple[Evidence, ...],
    confidence: FindingConfidence = FindingConfidence.HIGH,
) -> SecurityFinding:
    return SecurityFinding(
        finding_id=_finding_id(category, asset, discriminator),
        title=title,
        category=category,
        severity=FindingSeverity.INFORMATIONAL,
        severity_rationale=(
            "Informational observation only. Scanner metadata does not establish "
            "a vulnerability or exploitable condition."
        ),
        confidence=confidence,
        asset=asset,
        summary=summary,
        impact=impact,
        remediation=remediation,
        evidence=evidence,
    )


def analyze_scan_results(target: str, results: dict[str, object]) -> AnalysisReport:
    """Correlate Nmap, HTTPX and WhatWeb parser output into evidence-backed observations.

    Unknown tools and malformed structures are ignored rather than interpreted.
    The function never performs network requests or CVE lookups.
    """
    normalized_target = _safe_text(target, limit=253)
    if not normalized_target:
        raise ValueError("Analysis target must be a non-empty hostname or IP")

    findings: list[SecurityFinding] = []
    sources = tuple(sorted(name for name in results if name in {"nmap", "httpx", "whatweb"}))

    nmap_data = results.get("nmap")
    if isinstance(nmap_data, dict):
        hosts = nmap_data.get("hosts", [])
        if isinstance(hosts, list):
            for host in hosts:
                if not isinstance(host, dict):
                    continue
                addresses = host.get("addresses", [])
                address = normalized_target
                if isinstance(addresses, list):
                    for item in addresses:
                        if isinstance(item, dict) and item.get("address"):
                            address = _safe_text(item["address"], limit=253) or normalized_target
                            break
                ports = host.get("ports", [])
                if not isinstance(ports, list):
                    continue
                for port in ports:
                    if not isinstance(port, dict) or port.get("state") != "open":
                        continue
                    number = port.get("port")
                    protocol = _safe_text(port.get("protocol") or "tcp", limit=8).lower()
                    if (
                        not isinstance(number, int)
                        or isinstance(number, bool)
                        or not 1 <= number <= 65535
                        or protocol != "tcp"
                    ):
                        continue
                    service = _safe_text(port.get("service"), limit=80)
                    product = _safe_text(port.get("product"), limit=100)
                    version = _safe_text(port.get("version"), limit=80)
                    descriptor = " ".join(part for part in (product, version) if part)
                    details = f"{service or 'unknown service'}"
                    if descriptor:
                        details = f"{details} ({descriptor})"
                    locator = f"{protocol}/{number}"
                    findings.append(
                        _finding(
                            category="network.open_port",
                            title=f"Open {protocol.upper()} port {number}",
                            asset=f"{address}:{number}/{protocol}",
                            discriminator=locator,
                            summary=f"Nmap observed an open {protocol} port running {details}.",
                            impact=(
                                "The service is reachable from the scan location. "
                                "Reachability alone does not indicate a security weakness."
                            ),
                            remediation=(
                                "Confirm the service is required, restrict network access "
                                "to trusted sources, and keep the service maintained."
                            ),
                            evidence=(
                                _evidence("nmap", locator, f"state=open; service={details}"),
                            ),
                        )
                    )

    technology_evidence: dict[str, list[Evidence]] = defaultdict(list)
    httpx_data = results.get("httpx")
    if isinstance(httpx_data, list):
        for index, item in enumerate(httpx_data):
            if not isinstance(item, dict):
                continue
            endpoint = _safe_text(item.get("url") or item.get("input") or normalized_target)
            status = item.get("status_code")
            if isinstance(status, int) and 100 <= status <= 599:
                findings.append(
                    _finding(
                        category="web.http_endpoint",
                        title=f"HTTP endpoint returned status {status}",
                        asset=endpoint,
                        discriminator=f"http-status:{status}",
                        summary=f"HTTPX observed an HTTP response with status {status}.",
                        impact=(
                            "The response confirms endpoint behavior only; status codes "
                            "do not independently establish exposure or a vulnerability."
                        ),
                        remediation=(
                            "Verify that the endpoint and its access policy match the "
                            "intended application behavior."
                        ),
                        evidence=(
                            _evidence("httpx", f"result[{index}].status_code", status),
                        ),
                    )
                )
            technologies = item.get("tech", [])
            if isinstance(technologies, list):
                for technology in technologies:
                    name = _safe_text(technology, limit=100).lower()
                    if name:
                        technology_evidence[name].append(
                            _evidence("httpx", f"result[{index}].tech", technology)
                        )

    whatweb_data = results.get("whatweb")
    if isinstance(whatweb_data, list):
        for index, item in enumerate(whatweb_data):
            if not isinstance(item, dict):
                continue
            plugins = item.get("plugins", {})
            if not isinstance(plugins, dict):
                continue
            for plugin_name in plugins:
                name = _safe_text(plugin_name, limit=100).lower()
                if name:
                    technology_evidence[name].append(
                        _evidence("whatweb", f"result[{index}].plugins", plugin_name)
                    )

    for technology, evidence_items in sorted(technology_evidence.items()):
        unique_evidence = tuple(
            { (item.source, item.locator, item.value): item for item in evidence_items }.values()
        )
        confidence = (
            FindingConfidence.HIGH
            if len({item.source for item in unique_evidence}) > 1
            else FindingConfidence.MEDIUM
        )
        findings.append(
            _finding(
                category="web.technology",
                title=f"Technology fingerprint: {technology}",
                asset=normalized_target,
                discriminator=technology,
                summary=(
                    f"Scanner fingerprint metadata identified {technology}. "
                    "This is an identification hint, not a verified version or vulnerability."
                ),
                impact=(
                    "Technology identification can help prioritize inventory review, "
                    "but does not demonstrate that the component is outdated or vulnerable."
                ),
                remediation=(
                    "Verify the component and exact version through an authoritative "
                    "asset inventory or vendor-supported method before assessing exposure."
                ),
                evidence=unique_evidence,
                confidence=confidence,
            )
        )

    findings.sort(key=lambda item: (item.category, item.asset, item.finding_id))
    summary = (
        f"{len(findings)} evidence-backed observation(s); "
        "no vulnerability or CVE was confirmed by this analysis."
    )
    return AnalysisReport(
        target=normalized_target,
        sources=sources,
        findings=tuple(findings),
        summary=summary,
    )


__all__ = [
    "AnalysisReport",
    "Evidence",
    "FindingConfidence",
    "FindingSeverity",
    "SecurityFinding",
    "analyze_scan_results",
]
