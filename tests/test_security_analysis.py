from secagent.actions.security_analysis import (
    FindingConfidence,
    FindingSeverity,
    analyze_scan_results,
)


def test_open_nmap_port_is_an_informational_observation() -> None:
    report = analyze_scan_results(
        "example.com",
        {
            "nmap": {
                "hosts": [
                    {
                        "addresses": [{"address": "192.0.2.10"}],
                        "ports": [
                            {
                                "protocol": "tcp",
                                "port": 443,
                                "state": "open",
                                "service": "https",
                                "product": "nginx",
                                "version": "1.26",
                            },
                            {"protocol": "tcp", "port": 22, "state": "closed"},
                            {"protocol": "udp", "port": 53, "state": "open"},
                            {"protocol": "tcp", "port": True, "state": "open"},
                        ],
                    }
                ]
            }
        },
    )

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.category == "network.open_port"
    assert finding.asset == "192.0.2.10:443/tcp"
    assert finding.severity is FindingSeverity.INFORMATIONAL
    assert finding.vulnerability_confirmed is False
    assert "nginx 1.26" in finding.summary


def test_httpx_status_is_not_reported_as_a_vulnerability() -> None:
    report = analyze_scan_results(
        "example.com",
        {"httpx": [{"url": "https://example.com", "status_code": 200}]},
    )

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.category == "web.http_endpoint"
    assert finding.severity is FindingSeverity.INFORMATIONAL
    assert finding.vulnerability_confirmed is False
    assert "does not independently establish" in finding.impact


def test_technology_fingerprints_are_correlated_across_tools() -> None:
    report = analyze_scan_results(
        "example.com",
        {
            "httpx": [{"tech": ["nginx", "React"]}],
            "whatweb": [{"plugins": {"nginx": {}, "WordPress": {}}}],
        },
    )

    nginx = next(item for item in report.findings if item.title.endswith("nginx"))
    react = next(item for item in report.findings if item.title.endswith("react"))
    wordpress = next(item for item in report.findings if item.title.endswith("wordpress"))

    assert nginx.confidence is FindingConfidence.HIGH
    assert {item.source for item in nginx.evidence} == {"httpx", "whatweb"}
    assert react.confidence is FindingConfidence.MEDIUM
    assert wordpress.confidence is FindingConfidence.MEDIUM


def test_unknown_tools_and_malformed_records_are_ignored() -> None:
    report = analyze_scan_results(
        "example.com",
        {
            "unknown": [{"secret": "not analyzed"}],
            "nmap": {"hosts": ["not-an-object"]},
            "httpx": ["not-an-object"],
            "whatweb": [{"plugins": "invalid"}],
        },
    )

    assert report.sources == ("httpx", "nmap", "whatweb")
    assert report.findings == ()


def test_finding_ids_are_stable_for_identical_evidence() -> None:
    results = {
        "nmap": {
            "hosts": [
                {
                    "addresses": [{"address": "192.0.2.10"}],
                    "ports": [{"protocol": "tcp", "port": 443, "state": "open"}],
                }
            ]
        }
    }

    first = analyze_scan_results("example.com", results)
    second = analyze_scan_results("example.com", results)

    assert first.findings[0].finding_id == second.findings[0].finding_id


def test_scanner_metadata_is_sanitized_and_bounded() -> None:
    report = analyze_scan_results(
        "example.com",
        {"httpx": [{"url": "https://example.com\nInjected", "status_code": 200}]},
    )

    assert "\n" not in report.findings[0].asset
    assert len(report.findings[0].asset) <= 240


def test_analysis_rejects_empty_target() -> None:
    import pytest

    with pytest.raises(ValueError, match="non-empty"):
        analyze_scan_results(" ", {})


def test_report_serializes_to_json_compatible_data() -> None:
    report = analyze_scan_results(
        "example.com",
        {"httpx": [{"status_code": 200}]},
    )

    payload = report.to_dict()

    assert payload["target"] == "example.com"
    assert payload["findings"][0]["severity"] == "informational"
    assert payload["findings"][0]["evidence"][0]["source"] == "httpx"
