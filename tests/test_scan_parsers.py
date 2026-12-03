import pytest

from secagent.actions.scan_parsers import (
    ScanOutputError,
    parse_httpx_jsonl,
    parse_nmap_xml,
    parse_whatweb_json,
)


def test_parse_nmap_xml_extracts_hosts_and_open_services() -> None:
    output = """<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95">
      <host>
        <status state="up" reason="user-set"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>
        <hostnames><hostname name="example.com" type="user"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open" reason="syn-ack"/>
            <service name="https" product="nginx" version="1.26"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    result = parse_nmap_xml(output)

    assert result["hosts_scanned"] == 1
    assert result["hosts"][0]["addresses"][0]["address"] == "192.0.2.10"
    assert result["hosts"][0]["ports"][0]["service"] == "https"
    assert result["hosts"][0]["ports"][0]["product"] == "nginx"


def test_parse_nmap_xml_rejects_invalid_xml() -> None:
    with pytest.raises(ScanOutputError, match="invalid or incomplete XML"):
        parse_nmap_xml("<nmaprun>")


def test_parse_httpx_jsonl_extracts_only_known_fields() -> None:
    output = (
        '{"url":"https://example.com","status_code":200,"title":"Example",'
        '"tech":["nginx"],"untrusted_extra":"ignored"}\n'
    )

    result = parse_httpx_jsonl(output)

    assert result == [
        {
            "url": "https://example.com",
            "status_code": 200,
            "title": "Example",
            "tech": ["nginx"],
        }
    ]


def test_parse_httpx_jsonl_rejects_malformed_json() -> None:
    with pytest.raises(ScanOutputError, match="invalid JSON"):
        parse_httpx_jsonl("{not-json}")


def test_parse_whatweb_json_extracts_plugin_data() -> None:
    output = """[
      {
        "target": "https://example.com",
        "http_status": 200,
        "plugins": {"HTTPServer": {"string": ["nginx"]}}
      }
    ]"""

    result = parse_whatweb_json(output)

    assert result[0]["target"] == "https://example.com"
    assert result[0]["http_status"] == 200
    assert result[0]["plugins"]["HTTPServer"]["string"] == ["nginx"]


def test_parse_whatweb_json_rejects_non_object_entries() -> None:
    with pytest.raises(ScanOutputError, match="object or a list"):
        parse_whatweb_json('["unexpected"]')
