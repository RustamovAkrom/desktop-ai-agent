"""Strict parsers for machine-readable scanner output."""

import json
import xml.etree.ElementTree as ET
from typing import Any


class ScanOutputError(ValueError):
    """Raised when scanner output is missing, truncated or malformed."""


def parse_nmap_xml(output: str) -> dict[str, Any]:
    if not output.strip():
        raise ScanOutputError("Nmap returned no XML output")
    try:
        root = ET.fromstring(output)
    except ET.ParseError as exc:
        raise ScanOutputError("Nmap returned invalid or incomplete XML") from exc
    if root.tag != "nmaprun":
        raise ScanOutputError("Unexpected Nmap XML root element")

    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        addresses = [
            {"address": node.get("addr"), "type": node.get("addrtype")}
            for node in host.findall("address")
        ]
        hostnames = [
            node.get("name")
            for node in host.findall("./hostnames/hostname")
            if node.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            service = port.find("service")
            ports.append(
                {
                    "protocol": port.get("protocol"),
                    "port": int(port.get("portid", "0")),
                    "state": state.get("state") if state is not None else None,
                    "reason": state.get("reason") if state is not None else None,
                    "service": service.get("name") if service is not None else None,
                    "product": service.get("product") if service is not None else None,
                    "version": service.get("version") if service is not None else None,
                    "extra_info": service.get("extrainfo") if service is not None else None,
                }
            )
        hosts.append(
            {
                "status": status.get("state") if status is not None else "unknown",
                "addresses": addresses,
                "hostnames": hostnames,
                "ports": ports,
            }
        )

    return {
        "scanner": "nmap",
        "version": root.get("version"),
        "hosts_scanned": len(hosts),
        "hosts": hosts,
    }


def parse_httpx_jsonl(output: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    fields = (
        "timestamp",
        "url",
        "input",
        "scheme",
        "host",
        "port",
        "status_code",
        "title",
        "webserver",
        "content_type",
        "content_length",
        "host_ip",
        "tech",
    )
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ScanOutputError(
                f"HTTPX returned invalid JSON on output line {line_number}"
            ) from exc
        if not isinstance(item, dict):
            raise ScanOutputError("HTTPX JSONL entries must be objects")
        results.append({key: item[key] for key in fields if key in item})
    return results


def parse_whatweb_json(output: str) -> list[dict[str, Any]]:
    if not output.strip():
        return []
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ScanOutputError("WhatWeb returned invalid JSON") from exc
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise ScanOutputError("WhatWeb JSON must contain an object or a list of objects")

    results: list[dict[str, Any]] = []
    for item in payload:
        plugins = item.get("plugins", {})
        if not isinstance(plugins, dict):
            plugins = {}
        results.append(
            {
                "target": item.get("target"),
                "http_status": item.get("http_status"),
                "title": item.get("title"),
                "plugins": plugins,
            }
        )
    return results
