"""Import findings from Tenable's Nessus v2 XML format."""

import ipaddress
import math
import re
from pathlib import Path
from xml.etree import ElementTree as ET

from vulnmind.parsers.base import BaseParser, Finding, ParseError, make_finding_id, make_timestamp

_ROOT = "NessusClientData_v2"
_ROOT_TAG = re.compile(r"<(?:[\w.-]+:)?NessusClientData_v2(?=[\s/>])")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE)
_PRIORITIES = {"1": "low", "2": "medium", "3": "high", "4": "critical"}


class _ReportTreeBuilder(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ParseError("Nessus reports must not contain a DTD.")


class NessusParser(BaseParser):
    def can_parse(self, file_path: Path, content_preview: str) -> bool:
        # Ignore comments and declarations so their contents cannot claim a format.
        preview = re.sub(r"<!--.*?-->|<\?.*?\?>", "", content_preview, flags=re.DOTALL)
        return bool(_ROOT_TAG.match(preview.lstrip("\ufeff \t\r\n"))
                    or (file_path.suffix.lower() == ".nessus" and _ROOT_TAG.search(preview)))

    def parse(self, file_path: Path, content: str) -> list[Finding]:
        try:
            root = ET.fromstring(content, parser=ET.XMLParser(target=_ReportTreeBuilder()))
        except ET.ParseError as exc:
            raise ParseError(f"Malformed Nessus XML: {exc}") from exc
        if root.tag.rsplit("}", 1)[-1] != _ROOT:
            raise ParseError("Expected a NessusClientData_v2 XML root.")

        ns = root.tag[:-len(_ROOT)]
        findings = []
        seen = {}
        timestamp = make_timestamp()
        for host_node in root.findall(f"{ns}Report/{ns}ReportHost"):
            host = _host_name(host_node, ns)
            if not host:
                continue
            for item in host_node.findall(f"{ns}ReportItem"):
                finding = _parse_item(item, host, ns, file_path, timestamp)
                if finding is None:
                    continue
                # Several instances of one plugin can report different evidence.
                # Keep their contents and preserve the normal ID for the first.
                item.tail = None
                signature = ET.tostring(item, encoding="unicode")
                variants = seen.setdefault(finding.id, set())
                if signature in variants:
                    continue
                if variants:
                    finding.id = make_finding_id(host, finding.port, f"{finding.id}:{signature}")
                variants.add(signature)
                findings.append(finding)
        return findings


def _host_name(node: ET.Element, ns: str) -> str:
    name = (node.get("name") or "").strip()
    if not name:
        for key in ("host-fqdn", "hostname", "host-ip"):
            name = (node.findtext(f"{ns}HostProperties/{ns}tag[@name='{key}']") or "").strip()
            if name:
                break
    try:
        return str(ipaddress.ip_address(name.strip("[]")))
    except ValueError:
        return name


def _parse_item(item: ET.Element, host: str, ns: str, path: Path, timestamp: str) -> Finding | None:
    raw_port = item.get("port", "")
    if not (1 <= len(raw_port) <= 5 and raw_port.isascii() and raw_port.isdecimal()):
        return None
    port = int(raw_port)
    if port > 65535:
        return None

    plugin_id = (item.get("pluginID") or "").strip()
    title = (item.get("pluginName") or "").strip()
    if not plugin_id and not title:
        return None
    title = title or f"Nessus plugin {plugin_id}"
    protocol = (item.get("protocol") or "").strip().lower() if port else ""
    service = (item.get("svc_name") or "").strip().lower() if port else ""
    severity = item.get("severity", "")
    priority = _PRIORITIES.get(severity)
    cves = []
    for node in item.findall(f"{ns}cve"):
        for token in re.split(r"[\s,;]+", node.text or ""):
            if _CVE.fullmatch(token):
                cves.append(token.upper())

    description = (item.findtext(f"{ns}description") or "").strip()
    synopsis = (item.findtext(f"{ns}synopsis") or "").strip()
    output = [node.text for node in item.findall(f"{ns}plugin_output") if node.text]
    evidence = [f"Nessus plugin ID: {plugin_id}"] if plugin_id else []
    evidence.extend(output or [synopsis or description or title])
    return Finding(
        id=make_finding_id(host, port or None, f"nessus:{protocol}:{plugin_id or title}"),
        source_tool="nessus", source_file=str(path), timestamp=timestamp,
        host=host, port=port or None, protocol=protocol or None, service=service or None,
        title=title, description=description or synopsis or title, raw_evidence="\n".join(evidence),
        cve_ids=list(dict.fromkeys(cves)), cvss_score=_cvss(item, ns),
        priority=priority, confidence="scanner-reported" if priority or cves else "weak",
        priority_reason=f"Nessus reported {priority} severity." if priority else None,
        remediation=(item.findtext(f"{ns}solution") or "").strip() or None,
    )


def _cvss(item: ET.Element, ns: str) -> float | None:
    for field in ("cvss4_base_score", "cvss3_base_score", "cvss_base_score"):
        try:
            score = float(item.findtext(f"{ns}{field}", default=""))
        except ValueError:
            continue
        if math.isfinite(score) and 0 <= score <= 10:
            return score
    return None
