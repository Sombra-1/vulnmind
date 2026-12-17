"""Correlate unambiguous scanner observations by exact service endpoint."""

from collections import defaultdict
from dataclasses import replace
import ipaddress
import re

_SCANNERS = {"nmap", "nessus"}
_SERVICES = {
    "ftp": "ftp", "ssh": "ssh", "telnet": "telnet", "smtp": "smtp",
    "dns": "dns", "domain": "dns", "pop3": "pop3", "imap": "imap",
    "smb": "smb", "microsoft-ds": "smb", "cifs": "smb",
    "ldap": "ldap", "ldaps": "ldaps",
}
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_PRIORITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _key(finding):
    service = _SERVICES.get((finding.service or "").lower())
    if (
        finding.source_tool not in _SCANNERS
        or finding.confidence not in {"scanner-reported", "confirmed"}
        or finding.protocol not in {"tcp", "udp"}
        or not finding.port
        or not service
        or len(finding.cve_ids) != 1
        or not _CVE.fullmatch(finding.cve_ids[0])
    ):
        return None
    host = finding.host.lower().rstrip(".")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        # Hostnames are matched literally, with no IP/hostname alias inference.
        if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host) or host == "unknown":
            return None
    return host, finding.port, finding.protocol, service, finding.cve_ids[0]


def merge_observations(parsed, matched):
    """Merge one observation per scanner while keeping both original records."""
    groups = defaultdict(list)
    for index, (observation, enriched) in enumerate(zip(parsed, matched, strict=True)):
        key = _key(observation)
        if key is not None and enriched.cve_ids == observation.cve_ids:
            groups[key].append(index)

    output = dict(enumerate(matched))
    for indices in groups.values():
        if len(indices) != 2 or {parsed[index].source_tool for index in indices} != _SCANNERS:
            continue
        # Prefer higher reported priority and a supplied remediation on ties.
        primary = max(indices, key=lambda index: (
            _PRIORITY.get(matched[index].priority, 0),
            bool(parsed[index].remediation),
            parsed[index].source_tool == "nessus",
        ))
        secondary = next(index for index in indices if index != primary)
        lead = matched[primary]
        output[indices[0]] = replace(
            lead,
            remediation=lead.remediation or matched[secondary].remediation,
            observations=tuple(sorted((parsed[index] for index in indices),
                                      key=lambda finding: finding.source_tool)),
        )
        del output[indices[1]]
    return list(output.values())
