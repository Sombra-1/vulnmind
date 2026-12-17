"""Export network observations using the SARIF 2.1.0 logical location model."""

from vulnmind import __version__
from vulnmind.parsers.base import Finding, format_target

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def build_sarif(findings: list[Finding]) -> dict:
    rules = {}
    results = []
    for finding in findings:
        if len(finding.cve_ids) == 1:
            rule_id = finding.cve_ids[0]
            rule_title = rule_id
        else:
            rule_id = f"vulnmind/{finding.source_tool}/observation"
            rule_title = f"{finding.source_tool} observation"
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": rule_title}})

        endpoint = format_target(finding.host, finding.port)
        if finding.protocol:
            endpoint += f"/{finding.protocol}"
        properties = {
            "host": finding.host,
            "scanner": finding.source_tool,
            "confidence": finding.confidence,
            "cveIds": finding.cve_ids,
        }
        for key, value in (
            ("port", finding.port), ("protocol", finding.protocol), ("service", finding.service),
            ("priority", finding.priority), ("cvssScore", finding.cvss_score),
            ("remediation", finding.remediation),
        ):
            if value is not None:
                properties[key] = value

        observations = finding.observations or (finding,)
        if finding.observations:
            properties["scanners"] = [observation.source_tool for observation in observations]
        # Scanner-derived identities contain neither local paths nor timestamps.
        fingerprint = ",".join(f"{item.source_tool}:{item.id}" for item in observations)
        results.append({
            "ruleId": rule_id,
            "level": _LEVEL.get(finding.priority, "note"),
            "message": {"text": f"{finding.title}\n\n{finding.description}".rstrip()},
            "locations": [{"logicalLocations": [{"fullyQualifiedName": endpoint, "kind": "networkEndpoint"}]}],
            "partialFingerprints": {"vulnmindFinding/v1": fingerprint},
            "properties": properties,
        })
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "VulnMind", "semanticVersion": __version__, "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
