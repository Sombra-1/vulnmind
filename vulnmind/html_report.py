"""Write a self-contained HTML report with literal scanner evidence."""

from collections import Counter
from html import escape
from pathlib import Path

from vulnmind._atomic import write_text
from vulnmind.parsers.base import Finding, format_target

_PRIORITIES = ("critical", "high", "medium", "low", "unrated")
_HEADER = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>VulnMind findings</title>
<style>
:root { color-scheme: light dark; font: 100%/1.55 system-ui, sans-serif; }
body { max-width: 72rem; margin: 2rem auto; padding: 0 1rem; overflow-wrap: anywhere; }
article { border: 1px solid GrayText; border-radius: .5rem; padding: 1rem; margin: 1rem 0; }
h1, h2 { line-height: 1.2; }
h2 { margin-top: 0; }
dt { font-weight: bold; }
dd { margin: 0 0 .4rem; }
pre, .prose { white-space: pre-wrap; }
summary { cursor: pointer; }
</style>
</head>
<body><main>
<h1>VulnMind findings</h1>
"""


def generate_html(findings: list[Finding], output_path: str) -> None:
    counts = Counter(finding.priority for finding in findings)
    counts["unrated"] += counts.pop(None, 0)
    parts = [_HEADER]
    if findings:
        summary = " · ".join(f"{counts[priority]} {priority}" for priority in _PRIORITIES)
        parts.append(f"<p>{len(findings)} total · {summary}</p>")
        parts.extend(_finding_html(finding) for finding in findings)
    else:
        parts.append("<p>No findings were extracted.</p>")
    parts.append("</main></body></html>\n")
    write_text(Path(output_path), "\n".join(parts))


def _finding_html(finding: Finding) -> str:
    fields = [
        ("Target", format_target(finding.host, finding.port)),
        ("Protocol", finding.protocol),
        ("Service", finding.service),
        ("Priority", finding.priority or "unrated"),
        ("Confidence", finding.confidence),
        ("CVEs", ", ".join(finding.cve_ids)),
        ("CVSS", str(finding.cvss_score) if finding.cvss_score is not None else None),
        ("Priority reason", finding.priority_reason),
    ]
    sections = [
        ("Description", finding.description),
        ("Analysis", finding.ai_explanation),
        ("Remediation", finding.remediation),
    ]
    parts = [f"<article><h2>{escape(finding.title)}</h2><dl>"]
    parts.extend(f"<dt>{label}</dt><dd>{escape(value)}</dd>" for label, value in fields if value)
    parts.append("</dl>")
    parts.extend(
        f'<h3>{label}</h3><p class="prose">{escape(value)}</p>' for label, value in sections if value
    )
    for observation in finding.observations or (finding,):
        source = f"{observation.source_tool} · {Path(observation.source_file).name}"
        parts.append(
            f"<details><summary>Evidence from {escape(source)}</summary>"
            f"<pre>{escape(observation.raw_evidence)}</pre></details>"
        )
    parts.append("</article>")
    return "\n".join(parts)
