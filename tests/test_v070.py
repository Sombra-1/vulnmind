"""Regression coverage for v0.7.0 imports, reports, and evidence merging."""

import json
from pathlib import Path

from click.testing import CliRunner
import pytest

from vulnmind.cli import cli
from vulnmind.parsers import detect_and_parse, load_files
from vulnmind.parsers.base import ParseError
from vulnmind.parsers.nessus import NessusParser

FIXTURES = Path(__file__).resolve().parent


@pytest.fixture
def nmap_scan(tmp_path):
    path = tmp_path / "nmap.xml"
    path.write_text("""<nmaprun><host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="gateway.example"/></hostnames>
    <ports><port portid="22" protocol="tcp"><state state="open"/><service name="ssh"/>
    <script id="example-vuln" output="VULNERABLE CVE-2099-1234: nmap evidence"/>
    </port></ports></host></nmaprun>""")
    return path


def test_nessus_import_preserves_scanner_metadata_and_host_scope(tmp_path):
    renamed = tmp_path / "inventory.xml"
    renamed.write_bytes((FIXTURES / "sample_nessus.nessus").read_bytes())
    ssh, inventory = detect_and_parse(renamed)
    assert (ssh.host, ssh.port, ssh.protocol, ssh.service) == ("gateway.example", 22, "tcp", "ssh")
    assert ssh.cve_ids == ["CVE-2099-1234"]
    assert ssh.cvss_score == 7.5
    assert ssh.remediation == "Apply the vendor update."
    assert ssh.priority == "high"
    assert "Observed value: 1 < 2" in ssh.raw_evidence
    assert (inventory.host, inventory.port, inventory.protocol) == ("2001:db8::1", None, None)
    assert (inventory.priority, inventory.confidence) == (None, "weak")


def test_nessus_validates_cves_scores_ports_and_duplicate_plugin_items():
    row = """<ReportItem port="53" protocol="udp" severity="2" pluginID="19">
      <cve>incorrect-CVE-2099-2222, cve-2099-12345678</cve>
      <description>CVE-2099-9999 is related.</description>
      <cvss4_base_score>NaN</cvss4_base_score><cvss3_base_score>11</cvss3_base_score>
      <cvss_base_score>0</cvss_base_score><plugin_output>one</plugin_output>
    </ReportItem>"""
    xml = '<NessusClientData_v2><Report><ReportHost name="192.0.2.11">'
    xml += row + "\n" + row + row.replace(">one<", ">two<") + row.replace('port="53"', 'port="65536"')
    xml += "</ReportHost></Report></NessusClientData_v2>"
    findings = NessusParser().parse(Path("sample.nessus"), xml)
    assert len(findings) == 2
    assert findings[0].id != findings[1].id
    assert findings[0].cve_ids == ["CVE-2099-12345678"]
    assert findings[0].cvss_score == 0.0
    assert findings[1].raw_evidence.endswith("two")


def test_nessus_rejects_unexpected_xml_document_types():
    parser = NessusParser()
    xml = "<!DOCTYPE NessusClientData_v2><NessusClientData_v2/>"
    with pytest.raises(ParseError, match="DTD"):
        parser.parse(Path("sample.nessus"), xml)


def test_nessus_detects_utf16_xml(tmp_path):
    source = tmp_path / "inventory.xml"
    original = (FIXTURES / "sample_nessus.nessus").read_text(encoding="utf-8")
    source.write_text(original.replace('encoding="UTF-8"', 'encoding="UTF-16"'), encoding="utf-16")
    findings = detect_and_parse(source)
    assert [finding.host for finding in findings] == ["gateway.example", "2001:db8::1"]


def test_nessus_keeps_distinct_observations_across_reports(tmp_path):
    source = FIXTURES / "sample_nessus.nessus"
    variant = tmp_path / "variant.nessus"
    original = source.read_text(encoding="utf-8")
    variant.write_text(original.replace("Observed value: 1", "Observed value: 3"), encoding="utf-8")

    forward = load_files([source, variant])
    backward = load_files([variant, source])
    assert len(forward) == len(backward) == 3
    assert {item.raw_evidence: item.id for item in forward} == {
        item.raw_evidence: item.id for item in backward
    }
    assert len({item.id for item in forward}) == 3


def test_input_symlink_does_not_make_cross_tool_merge_ambiguous(tmp_path, nmap_scan):
    alias = tmp_path / "alias.xml"
    alias.symlink_to(nmap_scan)
    result = CliRunner().invoke(cli, [
        "analyze", str(nmap_scan), str(alias), str(FIXTURES / "sample_nessus.nessus"),
        "--deduplicate", "--format", "json",
    ])
    assert result.exit_code == 0, result.output
    merged, informational = json.loads(result.stdout)
    assert {item["source_tool"] for item in merged["observations"]} == {"nmap", "nessus"}
    assert informational["port"] is None


def test_optional_merge_keeps_original_observations_and_default_json(nmap_scan, tmp_path):
    scans = [str(nmap_scan), str(FIXTURES / "sample_nessus.nessus")]
    runner = CliRunner()
    base = runner.invoke(cli, ["analyze", *scans, "--format", "json"])
    assert base.exit_code == 0, base.output
    assert len(json.loads(base.stdout)) == 3
    assert all("observations" not in finding for finding in json.loads(base.stdout))

    report = tmp_path / "report.html"
    args = ["analyze", *scans, "--deduplicate", "--format", "json", "--report", "html", "--output", str(report)]
    result = runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    merged, informational = json.loads(result.stdout)
    assert merged["priority"] == "high"
    assert merged["cve_ids"] == ["CVE-2099-1234"]
    assert {item["source_tool"] for item in merged["observations"]} == {"nmap", "nessus"}
    assert "observations" not in informational
    assert all("observations" not in item for item in merged["observations"])
    assert {"nmap.xml", "sample_nessus.nessus"} == {Path(item["source_file"]).name for item in merged["observations"]}
    html = report.read_text()
    assert "nmap evidence" in html
    assert "Observed value: 1 &lt; 2" in html

    pdf = tmp_path / "report.pdf"
    result = runner.invoke(cli, ["analyze", *scans, "--deduplicate", "--format", "json",
                                 "--report", "pdf", "--output", str(pdf)])
    assert result.exit_code == 0, result.output
    assert pdf.read_bytes().startswith(b"%PDF-")


@pytest.mark.parametrize(("old", "new"), [
    ("gateway.example", "other.example"),
    ('protocol="tcp"', 'protocol="udp"'),
    ('port="22"', 'port="23"'),
    ('svc_name="ssh"', 'svc_name="https"'),
    ("<cve>CVE-2099-1234</cve>", "<cve>CVE-2099-1234 CVE-2099-9876</cve>"),
])
def test_deduplication_keeps_mismatched_scopes_separate(tmp_path, nmap_scan, old, new):
    scan = tmp_path / "other.nessus"
    scan.write_text((FIXTURES / "sample_nessus.nessus").read_text().replace(old, new))
    result = CliRunner().invoke(cli, ["analyze", str(nmap_scan), str(scan), "--deduplicate", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert len(json.loads(result.stdout)) == 3


def test_deduplication_keeps_ambiguous_reports_separate(tmp_path, nmap_scan):
    scan = tmp_path / "alternative.xml"
    scan.write_text(nmap_scan.read_text().replace("nmap evidence", "another observation"))
    result = CliRunner().invoke(cli, [
        "analyze", str(nmap_scan), str(scan), str(FIXTURES / "sample_nessus.nessus"),
        "--deduplicate", "--format", "json",
    ])
    assert result.exit_code == 0, result.output
    assert len(json.loads(result.stdout)) == 4


def test_sarif_records_rule_level_and_network_scope(nmap_scan, monkeypatch):
    def unexpected_update():
        pytest.fail("SARIF mode must skip release checks")

    monkeypatch.setattr("vulnmind.updater.start_check", unexpected_update)
    result = CliRunner().invoke(cli, [
        "analyze", str(nmap_scan), str(FIXTURES / "sample_nessus.nessus"),
        "--deduplicate", "--format", "sarif",
    ])
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert document["version"] == "2.1.0"
    run, = document["runs"]
    finding = run["results"][0]
    assert finding["ruleId"] in {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert finding["ruleId"] == "CVE-2099-1234"
    assert finding["level"] == "error"
    location, = finding["locations"]
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "gateway.example:22/tcp"
    assert "physicalLocation" not in location
    assert finding["properties"]["scanners"] == ["nessus", "nmap"]
    assert "vulnmindFinding/v1" in finding["partialFingerprints"]
    assert str(nmap_scan.parent) not in result.stdout


def test_empty_sarif_and_html_and_structured_error_handling(tmp_path):
    source = tmp_path / "empty.nessus"
    source.write_text("<NessusClientData_v2/>")
    report = tmp_path / "report.html"
    runner = CliRunner()
    args = ["analyze", str(source), "--format", "sarif", "--report", "html", "--output"]
    result = runner.invoke(cli, [*args, str(report)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["runs"][0]["results"] == []
    assert "No findings were extracted" in report.read_text()

    alias = tmp_path / "input-alias"
    alias.hardlink_to(source)
    result = runner.invoke(cli, [*args, str(alias)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "overwrite an input" in result.stderr
    assert source.read_text() == "<NessusClientData_v2/>"

    source.write_text("<NessusClientData_v2>")
    result = runner.invoke(cli, [*args, str(report)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "Malformed Nessus XML" in result.stderr


def test_html_escapes_scanner_content_and_handles_invalid_unicode(tmp_path):
    scan = tmp_path / "nuclei.jsonl"
    scan.write_text(json.dumps({
        "template-id": "example\ud800",
        "info": {"name": "<script>example</script>", "description": "<img src=x>"},
        "matched-at": "https://example.test/",
        "extracted-results": ["<iframe>unsafe</iframe>"],
    }))
    report = tmp_path / "report.html"
    result = CliRunner().invoke(cli, ["analyze", str(scan), "--format", "json", "--report", "html", "--output", str(report)])
    assert result.exit_code == 0, result.output
    html = report.read_text()
    for tag in ("script", "img", "iframe"):
        assert f"<{tag}" not in html
        assert f"&lt;{tag}" in html
    assert "example\ufffd" in html


def test_nuclei_skips_unrelated_objects_and_recovers_after_oversized_numbers(tmp_path):
    source = tmp_path / "scan.jsonl"
    valid = json.dumps({"template-id": "inventory", "host": "example.test"})
    oversized = '{"nonsense": ' + "1" * 5000 + "}"
    source.write_text('{"metadata":"not a scanner finding"}\n' + valid + "\n" + oversized)
    finding, = detect_and_parse(source)
    assert finding.host == "example.test"
    assert finding.title == "inventory"
