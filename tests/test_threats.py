import json

from conftest import make_item, make_llm

from intel_desk.analyst import Analyst
from intel_desk.models import Finding, Link, Plan, Quote, Report, Task, Trace
from intel_desk.output import save
from intel_desk.software import Software
from intel_desk.threats import attack, defang, navigator, stix, technique, traces
from intel_desk.vulnerabilities import Vulnerability

QUOTE = "The stealer FrostLeaf came through a poisoned npm package on Monday"
HASH = "a" * 64


def make_report(**more):
    item = make_item(1, f"{QUOTE}. It talked to bad[.]example.")
    finding = Finding(1, QUOTE, "fact", "", "moderate", "", [Quote(1, QUOTE)], [], number=1)
    plan = Plan("Attack", ["What?"], ["npm"], [], cyber=True)
    return Report(Task("t", **more), plan, "model", [item], findings=[finding])


def test_techniques_must_exist_under_that_name():
    name, tactics = technique("T1195.002", "Compromise Software Supply Chain")
    assert name == "Supply Chain Compromise: Compromise Software Supply Chain"
    assert tactics == ["Initial Access"]
    assert technique("T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain")
    assert technique("T1195.002", "Phishing") is None and technique("T9999", "Phishing") is None
    assert "MITRE Corporation" in attack()["copyright"]


def test_only_disarmed_addresses_are_traces():
    text = (
        "Read more at news.example.com or https://vendor.example/post. The malware used "
        "cdn.bad-site[.]com, hxxps://drop[.]evil[.]io/a.js and 8.8.4[.]4, but not 10.0.0[.]1. "
        f"Its hash is {HASH.upper()}, from commit {'b' * 40}."
    )
    found = [(t.kind, t.value) for t in traces([make_item(1, text), make_item(2, text)])]
    assert found == [
        ("url", "https://drop.evil.io/a.js"),
        ("ipv4", "8.8.4.4"),
        ("domain", "cdn.bad-site.com"),
        ("sha256", HASH),
    ]
    assert traces([make_item(1, text), make_item(2, text)])[0].items == [1, 2]
    assert defang("https://drop.evil.io/a.js") == "hxxps://drop[.]evil[.]io/a[.]js"


def test_the_model_can_only_name_what_exists_and_is_mentioned():
    report = make_report()
    supply = {"id": "T1195.002", "name": "Compromise Software Supply Chain", "why": "npm"}
    answer = {
        "techniques": [
            {**supply, "findings": [1, 7]},
            {"id": "T1003", "name": "Invented", "findings": [1], "why": ""},
            {"id": "T1566", "name": "Phishing", "findings": [7], "why": ""},
        ],
        "names": [
            {"name": "FrostLeaf", "kind": "malware", "findings": [1]},
            {"name": "Lazarus", "kind": "actor", "findings": [1]},
        ],
    }
    Analyst(make_llm([answer])).link(report, report.findings)
    links = report.threats.links
    assert [(x.kind, x.id or x.name, x.findings) for x in links] == [
        ("technique", "T1195.002", [1]),
        ("malware", "FrostLeaf", [1]),
    ]
    assert report.left_out == 2


def test_exports(tmp_path):
    report = make_report(software=(Software("nginx", "1.30.2", True),))
    report.findings[0].statement += " and used CVE-2026-1"
    report.threats.links = [
        Link("technique", "Phishing", [1], "T1566", "Mail"),
        Link("malware", "FrostLeaf", [1]),
    ]
    report.threats.traces = [Trace("domain", "bad.example", [1])]
    vulnerability = Vulnerability("CVE-2026-1", "nginx", "1.30.2", True, "affected", "=Text")
    report.threats.vulnerabilities = [vulnerability]
    bundle = stix(report)
    kinds = [o["type"] for o in bundle["objects"]]
    assert sorted(kinds) == [
        "attack-pattern",
        "identity",
        "indicator",
        "malware",
        "marking-definition",
        "note",
        "report",
        "vulnerability",
    ]
    text = json.dumps(bundle)
    assert "TLP:AMBER" in text and "1.30.2" not in text  # Never who has which version.
    ids = {o["id"] for o in bundle["objects"]}
    note, whole = (next(o for o in bundle["objects"] if o["type"] == k) for k in ("note", "report"))
    assert len(note["object_refs"]) == 3 and set(whole["object_refs"]) <= ids
    assert stix(report) == bundle
    assert navigator(report)["techniques"][0]["techniqueID"] == "T1566"

    names = {path.name for path in save(report, tmp_path)}
    assert {"stix.json", "attack-layer.json", "vulnerabilities.csv"} <= names
    page = (tmp_path / "report.html").read_text()
    assert "TLP:AMBER" in page and "bad[.]example" in page and "CVE-2026-1" in page
    assert "'=Text" in (tmp_path / "vulnerabilities.csv").read_text("utf-8-sig")
    text = (tmp_path / "report.md").read_text()
    assert "techniques/T1566" in text and "| nginx | 1.30.2 | yes | Not rated yet: 1 |" in text


def test_a_report_on_another_subject_has_no_threat_files(tmp_path):
    report = make_report()
    report.plan.cyber = False
    assert "stix.json" not in {path.name for path in save(report, tmp_path)}
