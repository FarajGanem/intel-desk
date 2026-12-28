"""Techniques, names and technical traces in a report on digital threats, in standard formats."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import uuid
from functools import cache
from pathlib import Path

from .models import Item, Report, Trace, Update

DATA = Path(__file__).parent / "data" / "attack.json"
MAX_TRACES = 100
MAX_STATED = 3000
NAMESPACE = uuid.UUID("7d1b1a8e-6f5e-5d0b-9d3c-0c9b0c6f2a11")
CONFIDENCE = {"low": 15, "moderate": 50, "high": 85}  # the scale in appendix A of STIX 2.1
TLP = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
}
TLP_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"

DOT = r"\s?(?:\[\.\]|\(\.\)|\[dot\]|\(dot\))\s?"
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(
    rf"(?<![\w.@-])({LABEL}(?:(?:{DOT}|\.){LABEL})*{DOT}[a-z][a-z0-9-]{{1,20}})", re.I
)
URL = re.compile(
    r"\bhxxps?(?:://|\[:\]//|\[://\])(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|[^\s\"'<>()\[\],;])+", re.I
)
IP = re.compile(rf"(?<![\d.])(\d{{1,3}}(?:(?:{DOT}|\.)\d{{1,3}}){{3}})(?![\d.])", re.I)
SHA256 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.I)


@cache
def attack() -> dict:
    """MITRE ATT&CK technique numbers with their names and tactics."""
    return json.loads(DATA.read_text(encoding="utf-8"))


def technique(number: str, name: str) -> tuple[str, list[str]] | None:
    """The official name and tactics, when the number and the name belong together."""
    entry = attack()["techniques"].get(number)
    if not entry:
        return None
    given = name.casefold().split(":")[-1].strip()  # "Phishing: Spearphishing Link" is common.
    if given != entry[0].casefold():
        return None
    parent = attack()["techniques"].get(number.split(".")[0])
    full = f"{parent[0]}: {entry[0]}" if "." in number and parent else entry[0]
    return full, [attack()["tactics"][key] for key in entry[1]]


# Traces


def refang(text: str) -> str:
    text = re.sub(DOT, ".", text, flags=re.I)
    return re.sub(r"^hxxp(s?)(?:\[:\]//|\[://\]|://)", r"http\1://", text, flags=re.I)


def defang(value: str) -> str:
    return re.sub(r"^http", "hxxp", value).replace(".", "[.]")


def traces(items: list[Item]) -> list[Trace]:
    """Addresses that a source wrote in a disarmed form such as example[.]com, and SHA-256 values.

    Writers disarm an address because it is harmful. An ordinary address in a text is not listed.
    """
    found: dict[tuple[str, str], Trace] = {}

    def add(kind: str, value: str, number: int) -> None:
        entry = found.setdefault((kind, value), Trace(kind, value, []))
        if number not in entry.items:
            entry.items.append(number)

    for item in items:
        text = item.text
        for match in URL.finditer(text):
            add("url", refang(match[0]).rstrip(".,:"), item.number)
        text = URL.sub(" ", text)
        for match in IP.finditer(text):
            value = refang(match[1])
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if value != match[1] and address.is_global:
                add("ipv4", value, item.number)
        for match in DOMAIN.finditer(IP.sub(" ", text)):
            add("domain", refang(match[1]).casefold(), item.number)
        for match in SHA256.finditer(text):
            add("sha256", match[0].casefold(), item.number)
    return list(found.values())[:MAX_TRACES]


# STIX 2.1


def stix(report: Report | Update) -> dict:
    """The report as a STIX 2.1 bundle, for platforms such as OpenCTI and MISP.

    The software list is left out. The bundle says which vulnerabilities matter, not who has them.
    """
    now = f"{report.created.astimezone(dt.UTC):%Y-%m-%dT%H:%M:%S}.000Z"
    level = "amber" if report.task.software else "clear"
    items = {item.number: item for item in report.items}
    author = _id("identity", "intel-desk")
    base = {"spec_version": "2.1", "created": now, "modified": now}
    own = base | {"created_by_ref": author, "object_marking_refs": [TLP[level]]}
    objects: dict[str, dict] = {}

    def add(kind: str, key: str, **more) -> str:
        name = _id(kind, key)
        objects.setdefault(name, {"type": kind, "id": name, **own, **more})
        return name

    by_finding: dict[int, list[str]] = {}
    for link in report.threats.links:
        if link.kind == "technique":
            url = f"https://attack.mitre.org/techniques/{link.id.replace('.', '/')}"
            source = {"source_name": "mitre-attack", "external_id": link.id, "url": url}
            made = add("attack-pattern", link.id, name=link.name, external_references=[source])
        elif link.kind == "actor":
            made = add("threat-actor", link.name.casefold(), name=link.name)
        elif link.kind == "malware":
            made = add("malware", link.name.casefold(), name=link.name, is_family=True)
        else:
            made = add("tool", link.name.casefold(), name=link.name)
        for number in link.findings:
            by_finding.setdefault(number, []).append(made)

    for one in report.threats.vulnerabilities:
        if not one.id.startswith("CVE-"):
            continue
        source = {"source_name": "cve", "external_id": one.id, "url": one.url}
        text = one.text[:MAX_STATED]
        add("vulnerability", one.id, name=one.id, description=text, external_references=[source])
    for trace in report.threats.traces:
        value = trace.value.replace("\\", "\\\\").replace("'", "\\'")
        path = {
            "domain": "domain-name:value",
            "url": "url:value",
            "ipv4": "ipv4-addr:value",
            "sha256": "file:hashes.'SHA-256'",
        }[trace.kind]
        add(
            "indicator",
            trace.value,
            name=f"{trace.kind} named in {items[trace.items[0]].source}",
            description="Named in a public report. Not verified.",
            indicator_types=["unknown"],
            confidence=CONFIDENCE["low"],
            pattern=f"[{path} = '{value}']",
            pattern_type="stix",
            valid_from=now,
            external_references=[_source(items[n]) for n in trace.items if items[n].url],
        )

    known = dict(objects)
    findings = (
        [change.finding for change in report.changes if change.kind != "passage"]
        if isinstance(report, Update)
        else [f for f in report.findings if f.kind != "excerpt"]
    )
    for finding in findings:
        cited = list(dict.fromkeys(q.item for q in finding.evidence))
        about = list(dict.fromkeys(by_finding.get(finding.number, [])))
        about += [
            name
            for name, entry in known.items()
            if entry["type"] == "vulnerability" and entry["name"] in finding.statement
        ]
        add(
            "note",
            f"{report.created}-{finding.number}",
            abstract=f"Finding {finding.number}",
            content=finding.statement,
            confidence=CONFIDENCE[finding.confidence],
            object_refs=about or [author],
            external_references=[_source(items[n]) for n in cited if items[n].url],
        )

    summary = "\n".join(point.text for point in getattr(report, "summary", []))
    title = {"name": report.plan.title, "description": summary or report.task.text}
    add(
        "report",
        f"{report.plan.title}-{report.created}",
        **title,
        published=now,
        report_types=["threat-report"],
        object_refs=list(objects) or [author],
    )
    head = [
        {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": TLP[level],
            "created": "2022-10-01T00:00:00.000Z",
            "name": f"TLP:{level.upper()}",
            "extensions": {
                TLP_EXTENSION: {"extension_type": "property-extension", "tlp_2_0": level}
            },
        },
        {
            "type": "identity",
            "id": author,
            **base,
            "name": "Intel Desk",
            "identity_class": "system",
        },
    ]
    return {
        "type": "bundle",
        "id": _id("bundle", f"{report.plan.title}-{report.created}"),
        "objects": head + list(objects.values()),
    }


def _id(kind: str, key: str) -> str:
    """The same thing gets the same id in every report, so that platforms can merge them."""
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind} {key}')}"


def _source(item: Item) -> dict:
    return {"source_name": item.source, "url": item.url, "description": item.title[:200]}


# ATT&CK Navigator


def navigator(report: Report | Update) -> dict:
    """A layer that colours the techniques in the ATT&CK Navigator."""
    used = [link for link in report.threats.links if link.kind == "technique"]
    return {
        "name": report.plan.title,
        "versions": {
            "attack": attack()["version"].split(".")[0],
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": f"Made by Intel Desk on {report.created:%Y-%m-%d}. Score: findings that "
        "mention the technique.",
        "techniques": [
            {"techniqueID": t.id, "score": len(t.findings), "comment": t.why, "enabled": True}
            for t in used
        ],
        "gradient": {
            "colors": ["#cfe5dc", "#1f4d3f"],
            "minValue": 0,
            "maxValue": max((len(t.findings) for t in used), default=1),
        },
    }
