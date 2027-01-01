"""Writes a report as a web page, Markdown, a source list for Excel, and raw evidence."""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

from .competitors import Rival
from .grading import LIKELIHOOD
from .labels import LABELS
from .lookalikes import Impersonation
from .models import Report, Update
from .relations import COLOURS, svg
from .rumours import Trail
from .threats import attack, defang, navigator, stix
from .vendors import sentence
from .vulnerabilities import URGENCY, by_product

MAX_ROWS = 25  # vulnerabilities on the page. The table for Excel has all of them.
VULNERABILITY_COLUMNS = (
    "id software version urgency days forensic_triage status exploited ransomware automatable "
    "total_control estimated cvss epss fixed published url text"
)
PRICE_COLUMNS = (
    "company plan kind amount currency period unit news before before_currency before_kind "
    "compared_with checked quote url"
)
SPREAD_COLUMNS = (
    "when source title url stance official basis parent via named archived reliability difference "
    "quote"
)
LOOKALIKE_COLUMNS = (
    "level domain shown target how registered registrar abuse mail site parked unread named login "
    "leads_home news before checked"
)
CONNECTION_COLUMNS = (
    "number source source_kind relation target target_kind stance publishers quote url"
)
VENDOR_COLUMNS = "company domain area kind level date text url"
JOB_COLUMNS = "company title department location opened news url"
TEMPLATES = Path(__file__).parent / "templates"
COLUMNS = "number source title url published collected reliability repeats sha256"
BROWSERS = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def _view(report: Report | Update) -> dict:
    labels = LABELS[report.task.language]
    items = {item.number: item for item in report.items}
    products = by_product(report.threats.vulnerabilities, list(report.task.software))

    def note(text: str) -> str:
        kind, _, detail = text.partition(":")
        return labels["notes"][kind].format(detail=detail).strip()

    return {
        "r": report,
        "t": labels,
        "items": items,
        "note": note,
        "is_update": isinstance(report, Update),
        "rows": MAX_ROWS,
        "urgency": URGENCY,
        "products": [p for p in products if p.counts or not p.is_package],
        "clean_packages": sum(p.is_package and not p.counts for p in products),
        "tactics": lambda number: ", ".join(
            attack()["tactics"][key] for key in attack()["techniques"][number][1]
        ),
        "defang": defang,
        "fact": lambda record: sentence(record, labels),
        "picture": lambda: Markup(svg(report.network, labels["entity_kinds"], labels["network"])),
        "colours": COLOURS,
        "percentage": _percentage,
        "percent": LIKELIHOOD,
        "origins": len({item.origin for item in report.items if not item.same_as}),
        "link": lambda url: url if url.startswith(("https://", "http://")) else "",
        "grade": lambda f: "".join(
            (min(items[q.item].reliability for q in f.evidence), str(f.credibility))
        ),
    }


def _percentage(share: float) -> str:
    return "<1%" if share < 0.01 else ">99%" if share > 0.99 else f"{share:.0%}"


def _markdown(text: object) -> str:
    """One line, without characters that Markdown would turn into a link, image or HTML.

    Quotes can contain harmful addresses, and many viewers make every address clickable.
    """
    line = re.sub(r"\bhttp(s?)://", r"hxxp\1://", " ".join(str(text).split()))
    special = {char: f"\\{char}" for char in "\\`*_[]<>|"} | {"&": "&amp;"}
    return line.translate(str.maketrans(special))


def render(report: Report | Update, name: str) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=lambda template: bool(template) and template.endswith(".html"),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["md"] = _markdown
    return env.get_template(name).render(_view(report))


def _cell(value: object) -> str:
    """Excel runs cells that start with these characters as formulas."""
    text = str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def save(report: Report | Update, folder: Path) -> list[Path]:
    kind = "update" if isinstance(report, Update) else "report"
    html, markdown = folder / "report.html", folder / "report.md"
    html.write_text(render(report, f"{kind}.html"), encoding="utf-8")
    markdown.write_text(render(report, f"{kind}.md"), encoding="utf-8")

    table = folder / "sources.csv"
    with table.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(COLUMNS.split())
        for i in report.items:
            row = [i.number, i.source, i.title, i.url, i.published or "", i.collected]
            writer.writerow(map(_cell, [*row, i.reliability, i.same_as or "", i.sha256]))

    evidence = folder / "evidence.json"
    data = {
        "task": asdict(report.task),
        "plan": asdict(report.plan),
        "engine": report.engine,
        "created": report.created.isoformat(),
        "limits": report.limits,
        "items": [item.as_json() for item in report.items],
    }
    if isinstance(report, Update):
        data["changes"] = [asdict(c) for c in report.changes]
    else:
        data["findings"] = [asdict(f) for f in report.findings]
    text = json.dumps(data, ensure_ascii=False, indent=1, default=str)
    evidence.write_text(text, encoding="utf-8")
    made = [html, markdown, table, evidence]
    if report.trail and report.trail.appearances:
        made.append(_save_trail(report.trail, folder / "spread.csv"))
    if any(one.found for one in report.impersonation):
        made.append(_save_lookalikes(report.impersonation, folder / "lookalikes.csv"))
    if isinstance(report, Report) and report.network and report.network.relations:
        made += _save_network(report, folder)
    if report.checks:
        made.append(_save_vendors(report, folder / "vendors.csv"))
    if report.rivals:
        made += _save_rivals(report.rivals, folder)
    if report.threats.vulnerabilities:
        made.append(_save_vulnerabilities(report, folder / "vulnerabilities.csv"))
    if report.plan.cyber and report.assessed or report.threats.vulnerabilities:
        extra = {"stix.json": stix(report), "attack-layer.json": navigator(report)}
        for name, content in extra.items():
            if name == "stix.json" or content["techniques"]:
                made.append(folder / name)
                made[-1].write_text(json.dumps(content, ensure_ascii=False, indent=1), "utf-8")
    return made


def _save_vulnerabilities(report: Report | Update, path: Path) -> Path:
    t = LABELS[report.task.language]
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(VULNERABILITY_COLUMNS.split())
        for v in report.threats.vulnerabilities:
            days, triage = v.deadline
            row = [v.id, v.software, v.version, t["urgency"][v.urgency], days, triage, v.status]
            row += [v.exploited, v.ransomware, v.automatable, v.total, v.estimated, v.cvss, v.epss]
            row += [v.fixed, v.published, v.url, v.text]
            writer.writerow(_cell("" if value is None else value) for value in row)
    return path


def _save_rivals(rivals: list[Rival], folder: Path) -> list[Path]:
    prices, jobs = [], []
    for c in rivals:
        for p in c.prices:
            row = [c.name, p.plan, p.kind, p.amount, p.currency, p.period, p.unit, p.news]
            before = (
                [p.before.amount, p.before.currency, p.before.kind] if p.before else ["", "", ""]
            )
            prices.append([*row, *before, c.compared_with, c.checked, p.quote, c.price_page])
        for j in [*c.jobs, *c.closed]:
            jobs.append([c.name, j.title, j.department, j.location, j.opened, j.news, j.url])
    made = []
    for name, columns, rows in (
        ("prices.csv", PRICE_COLUMNS, prices),
        ("jobs.csv", JOB_COLUMNS, jobs),
    ):
        if rows:
            made.append(folder / name)
            with made[-1].open("w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(columns.split())
                writer.writerows([_cell(value) for value in row] for row in rows)
    return made


def _save_lookalikes(results: list[Impersonation], path: Path) -> Path:
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(LOOKALIKE_COLUMNS.split())
        for one in (one for result in results for one in result.found):
            writer.writerow(_cell(getattr(one, name)) for name in LOOKALIKE_COLUMNS.split())
    return path


def _save_network(report: Report, folder: Path) -> list[Path]:
    t = LABELS[report.task.language]
    picture, table = folder / "map.svg", folder / "connections.csv"
    picture.write_text(svg(report.network, t["entity_kinds"], t["network"]), encoding="utf-8")
    kinds = {e.name: e.kind for e in report.network.entities}
    items = {item.number: item for item in report.items}
    with table.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(CONNECTION_COLUMNS.split())
        for r in report.network.relations:
            ends = [r.source, kinds[r.source], r.kind, r.target, kinds[r.target]]
            for q in r.quotes:
                row = [r.number, *ends, r.stance, r.publishers, q.text, items[q.item].url]
                writer.writerow(map(_cell, row))
    return [picture, table]


def _save_vendors(report: Report | Update, path: Path) -> Path:
    t = LABELS[report.task.language]
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(VENDOR_COLUMNS.split())
        for check in report.checks:
            for r in check.records:
                row = [check.vendor.name, check.vendor.domain, r.area, r.kind, r.level, r.date]
                writer.writerow(map(_cell, [*row, sentence(r, t), r.url]))
            for area, reason in check.unchecked.items():
                row = [check.vendor.name, check.vendor.domain, area, "not_checked", "", ""]
                writer.writerow(map(_cell, [*row, t["vendor_unchecked"][reason], ""]))
    return path


def _save_trail(trail: Trail, path: Path) -> Path:
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(SPREAD_COLUMNS.split())
        for one in trail.appearances:
            row = [getattr(one, name) for name in SPREAD_COLUMNS.split()]
            writer.writerow(map(_cell, row))
    return path


def make_pdf(folder: Path) -> Path | None:
    """Print the page with an installed Chrome, Chromium or Edge. None if there is none."""
    browser = next((found for name in BROWSERS if (found := shutil.which(name))), None)
    if browser is None:
        return None
    target = folder / "report.pdf"
    target.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        command = [
            browser,
            "--headless",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile}",
            f"--print-to-pdf={target.resolve()}",
            (folder / "report.html").resolve().as_uri(),
        ]
        try:
            subprocess.run(command, check=True, capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
    return target if target.is_file() else None
