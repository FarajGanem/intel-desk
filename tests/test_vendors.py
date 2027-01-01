import datetime as dt
import json

import pytest
from conftest import make_fetcher
from test_watch import World

from intel_desk.labels import LABELS
from intel_desk.lookalikes import DNS
from intel_desk.models import Task
from intel_desk.vendors import (
    AREAS,
    BREACHES,
    FILINGS,
    REGISTRY,
    SANCTIONS,
    Lookup,
    Vendor,
    as_items,
    parse,
    remember,
    same,
    sentence,
)
from intel_desk.vulnerabilities import KEV

TODAY = dt.datetime.now(dt.UTC).date()
LEI = "549300N8J06I8MRHU620"
ACME = Vendor("Acme", "acme.example", cik="0000000042")


def ago(days):
    return f"{TODAY - dt.timedelta(days=days)}"


def data(content):
    return (200, "application/json", json.dumps(content))


def entity(name="Acme, Inc.", status="ACTIVE", renewal="ISSUED", number=LEI):
    return {
        "id": number,
        "attributes": {
            "entity": {
                "legalName": {"name": name},
                "status": status,
                "legalAddress": {"country": "US"},
            },
            "registration": {"status": renewal, "nextRenewalDate": "2024-05-01T00:00:00Z"},
        },
    }


def breach(days, **more):
    flags = dict.fromkeys(("IsFabricated", "IsSpamList", "IsRetired"), False)
    row = {"Name": "Acme", "Title": "Acme", "BreachDate": ago(days), "PwnCount": 1200}
    return row | {"DataClasses": ["Passwords"], "IsVerified": True} | flags | more


def records(**change):
    """Every source answers, and nothing is wrong unless a test changes it."""
    sdn = [f'{n},"SHELL FIRM {n}",-0- ,"CUBA",-0- ' for n in range(200)]
    sdn += ['900,"DOE, John",individual ,"SDGT",-0- ', '901,"BAD TRADING LTD",-0- ,"IRAN",-0- ']
    filing = {
        "filingDate": [ago(10), ago(900)],
        "form": ["8-K", "8-K"],
        "items": ["2.02,9.01", "1.05"],
        "accessionNumber": ["0000-26-1", "0000-24-1"],
        "primaryDocument": ["a.htm", "b.htm"],
    }
    pages = {
        "registry": (
            f"{REGISTRY}?filter%5Bentity.legalName%5D=Acme&page%5Bsize%5D=50",
            data({"data": [entity(), entity("Acme Roads GmbH", number="X" * 18 + "11")]}),
        ),
        "sdn": (SANCTIONS + "SDN.CSV", (200, "text/csv", "\n".join(sdn))),
        "alt": (SANCTIONS + "ALT.CSV", (200, "text/csv", '901,1,"aka","BTL HOLDING",-0- ')),
        "breaches": (BREACHES + "acme.example", data([])),
        "filings": (
            FILINGS.format("0000000042"),
            data({"name": "ACME INC", "filings": {"recent": filing}}),
        ),
        "kev": (KEV, data({"vulnerabilities": []})),
        "mail": (
            f"{DNS}?name=_dmarc.acme.example&type=TXT",
            data({"Status": 0, "Answer": [{"data": '"v=DMARC1; p=reject; sp=none"'}]}),
        ),
        "contact": (
            "https://acme.example/.well-known/security.txt",
            (200, "text/plain", "# hello\nContact: https://acme.example/report\n"),
        ),
    }
    return {url: change.get(name, answer) for name, (url, answer) in pages.items()}


def look(pages, vendor=ACME, known=None, limits=None):
    lookup = Lookup(make_fetcher(pages), [] if limits is None else limits)
    return lookup.find([vendor], known)[0]


def found(check):
    return {r.kind: r.level for r in check.records if r.level != "none"}


def test_reading_the_list():
    assert parse(f"Acme, https://www.acme.com/x, CIK 42, {LEI}\n# no\n") == [
        Vendor("Acme", "acme.com", LEI, "0000000042")
    ]
    for wrong in ("Acme", "Acme, acme", "Acme, acme.com, hello"):
        with pytest.raises(ValueError):
            parse(wrong)


def test_names_without_their_legal_form():
    assert same("Acme, Inc.") == same("ACME") == same("Acme S.A.") == "acme"
    assert same("Acme Roads GmbH") != same("Acme")
    assert same("SA Co") == "sa co"  # Nothing would be left of it.


def test_a_company_without_a_warning():
    check = look(records())
    assert check.level == "none" and not check.unchecked and found(check) == {}
    assert {r.area for r in check.records} == set(AREAS)


@pytest.mark.parametrize(
    ("change", "kinds", "level"),
    [
        ({"registry": data({"data": [entity(status="INACTIVE")]})}, {"inactive": "stop"}, "stop"),
        ({"registry": data({"data": [entity(renewal="LAPSED")]})}, {"lapsed": "low"}, "low"),
        ({"breaches": data([breach(100)])}, {"breach": "high"}, "high"),
        ({"breaches": data([breach(3000)])}, {"breach": "low"}, "low"),
        (
            {"breaches": data([breach(100, IsVerified=False)])},
            {"breach_unverified": "low"},
            "low",
        ),
        ({"breaches": data([breach(100, IsFabricated=True)])}, {}, "none"),
        ({"mail": data({"Status": 3})}, {"mail_open": "low"}, "low"),
        (
            {"mail": data({"Status": 0, "Answer": [{"data": "v=DMARC1; p=none; sp=reject"}]})},
            {"mail_open": "low"},
            "low",
        ),
        ({"contact": (404, "text/html", "")}, {"no_contact": "low"}, "low"),
    ],
)
def test_warnings(change, kinds, level):
    check = look(records(**change))
    assert found(check) == kinds and check.level == level


def test_reports_to_investors():
    rows = {
        "filingDate": [ago(5), ago(6), ago(7)],
        "form": ["8-K/A", "10-K", "8-K"],
        "items": ["1.05,9.01", "", "4.01"],
        "accessionNumber": ["0000-26-3", "0000-26-2", "0000-26-1"],
        "primaryDocument": ["a.htm", "b.htm", "c.htm"],
    }
    filings = data({"name": "ACME INC", "filings": {"recent": rows}})
    check = look(records(filings=filings))
    assert found(check) == {"incident": "high", "new_auditor": "low"}
    assert check.records[0].url.endswith("/42/0000263/a.htm")
    foreign = data({"name": "ACME", "filings": {"recent": rows | {"form": ["6-K"] * 3}}})
    assert look(records(filings=foreign)).unchecked == {"filings": "other_forms"}
    without = look(records(), Vendor("Acme", "acme.example"))
    assert without.unchecked == {"filings": "no_number"} and without.level == "none"


def test_attacked_products():
    rows = [
        {"vendorProject": "Acme", "product": "Gate", "cveID": f"CVE-{n}", "dateAdded": ago(n)}
        for n in (10, 90, 900)
    ]
    rows[1]["vendorProject"] = "Acme Software"
    rows.append(rows[0] | {"vendorProject": "Acme Roads"})
    record = next(
        r for r in look(records(kev=data({"vulnerabilities": rows}))).records if r.level == "low"
    )
    assert record.values["n"] == "2" and record.values["latest"] == "CVE-10"


@pytest.mark.parametrize("name", ["Bad Trading", "BTL Holding"])
def test_sanctions_by_name_and_other_name(name):
    pages = records(registry=data({"data": []}))
    url = f"{REGISTRY}?filter%5Bentity.legalName%5D={name.replace(' ', '%20')}&page%5Bsize%5D=50"
    pages[url] = data({"data": []})
    check = look(pages, Vendor(name, "acme.example"))
    assert found(check)["listed"] == "stop" and check.level == "stop"
    assert "BAD TRADING" in sentence(check.records[0], LABELS["en"])


def test_people_on_the_sanctions_list_are_not_read():
    lookup = Lookup(make_fetcher(records()), [])
    assert "doe john" not in lookup._load_sanctions()


def test_missing_records_are_never_a_good_sign():
    limits = []
    check = look(records(sdn=(500, "text/html", "")), limits=limits)
    assert check.unchecked == {"sanctions": "failed"} and check.level == "unclear"
    assert any("sanctions" in line for line in limits)
    short = look(records(sdn=(200, "text/csv", '1,"A",-0- ,"CUBA"')))
    assert short.unchecked == {"sanctions": "failed"}
    nothing = look({})
    assert set(nothing.unchecked) == set(AREAS) - {"contact"} and nothing.level == "unclear"


def test_two_companies_with_one_name():
    limits = []
    rows = [entity(), entity("ACME", number="Y" * 18 + "22")]
    check = look(records(registry=data({"data": rows})), limits=limits)
    assert check.unchecked == {"registry": "several"} and check.level == "unclear"
    assert LEI in limits[0]
    pages = records() | {f"{REGISTRY}/{LEI}": data({"data": entity()})}
    assert look(pages, Vendor("Acme", "acme.example", LEI)).level == "none"


def test_what_counts_as_new():
    first = look(records(kev=(500, "", ""), breaches=data([breach(3000)])))
    known = {"acme.example": remember(first, {})}
    assert look(records(breaches=data([breach(3000)])), known=known).news == []
    rows = [{"vendorProject": "Acme", "product": "Gate", "cveID": "CVE-1", "dateAdded": ago(90)}]
    late = look(records(kev=data({"vulnerabilities": rows})), known=known)
    assert late.news == []  # Old, and only unknown because the source failed before.
    both = data([breach(3000), breach(1, Name="Two", Title="Two")])
    assert [r.values["title"] for r in look(records(breaches=both), known=known).news] == ["Two"]


def test_every_record_has_words_in_both_languages():
    for t in LABELS.values():
        assert set(t["vendor_kinds"]) == set(LABELS["en"]["vendor_kinds"])
        for check in (look(records()), look(records(breaches=data([breach(5)])))):
            for record in check.records:
                assert "{" not in sentence(record, t)
        assert set(t["vendor_areas"]) == set(AREAS)
    items = as_items([look(records())], LABELS["en"])
    assert len({i.url for i in items}) == len(items) == len(AREAS)


def test_a_watch_on_a_vendor(tmp_path):
    world = World(tmp_path)
    world.databases = records()
    task = Task("Risks of Acme?", keywords=("acme",), use_search=False, vendors=(ACME,))
    name = world.watches.add(task, 24).id
    first = world.check(name)
    page = (tmp_path / first["report"] / "report.html").read_text()
    assert "No warning sign in the records" in page
    assert world.check(name, days=1)["changes"] == 0
    world.databases = records(breaches=data([breach(0)]))
    entry = world.check(name, days=1)
    assert entry["alerts"] >= 1 and "Known breaches" in world.sent[-1]
    assert "1,200 accounts" in (tmp_path / entry["report"] / "report.md").read_text()
    assert world.check(name, days=1)["changes"] == 0
