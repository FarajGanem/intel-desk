import datetime as dt
import json

import pytest
from conftest import make_fetcher
from test_watch import World

from intel_desk.lookalikes import (
    DNS,
    LOGS,
    MAX_NAMES,
    RDAP,
    RDAP_BY_ENDING,
    Brand,
    Lookalike,
    Lookup,
    as_items,
    compare,
    generate,
    level,
    parse,
    registrable,
    remember,
    split,
)
from intel_desk.models import Task

TODAY = dt.datetime.now(dt.UTC).date()
SINCE = dt.datetime.now(dt.UTC) - dt.timedelta(days=30)
ACME = Brand("Acme", "acmebank.com", ("acmebank.net",))


def ago(days):
    return f"{TODAY - dt.timedelta(days=days)}"


def data(content):
    return (200, "application/json", json.dumps(content))


def page(text):
    return (200, "text/html", f"<html><title>Hello</title><body>{text}</body></html>")


def web(domains, logged=()):
    """DNS, registration data and pages. Each domain has: days since registration, mail, page."""
    pages = {
        f"{DNS}?name={name}&type={kind}": data({"Status": 3})
        for name in [*generate(ACME.domain), *logged]
        for kind in ("NS", "MX", "A")
    }
    rows = [{"name_value": f"*.{n}\nwww.{n}", "not_before": ago(3)} for n in logged]
    pages[f"{LOGS}?q=%25acmebank%25&output=json"] = data(rows)
    for name, (days, mail, body) in domains.items():
        answer = [{"type": 2, "data": "ns1.host.example."}]
        pages[f"{DNS}?name={name}&type=NS"] = data({"Status": 0, "Answer": answer})
        answer = [{"type": 15, "data": f"10 {mail}"}] if mail else []
        pages[f"{DNS}?name={name}&type=MX"] = data({"Status": 0, "Answer": answer})
        abuse = {
            "roles": ["abuse"],
            "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.example"]]],
        }
        registrar = {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Registrar Ltd"]]],
            "entities": [abuse],
        }
        owner = {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jo Doe"]]]}
        pages[RDAP_BY_ENDING.get(name.rsplit(".", 1)[-1], RDAP) + name] = data(
            {
                "events": [
                    {"eventAction": "registration", "eventDate": f"{ago(days)}T10:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                ],
                "entities": [owner, registrar],
            }
        )
        if body:
            answer = [{"type": 1, "data": "192.0.2.1"}]
            pages[f"{DNS}?name={name}&type=A"] = data({"Status": 0, "Answer": answer})
            pages[f"https://{name}/"] = body
    return pages


def look(pages, known=None, limits=None):
    fetcher = make_fetcher(pages)
    return Lookup(fetcher, SINCE, [] if limits is None else limits).find([ACME], known)[0]


def test_reading_the_list():
    text = "# mine\nAcme, https://www.acmebank.com/login, acmebank.net\nBee, shop.bee.co.il # old\n"
    assert parse(text) == [ACME, Brand("Bee", "bee.co.il")]
    for wrong in ("Acme", "Acme, not a domain", "\n".join(f"x, x{n}.com" for n in range(6))):
        with pytest.raises(ValueError):
            parse(wrong)


def test_the_registered_part_of_a_name():
    assert split("acme.co.il") == ("acme", "co.il")
    assert registrable("login.acme.co.uk") == "acme.co.uk"
    assert registrable("a.b.acme.com") == "acme.com"
    assert registrable("www.acme-login.pages.dev") == "acme-login.pages.dev"


@pytest.mark.parametrize(
    ("name", "how"),
    [
        ("acrnebank.com", "shape"),
        ("acmebank-login.com", "word"),
        ("secureacmebank.com", "word"),
        ("wwwacmebank.com", "word"),
        ("acmebank.co", "ending"),
        ("acmebnak.com", "typo"),
        ("acmebak.com", "typo"),
        ("acmebannk.com", "typo"),
        ("acme-bank.com", "typo"),
        ("acmebanj.com", "typo"),
        ("ccmebank.com", "bit"),
    ],
)
def test_names_that_resemble_a_domain(name, how):
    assert generate("acmebank.com")[name][0] == how


def test_names_are_valid_and_limited():
    names = generate("a-very-long-company-name-indeed-and-longer-still.co.il")
    assert len(names) == MAX_NAMES
    assert all(name.isascii() and not name.startswith("-") for name in names)
    assert "acmebank.com" not in generate("acmebank.com")
    foreign = {shown: name for name, (_, shown) in generate("acmebank.com").items() if shown}
    assert foreign["acmebánk.com"] == "xn--acmebnk-lwa.com"
    whole = [shown for _, shown in generate("apple.com").values() if shown.startswith("аррӏе")]
    assert whole == ["аррӏе.com"]


@pytest.mark.parametrize(
    ("days", "facts", "expected"),
    [
        (5, {"named": True, "login": True, "site": True}, "urgent"),
        (None, {"named": True, "login": True, "site": True}, "urgent"),
        (3000, {"named": True, "login": True, "site": True}, "high"),
        (400, {"named": True, "site": True}, "high"),
        (3000, {"named": True, "site": True}, "medium"),
        (5, {"mail": True}, "high"),
        (400, {"mail": True}, "medium"),
        (3000, {"mail": True, "site": True}, "low"),
        (5, {}, "medium"),
        (400, {"site": True, "parked": True, "named": True}, "low"),
        (None, {}, "low"),
        (5, {"leads_home": True, "mail": True}, "low"),
    ],
)
def test_levels(days, facts, expected):
    registered = "" if days is None else ago(days)
    one = Lookalike("a.com", "Acme", "b.com", "typo", registered=registered, **facts)
    assert level(one, TODAY) == expected


def test_a_lookup_from_names_to_levels():
    login = page('<h1>Acme</h1> sign in <input type="PASSWORD">')
    home = (301, "text/html", "", {"location": "https://www.acmebank.com/"})
    pages = web(
        {
            "acmebank-login.com": (4, "mail.host.example.", login),
            "acmebank.co": (900, "", page("Tools for bees")),
            "acmebank.org": (50, ".", page("This domain is for sale")),
            "acmebank.io": (50, "", home),
            "acmebank-prize.com": (3, "", None),
            "acmebank.net": (3, "mail.host.example.", login),
        },
        logged=["acmebank-prize.com"],
    )
    pages["https://www.acmebank.com/"] = login
    limits = []
    result = look(pages, limits=limits)
    found = {one.domain: one for one in result.found}
    assert {name: one.level for name, one in found.items()} == {
        "acmebank-login.com": "urgent",
        "acmebank-prize.com": "medium",
        "acmebank.org": "medium",
        "acmebank.co": "low",
        "acmebank.io": "low",
    }
    assert result.found[0].domain == "acmebank-login.com"
    assert found["acmebank-login.com"].signs == ["login", "named", "mail"]
    assert found["acmebank-login.com"].registrar == "Registrar Ltd"
    assert found["acmebank-login.com"].abuse == "abuse@reg.example"
    assert found["acmebank.org"].signs == ["parked"]  # "." is a refusal of mail
    assert found["acmebank.io"].leads_home
    assert found["acmebank-prize.com"].how == "logged"
    assert {one.domain for one in result.news} == {"acmebank-login.com", "acmebank-prize.com"}
    assert limits == [] and result.complete
    text = as_items([result])[0].text
    assert "acmebank-login.com: registered on" in text and "Jo Doe" not in text


def test_the_address_of_a_page_does_not_count_as_a_mention():
    brand = Brand("acmebank.co", "acmebank.com")
    pages = web({"acmebank.co": (100, "", page("Welcome to acmebank.co"))})
    result = Lookup(make_fetcher(pages), SINCE, []).find([brand])[0]
    assert not result.found[0].named


def test_a_page_at_a_hosting_service():
    name = "acmebank-login.pages.dev"
    pages = web({}, logged=[name])
    answer = [{"type": 1, "data": "192.0.2.1"}]
    pages[f"{DNS}?name={name}&type=A"] = data({"Status": 0, "Answer": answer})
    pages[f"https://{name}/"] = page('<p>Acme</p><input type="password">')
    limits = []
    result = look(pages, limits=limits)
    assert [(x.domain, x.level) for x in result.found] == [(name, "urgent")]
    assert limits == []


def test_a_page_that_cannot_be_opened_is_not_called_harmless():
    result = look(web({"acmebank.org": (100, "", (403, "text/html", ""))}))
    assert result.found[0].signs == ["unread"]


def test_a_dns_service_that_does_not_answer():
    limits = []
    result = look({}, limits=limits)
    assert not result.complete and not result.found
    assert any("the DNS lookup stopped" in line for line in limits)
    assert as_items([result]) == []  # Nothing found is not the same as nothing there.
    assert remember(result, {})["complete"] is False


def test_only_what_is_new_or_worse_is_news():
    def one(domain, **more):
        return Lookalike(domain, "Acme", "acmebank.com", more.pop("how", "typo"), **more)

    found = [
        one("same.com", level="medium"),
        one("worse.com", level="high"),
        one("calmer.com", level="low"),
        one("old-but-unseen.com", registered=ago(900)),
        one("logged-late.com", registered=ago(900), how="logged"),
        one("logged-new.com", registered=ago(2), how="logged"),
        one("home.com", leads_home=True),
    ]
    levels = {"same.com": "medium", "worse.com": "medium", "calmer.com": "high"}
    since = TODAY - dt.timedelta(days=7)
    compare(found, {"levels": levels, "complete": True}, since)
    news = {x.domain: x.news for x in found if x.news}
    assert news == {"worse.com": "stronger", "old-but-unseen.com": "new", "logged-new.com": "new"}
    for x in found:
        x.news = ""
    compare(found, {"levels": levels, "complete": False}, since)
    assert {x.domain for x in found if x.news} == {"worse.com", "logged-new.com"}


def test_a_watch_tells_about_a_new_lookalike_once(tmp_path):
    world = World(tmp_path)
    world.databases = web({"acmebank.co": (900, "", page("Tools for bees"))})
    task = Task("Who impersonates Acme?", keywords=("acme",), use_search=False, brands=(ACME,))
    name = world.watches.add(task, 24).id
    world.check(name)
    page_made = next(tmp_path.glob("*/report.md")).read_text()
    assert "acmebank\\[.\\]co" in page_made and "https://acmebank.co/" not in page_made
    assert world.check(name, days=1)["changes"] == 0

    login = page('Acme <input type="password">')
    more = {"acmebank-login.com": (0, "mail.host.example.", login)}
    world.databases = web({"acmebank.co": (900, "", page("Tools for bees")), **more})
    entry = world.check(name, days=1)
    assert entry["changes"] >= 1 and entry["alerts"] >= 1
    assert "acmebank-login[.]com" in world.sent[-1] and "Act now" in world.sent[-1]
    folder = tmp_path / entry["report"]
    assert "acmebank-login.com" in (folder / "lookalikes.csv").read_text(encoding="utf-8-sig")
    assert "acmebank[.]co<" not in (folder / "report.html").read_text()
    assert world.check(name, days=1)["changes"] == 0
