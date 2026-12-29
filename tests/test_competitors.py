import datetime as dt
import json

import pytest
from conftest import make_fetcher, make_llm
from test_watch import World

from intel_desk.analyst import Analyst
from intel_desk.competitors import (
    ARCHIVE,
    Company,
    Lookup,
    as_items,
    checked_price,
    compare_jobs,
    compare_prices,
    find_board,
    number,
    page_text,
    parse,
    price_lines,
    read_board,
    remember,
)
from intel_desk.models import Task

NOW = dt.datetime.now(dt.UTC)
SINCE = NOW - dt.timedelta(days=30)
RECENT = f"{NOW - dt.timedelta(days=3):%Y-%m-%d}"
ACME = Company("Acme", "acme.example")
HOME = """<a href="/pricing">Pricing</a> <a href="/careers">Careers</a> <a href="/blog">Blog</a>
<a href="https://other.example/plans">Partner</a>"""
PAGE = """<script>var price = "$1"</script><h2>Team</h2><p><span>$</span><span>{}</span><span>/month
</span> per user</p><h2>Enterprise</h2><p>Contact sales</p>"""
FEED = """<?xml version="1.0"?><rss version="2.0"><channel><item><title>Acme Flow is here</title>
<link>https://acme.example/blog/flow</link><description>It moves tickets.</description>
<pubDate>{:%a, %d %b %Y %H:%M:%S} GMT</pubDate></item></channel></rss>"""
CAREERS = '<a href="https://boards.greenhouse.io/embed/job_board/js?for=acmeinc">Open jobs</a>'
BOARD = "https://boards-api.greenhouse.io/v1/boards/acmeinc/jobs?content=true"


def html(text):
    return (200, "text/html", text)


def data(content):
    return (200, "application/json", json.dumps(content))


def job(number, title="Engineer", department="Engineering", day=RECENT, **more):
    return {
        "title": title,
        "absolute_url": f"https://boards.greenhouse.io/acmeinc/jobs/{number}",
        "location": {"name": "Berlin"},
        "departments": [{"name": department}],
        "first_published": f"{day}T10:00:00-04:00",
        **more,
    }


def site(price="20", jobs=None, archived=None):
    pages = {
        "https://acme.example/": html(HOME),
        "https://acme.example/pricing": html(PAGE.format(price)),
        "https://acme.example/careers": html(CAREERS),
        "https://acme.example/blog": html(
            '<html><head><link rel="alternate" type="application/rss+xml" href="/rss.xml"></head>'
            "<body>Blog</body></html>"
        ),
        "https://acme.example/rss.xml": (200, "text/xml", FEED.format(NOW - dt.timedelta(days=1))),
        BOARD: data({"jobs": [job(1), job(2, day="2020-01-01")] if jobs is None else jobs}),
    }
    if archived:
        day = f"{SINCE:%Y%m%d}"
        search = (
            f"{ARCHIVE}/cdx/search/cdx?url=https%3A%2F%2Facme.example%2Fpricing&output=json"
            f"&limit=-1&fl=timestamp,original&filter=statuscode:200&to={day}"
        )
        address = "https://acme.example/pricing"
        pages[search] = data([["timestamp", "original"], [f"{day}000000", address]])
        pages[f"{ARCHIVE}/web/{day}000000id_/{address}"] = html(PAGE.format(archived))
    return pages


def row(amount="20", plan="Team", **more):
    quote = f"${amount}/month per user"
    raw = {"plan": plan, "kind": "paid", "amount": amount, "currency": "USD", "period": "month"}
    return raw | {"unit": "user", "quote": quote} | more


def test_the_list():
    text = (
        "# mine\nAcme, https://www.Acme.example/about\n\nOther, other.example, jobs.lever.co/other"
    )
    first, second = parse(text)
    assert first == ACME and second.pages == ("https://jobs.lever.co/other",)
    for wrong in ("Acme", "Acme, not a site", "\n".join(f"A, a{n}.example" for n in range(11))):
        with pytest.raises(ValueError):
            parse(wrong)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("1,200.50", "1200.50"),
        ("1.200,50", "1200.50"),
        ("1,200", "1200"),
        ("9,99", "9.99"),
        ("0.00005", "0.00005"),
        ("0.001", "0.001"),
        ("1,000,000", "1000000"),
        ("twelve", "None"),
    ],
)
def test_numbers(text, value):
    assert str(number(text)) == value


def test_text_of_a_page_keeps_a_price_in_one_piece():
    text = page_text(PAGE.format("20"))
    assert text.splitlines() == ["Team", "$20/month per user", "Enterprise", "Contact sales"]
    features = "\n".join(f"Feature {n}" for n in range(50))
    assert "Feature 40" not in price_lines(f"{text}\n{features}")


def test_comments_outside_the_page_do_not_matter():
    assert page_text("<!doctype html><!-- made by us --><html><body>$20</body></html>") == "$20"


def test_only_prices_that_the_page_shows():
    text = page_text(PAGE.format("1,200.50"))
    assert checked_price(row("1,200.50"), text).shown == "$1200.50"
    wrong = [
        row("1,300"),  # not on the page
        row("1,200.50") | {"amount": "1000"},  # the quote is real, the number is not
        row("1,200.50", plan="Business"),
        row("1,200.50", currency="EUR"),
    ]
    assert [checked_price(raw, text) for raw in wrong] == [None] * 4
    on_request = row(plan="Enterprise", kind="contact", amount="", quote="Contact sales")
    assert checked_price(on_request, text).shown == ""


def test_a_plan_is_new_or_gone_only_if_the_other_page_does_not_name_it():
    now_text, then_text = "Team $25/month per user Plus $9 Solo", "Team $20/month per user Basic"
    now = [checked_price(row("25"), now_text)]
    now.append(checked_price(row("9", plan="Plus", quote="Plus $9"), now_text))
    then = [checked_price(row("20"), then_text)]
    then.append(checked_price(row("20", plan="Basic"), then_text))
    then.append(checked_price(row("20", unit="seat"), then_text))  # the same plan, other words
    found = compare_prices(now, then, now_text, then_text)
    assert [(p.plan, p.news) for p in found] == [
        ("Team", "changed"),
        ("Plus", "new"),
        ("Basic", "gone"),
    ]
    assert found[0].before.amount == "20"
    assert [p.news for p in compare_prices(then[:1], [], then_text, "")] == [""]


@pytest.mark.parametrize(
    ("link", "board"),
    [
        ("https://job-boards.greenhouse.io/acme/jobs/1", ("greenhouse", "acme")),
        ("https://boards.greenhouse.io/embed/job_board?for=acme", ("greenhouse", "acme")),
        ("https://job-boards.eu.greenhouse.io/acme", ("greenhouse", "acme")),
        ("https://jobs.lever.co/acme/123", ("lever", "acme")),
        ("https://jobs.eu.lever.co/acme", ("lever-eu", "acme")),
        ("https://jobs.ashbyhq.com/Acme%20Inc", ("ashby", "Acme Inc")),
        ("https://careers.smartrecruiters.com/Acme1", ("smartrecruiters", "Acme1")),
        ("https://acme.example/jobs", ("", "")),
    ],
)
def test_job_boards_are_recognised(link, board):
    assert find_board(f'<a href="{link}">Jobs</a>') == board


def test_every_kind_of_board():
    stamp = 1_766_000_000_000
    lever = {
        "text": "Seller",
        "categories": {"team": "Sales"},
        "hostedUrl": "u",
        "createdAt": stamp,
    }
    ashby = {"title": "Seller", "department": "Sales", "jobUrl": "u", "publishedAt": "2026-01-02T0"}
    smart = {
        "id": "7",
        "name": "Seller",
        "department": {"label": "Sales"},
        "location": {"city": "Haifa", "country": "il"},
        "releasedDate": "2026-01-02T00:00:00Z",
    }
    fetcher = make_fetcher(
        {
            BOARD: data({"jobs": [job(1), job(2, internal_job_id=None)]}),
            "https://api.lever.co/v0/postings/a?mode=json": data([lever]),
            "https://api.ashbyhq.com/posting-api/job-board/A%20B": data(
                {"jobs": [ashby, ashby | {"isListed": False}]}
            ),
            "https://api.smartrecruiters.com/v1/companies/a/postings?limit=100&offset=0": data(
                {"totalFound": 1, "content": [smart]}
            ),
        }
    )
    boards = [("greenhouse", "acmeinc"), ("lever", "a"), ("ashby", "A B"), ("smartrecruiters", "a")]
    found = [read_board(fetcher, *board)[1] for board in boards]
    assert [len(jobs) for jobs in found] == [1, 1, 1, 1]
    assert [jobs[0].department for jobs in found[1:]] == ["Sales"] * 3
    assert found[1][0].opened == "2025-12-17" and found[3][0].location == "Haifa, il"


def test_a_few_jobs_that_come_and_go_are_not_news():
    _, jobs = read_board(
        make_fetcher({BOARD: data({"jobs": [job(1), job(2)]})}), "greenhouse", "acmeinc"
    )
    known = {j.url: [j.title, j.department, j.location] for j in jobs}
    assert compare_jobs(jobs[:1], known, "") == []
    assert [j.news for j in compare_jobs([], known | {"x": ["T", "Sales", "B"]}, "")] == [
        "closed"
    ] * 3
    jobs[0].department, jobs[0].url = "Hardware", "new"
    assert "new" in [j.news for j in compare_jobs(jobs, known, "")]  # A new area is news.


def test_a_first_look_with_an_older_copy():
    asked = []

    def read(name, now, then):
        asked.append(name)
        return [row("25"), row("99")], [row("20")]

    limits = []
    fetcher = make_fetcher(site("25", archived="20"))
    (rival,) = Lookup(fetcher, SINCE, limits, read_prices=read).find([ACME])
    (price,) = rival.prices
    assert (price.news, price.before.amount, rival.compared_with) == (
        "changed",
        "20",
        f"{SINCE:%Y-%m-%d}",
    )
    assert len(rival.jobs) == 2 and [j.news for j in rival.moves] == ["new"]
    assert [x.title for x in rival.launches] == ["Acme Flow is here"]
    assert limits == ["Acme: 1 prices did not match the page and were left out"]
    prices, jobs, launch = as_items([rival])
    assert '"$20/month per user" on' in prices.text and "2 open jobs" in jobs.text
    assert {i.origin for i in (prices, jobs, launch)} == {
        "acme.example"
    } and launch.reliability == "B"


def test_what_cannot_be_read_is_reported():
    limits = []
    (rival,) = Lookup(make_fetcher({}), SINCE, limits).find([ACME])
    assert rival.news_count == 0 and as_items([rival]) == []
    assert ["home page" in limits[0], "pricing page" in limits[1]] == [True, True]
    assert "no job board" in limits[2] and "no feed" in limits[3]


def test_the_memory_keeps_what_could_not_be_read_this_time():
    fetcher = make_fetcher(site())
    (rival,) = Lookup(fetcher, SINCE, []).find([ACME])
    known = remember(rival, {})
    (lost,) = Lookup(make_fetcher({}), SINCE, []).find([ACME], {"acme.example": known})
    assert remember(lost, known) == known


def test_a_watch_reports_a_new_price_and_new_jobs(tmp_path):
    world = World(tmp_path)
    task = Task("What is Acme doing?", use_search=False, companies=(ACME,))
    world.databases = site()
    plan = {
        "scope": "ok",
        "scope_reason": "",
        "title": "Acme",
        "questions": ["Where is it heading?"],
        "keywords": ["acme"],
        "searches": [],
        "cyber": False,
    }
    nothing = {
        k: [] for k in ("findings", "summary", "events", "alternatives", "gaps", "indicators")
    }
    prices = {"now": [row()], "before": []}
    world.answers = [plan, prices, nothing]
    watch = world.watches.add(task, 24)
    assert world.watches.get(watch.id).task.companies == (ACME,)
    first = world.check(watch.id)
    folder = tmp_path / first["report"]
    page = (folder / "report.html").read_text()
    assert "Competitors at a glance" in page and "$20" in page and "Acme Flow is here" in page
    assert "| Acme | Team | $20 per month, user |" in (folder / "report.md").read_text()
    assert {"prices.csv", "jobs.csv"} <= {p.name for p in folder.iterdir()}

    world.answers = []  # The same page needs no model.
    assert world.check(watch.id, hours=2)["changes"] == 0

    world.databases = site("25", jobs=[job(n) for n in range(1, 7)])
    world.answers = [{"now": [row("25")], "before": [row("20")]}, {"changes": []}]
    changed = world.check(watch.id, hours=2)
    assert changed["changes"] == 2 and changed["alerts"] == 2
    message = world.sent[-1]
    assert "Changed" in message and "$25 per month" in message and "Before: $20" in message
    assert "6 open jobs, 4 of them new" in message
    page = (tmp_path / changed["report"] / "report.html").read_text()
    assert "Competitors at a glance" in page and "$25" in page and "Acme Flow" not in page


def test_the_model_gets_both_pages_and_the_names():
    llm = make_llm([{"now": [], "before": [row()]}])
    assert Analyst(llm).prices("Acme", "now text", "") == ([], [])
