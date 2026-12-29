"""The demo site has no server and no build step, so its files have to fit together."""

import re
from pathlib import Path

import pytest
from lxml import html

from intel_desk.evidence import contains_quote
from intel_desk.models import Item

SITE = Path(__file__).parent.parent / "site"
PAGES = sorted(SITE.rglob("*.html"))


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_lead_somewhere_and_nothing_is_loaded_from_elsewhere(page):
    tree = html.parse(str(page), html.HTMLParser(encoding="utf-8")).getroot()
    for link in tree.xpath("//@href"):
        if re.match(r"https://|data:image/svg", link):
            continue
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        assert target.is_file(), link
        there = html.parse(str(target), html.HTMLParser(encoding="utf-8")).getroot()
        assert not anchor or there.xpath("//*[@id=$name]", name=anchor), link
    assert not [src for src in tree.xpath("//@src") if "//" in src]


def test_the_quote_check_shows_what_the_program_does():
    tree = html.parse(str(SITE / "index.html")).getroot()
    text = tree.xpath("string(//*[@id='source'])")
    item = Item("page", "NVD", "nvd.nist.gov", "https://nvd.nist.gov", "", text, None)
    quotes = {b.text: contains_quote(item, b.get("data-quote")) for b in tree.xpath("//button")}
    assert quotes == {
        "Real quote": True,
        "Wrong date": False,
        "Invented quote": False,
        "Too short": False,
    }
