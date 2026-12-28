import datetime as dt

import pytest
from conftest import NOW, make_item

from intel_desk.analyst import OfflineAnalyst
from intel_desk.evidence import contains_quote, hits, mark_copies, redact, select, words_of
from intel_desk.models import Task

LONG = (
    "The registry removed forty packages on Monday after a researcher reported that they "
    "contained code which sent login tokens to a server controlled by the attackers."
)


@pytest.mark.parametrize(
    "text",
    ["write to jane.doe@mail.example.com now", "call +1 415 555 0134", "or 050-1234567 today"],
)
def test_contact_details_are_removed(text):
    assert "removed]" in redact(text)
    assert not any(part in redact(text) for part in ("jane", "0134", "1234567"))


@pytest.mark.parametrize(
    "text", ["CVE-2026-12345 affects 1,200,000 users", "on 2026-12-27 at 10:30", "$13.6 million"]
)
def test_other_numbers_stay(text):
    assert redact(text) == text


def test_quote_check_ignores_quote_marks_and_spacing_only():
    item = make_item(text="The company said it’s “not  affected” by\nthe attack.")
    assert contains_quote(item, 'it\'s "not affected" by the attack')
    assert not contains_quote(item, "it is not affected by the attack")
    assert not contains_quote(item, "attack")


def test_keywords_match_from_the_start_of_english_words():
    assert hits("Hackers hacked it", ["hack"]) == 1
    assert hits("A shack burned", ["hack"]) == 0
    assert hits("התקפה בנמל", ["נמל"]) == 1
    assert hits("a c++ bug", ["c++"]) == 1


def test_offline_words_skip_filler():
    assert words_of("What happened in the npm attack this month?") == ["npm", "attack"]


def test_reposts_are_linked_to_the_first_copy():
    items = [make_item(1, LONG), make_item(2, f"Breaking: {LONG}"), make_item(3, "Other " * 20)]
    mark_copies(items)
    assert [i.same_as for i in items] == [0, 1, 0]


def test_selection_by_period_topic_and_address():
    items = [
        make_item(1, LONG),
        make_item(2, LONG, published=NOW - dt.timedelta(days=90)),
        make_item(3, "Football results from the weekend."),
        make_item(4, LONG + " More.", url="https://site1.example/a/"),
        make_item(5, "Football too, but the person asked for it.", requested=True),
        make_item(6, LONG, published=None),
    ]
    chosen = select(items, Task("x", days=30), ["registry"])
    assert {i.origin for i in chosen} == {"site4.example", "site5.example", "site6.example"}
    assert sorted(i.number for i in chosen) == [1, 2, 3]
    assert all(len(i.sha256) == 64 for i in chosen)


def test_general_words_must_match_together():
    items = [make_item(1, "Strikes attacked a base."), make_item(2, "Attacked npm packages.")]
    plan = OfflineAnalyst().plan(Task("Which npm packages were attacked?"))
    chosen = select(items, Task("x"), plan.keywords, needed=plan.needed)
    assert [i.origin for i in chosen] == ["site2.example"]


def test_one_busy_source_cannot_fill_the_report():
    items = [make_item(n, origin="t.me/busy") for n in range(1, 40)]
    assert len(select(items, Task("x"), ["registry"])) == 12
