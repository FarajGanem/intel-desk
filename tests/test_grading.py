import pytest
from conftest import make_item

from intel_desk.grading import grade
from intel_desk.models import Finding, Quote


def make_finding(numbers, against=(), confidence="high"):
    return Finding(
        1,
        "Statement",
        "fact",
        "",
        confidence,
        "",
        [Quote(n, "q") for n in numbers],
        [Quote(n, "q") for n in against],
    )


def graded(letters, *, against=(), single_origin=False, separate_parts=False, **changes):
    items = {n: make_item(n, reliability=letter) for n, letter in enumerate(letters, 1)}
    for number, change in changes.items():
        for key, value in change.items():
            setattr(items[int(number[1:])], key, value)
    used = [n for n in items if n not in against]
    finding = make_finding(used, against)
    grade(finding, items, single_origin=single_origin, separate_parts=separate_parts)
    return finding


@pytest.mark.parametrize(
    ("letters", "credibility", "confidence"),
    [
        ("BCF", 1, "high"),
        ("CC", 2, "moderate"),
        ("FFF", 2, "moderate"),
        ("FF", 2, "low"),
        ("B", 3, "low"),
        ("A", 3, "moderate"),
        ("F", 6, "low"),
    ],
)
def test_number_and_rating_of_sources_limit_the_confidence(letters, credibility, confidence):
    finding = graded(letters)
    assert (finding.credibility, finding.confidence) == (credibility, confidence)


def test_reposts_count_once():
    finding = graded("BBB", n2={"same_as": 1}, n3={"same_as": 1})
    assert (finding.credibility, finding.confidence) == (3, "low")


def test_one_publisher_counts_once():
    finding = graded("BBB", n2={"origin": "site1.example"}, n3={"origin": "site1.example"})
    assert finding.credibility == 3


@pytest.mark.parametrize("reason", ["single_origin", "separate_parts"])
def test_sources_that_do_not_confirm_each_other(reason):
    finding = graded("BBB", **{reason: True})
    assert (finding.credibility, finding.confidence) == (3, "moderate")
    assert reason in finding.notes
    assert graded("FFF", **{reason: True}).confidence == "low"
    assert reason not in graded("B", **{reason: True}).notes


def test_disagreement_makes_a_finding_doubtful():
    finding = graded("BBBB", against=(4,))
    assert (finding.credibility, finding.confidence) == (4, "moderate")


def test_rules_never_raise_confidence():
    items = {n: make_item(n, reliability="A") for n in (1, 2, 3)}
    finding = make_finding([1, 2, 3], confidence="low")
    grade(finding, items)
    assert finding.confidence == "low" and finding.notes == []
