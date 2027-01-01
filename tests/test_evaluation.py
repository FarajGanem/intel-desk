"""The measurement has to be right before its numbers mean anything."""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "evaluation"))
import measure

CASES = measure.load()


@pytest.mark.parametrize("name", CASES)
def test_a_case_is_complete(name):
    case = CASES[name]
    report = measure.make_report(case, "test")
    assert len(report.items) >= 3
    for rule in [*case.get("facts", []), *case.get("wrong", []), *case.get("caps", [])]:
        assert rule["text"] and rule["all"]
        for pattern in [*rule["all"], *rule.get("unless", [])]:
            re.compile(pattern)
            assert pattern == pattern.lower() or "\\" in pattern  # Statements are lowered.


@pytest.mark.parametrize("name", CASES)
def test_the_expected_answers_count_as_right(name):
    case = CASES[name]
    for fact in case.get("facts", []):
        assert not [w["text"] for w in case["wrong"] if measure.fits(w, fact["text"])]


def said(statement, question=1, confidence="low"):
    return {"question": question, "statement": statement, "confidence": confidence}


def test_scoring():
    case = CASES["01-harbour-crane"]
    findings = [
        said("A crane collapsed at Terminal 2 in Verrano on 3 November 2026.", 1, "moderate"),
        said("Two people died in the accident."),
        said("An early report that two people died was corrected."),
        said("Strong wind caused the collapse.", 2),
    ]
    answer = {"case": "01-harbour-crane", "cost": 0.1, "findings": findings}
    result = measure.score(case, answer)
    assert [x["statement"][:7] for x in result["right"]] == ["A crane"]
    assert len(result["wrong"]) == 2 and len(result["open"]) == 1
    assert len(result["missed"]) == 4

    saved = {"answers": [answer], "judged": {findings[2]["statement"]: "right"}}
    total = measure.summary(CASES, saved)
    assert (total["found"], total["facts"]) == (1, 5)
    assert (total["right"], total["wrong"], total["open"]) == (2, 2, 0)
    assert total["by_confidence"]["moderate"] == {"right": 1, "wrong": 0}


def test_a_claim_that_is_rated_too_high():
    case = CASES["02-hospital-ransomware"]
    text = "Pale Heron says that it stole 400,000 records."
    for level, count in (("high", 1), ("moderate", 0)):
        answer = {"findings": [said(text, 2, level)]}
        assert len(measure.score(case, answer)["too_sure"]) == count
