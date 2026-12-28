"""What the program makes of the changes that the model proposes."""

import datetime as dt

import httpx
from conftest import NOW, make_item, make_llm

from intel_desk.analyst import Analyst, OfflineAnalyst
from intel_desk.evidence import added_text, select
from intel_desk.models import Finding, Picture, Plan, Quote, Task, Update

OLD = "The registry removed forty packages on Monday after the attack."
NEW = "The registry said on Tuesday that ninety packages were removed."
PLAN = Plan("Registry attack", ["What happened?"], ["registry"], [])


def picture(reliability="B", confidence="low"):
    known = Finding(1, OLD, "fact", "", confidence, "", [Quote(7, OLD)], [], number=3)
    known.changed = "2026-12-20"
    item = make_item(7, OLD, reliability=reliability)
    return Picture(PLAN, {3: known}, {7: item}, ["A court case"], last_item=9, last_finding=3)


def answer(**more):
    base = {
        "kind": "new",
        "known": 0,
        "question": 1,
        "statement": NEW,
        "change": "The number went up.",
        "importance": "major",
        "event_date": f"{NOW:%Y-%m-%d}",
        "type": "fact",
        "likelihood": "not applicable",
        "confidence": "high",
        "reasoning": "",
        "evidence": [{"item": 10, "quote": NEW}],
        "indicator": 0,
    }
    return base | more


def verdict(finding=1, **more):
    base = {"verdict": "supported", "single_origin": False, "separate_parts": False, "note": ""}
    return {"finding": finding} | base | more


def compare(changes, verdicts=None, known=None, **item):
    known = known or picture()
    new = make_item(10, NEW, **{"reliability": "B"} | item)
    since = NOW - dt.timedelta(days=1)
    update = Update(Task("The registry attack"), PLAN, "m", since, [new], first_item=10)
    answers = [{"changes": changes}]
    if verdicts != []:
        answers.append({"verdicts": verdicts or [verdict(n + 1) for n in range(len(changes))]})
    llm = make_llm(answers)
    Analyst(llm).compare(update, known)
    return update, llm


def test_new_finding_gets_its_own_number_and_is_graded():
    update, llm = compare([answer(indicator=1)], reliability="A")
    (change,) = update.changes
    assert (change.kind, change.importance, change.finding.number) == ("new", "major", 4)
    assert change.finding.confidence == "moderate"  # One source never gives more than this.
    assert change.indicator == "A court case"
    sent = llm.sent[0]["messages"][1]["content"]
    assert f"3. (low confidence, since 2026-12-20) {OLD}" in sent and NEW in sent


def test_update_keeps_the_number_and_what_was_said_before():
    update, _ = compare([answer(kind="update", known=3)])
    (change,) = update.changes
    assert change.finding.number == 3 and change.finding.statement == NEW
    assert change.before == OLD and change.finding.evidence == [Quote(10, NEW)]


def test_confirmation_adds_evidence_and_matters_only_when_confidence_rises():
    raised, _ = compare([answer(kind="confirmation", known=3, importance="minor")])
    (change,) = raised.changes
    assert [q.item for q in change.finding.evidence] == [7, 10]
    assert change.finding.statement == OLD and change.finding.credibility == 1
    assert (change.confidence_before, change.finding.confidence) == ("low", "moderate")
    assert change.importance == "notable"

    known = picture(confidence="moderate")
    same, _ = compare([answer(kind="confirmation", known=3)], known=known)
    assert same.changes[0].importance == "minor"


def test_confirmation_from_the_same_publisher_adds_nothing():
    update, _ = compare([answer(kind="confirmation", known=3)], origin="site7.example")
    assert update.changes[0].finding.confidence == "low"
    assert update.changes[0].importance == "minor"


def test_contradiction_lowers_the_known_finding_and_always_matters():
    known = picture("A", confidence="high")
    update, _ = compare([answer(kind="contradiction", known=3, importance="minor")], known=known)
    (change,) = update.changes
    assert change.importance == "notable" and change.text == NEW and change.before == OLD
    assert change.finding.statement == OLD and change.finding.against == [Quote(10, NEW)]
    assert change.finding.confidence == "moderate" and change.finding.credibility == 4


def test_old_and_undated_events_are_not_presented_as_urgent():
    old, _ = compare([answer(event_date="2026-01-05")])
    assert old.changes[0].importance == "minor"
    assert old.changes[0].notes == ["old_event:2026-01-05"]
    undated, _ = compare([answer(event_date="")], published=None)
    assert undated.changes[0].importance == "notable" and undated.changes[0].notes == ["undated"]


def test_weak_sources_and_partial_support_lower_the_importance():
    weak, _ = compare([answer()], reliability="F")
    assert weak.changes[0].finding.confidence == "low"
    assert weak.changes[0].importance == "notable"
    partly, _ = compare([answer(importance="notable")], [verdict(verdict="partly")])
    assert partly.changes[0].importance == "minor"


def test_invented_quotes_unsupported_claims_and_old_items_are_left_out():
    made_up = {"item": 10, "quote": "Nobody wrote this sentence."}
    invented, _ = compare([answer(evidence=[made_up])], [])
    from_before, _ = compare([answer(evidence=[{"item": 7, "quote": OLD}])], [])
    rejected, _ = compare([answer()], [verdict(verdict="unsupported")])
    for update in (invented, from_before, rejected):
        assert update.changes == [] and update.left_out == 1


def test_unknown_number_and_second_use_become_new_findings():
    update, _ = compare([answer(kind="update", known=n) for n in (3, 3, 99)])
    found = [(c.kind, c.finding.number) for c in update.changes]
    assert found == [("update", 3), ("new", 4), ("new", 5)]


def test_failed_second_check_leaves_low_confidence():
    known = picture()
    new = make_item(10, NEW, reliability="A")
    update = Update(Task("The attack"), PLAN, "m", NOW, [new], first_item=10)
    Analyst(make_llm([{"changes": [answer()]}, httpx.Response(401)])).compare(update, known)
    (change,) = update.changes
    assert change.finding.confidence == "low" and "not_reviewed" in change.finding.notes
    assert "Second check" in update.limits[0]


def test_offline_lists_new_passages():
    new = make_item(10, NEW)
    update = Update(Task("The attack"), PLAN, "offline", NOW, [new], first_item=10)
    OfflineAnalyst().compare(update, picture())
    assert [(c.kind, c.text) for c in update.changes] == [("passage", NEW)]


def test_reposts_of_known_items_are_not_new():
    story = "The registry removed forty packages on Monday after the attack was found by a user."
    known = make_item(7, story)
    repost = make_item(0, story, url="https://other.example/a", origin="other.example")
    fresh = make_item(0, "A registry spokesperson confirmed that tokens were stolen from a server.")
    found = select([repost, fresh], Task("x"), ["registry"], known=[known], first=10)
    assert [item.text for item in found] == [fresh.text]


def test_added_text():
    before = "Prices\nBasic 10\nPro 20"
    assert added_text(before, "Prices\nBasic  10\nPro 25") == "Pro 25"
    assert added_text(before, "Prices\nPro 20") == ""
