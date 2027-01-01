"""Measures how correct the assessment is, on made-up cases whose answers are known.

    python evaluation/measure.py run            asks the model, which costs money
    python evaluation/measure.py score FILE     scores saved answers again, for free

The places, companies and events in the cases do not exist, so the model cannot know them. The
score is made by code from patterns in the case files. What no pattern covers is listed, so that a
person can judge it. The files in cases/ say what is expected and which trap each case contains.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from intel_desk.analyst import Analyst
from intel_desk.evidence import mark_copies
from intel_desk.grading import CONFIDENCE
from intel_desk.llm import DEFAULT_MODEL, LLMError, OpenRouter
from intel_desk.models import Item, Plan, Report, Task

HERE = Path(__file__).parent


def load(folder: Path = HERE / "cases") -> dict[str, dict]:
    return {p.stem: tomllib.loads(p.read_text("utf-8")) for p in sorted(folder.glob("*.toml"))}


def make_report(case: dict, engine: str) -> Report:
    items = []
    for number, raw in enumerate(case["texts"], 1):
        day = dt.datetime.fromisoformat(raw["day"]).replace(hour=12, tzinfo=dt.UTC)
        url = f"https://{raw['site']}/{number}"
        kind = "telegram" if raw["site"].startswith("t.me/") else "page"
        texts = (raw["title"], raw["text"].strip())
        item = Item(kind, raw["source"], raw["site"], url, *texts, day, raw["rating"])
        item.number = number
        items.append(item)
    mark_copies(items)
    plan = Plan(case["task"], case["questions"], [], [])
    return Report(Task(case["task"]), plan, engine, items)


def ask(name: str, case: dict, model: str, key: str) -> dict:
    analyst = Analyst(OpenRouter(key, model, 1.0))
    report = make_report(case, model)
    try:
        analyst.assess(report)
    except LLMError as error:
        return {"case": name, "error": str(error), "cost": analyst.cost}
    if any("not_reviewed" in finding.notes for finding in report.findings):
        return {"case": name, "error": "the second check did not run", "cost": analyst.cost}
    return {
        "case": name,
        "cost": round(analyst.cost, 4),
        "left_out": report.left_out,
        "findings": [
            {
                "question": f.question,
                "statement": f.statement,
                "kind": f.kind,
                "confidence": f.confidence,
                "notes": f.notes,
                "quotes": [[q.item, q.text] for q in f.evidence],
            }
            for f in report.findings
        ],
    }


def fits(rule: dict, text: str) -> bool:
    """All patterns are in the text, and none of those that make it harmless."""
    text = text.lower()
    return all(re.search(p, text) for p in rule["all"]) and not any(
        re.search(p, text) for p in rule.get("unless", [])
    )


def score(case: dict, answer: dict) -> dict:
    findings = answer["findings"]
    facts, wrong = case.get("facts", []), case.get("wrong", [])
    result = {
        "facts": len(facts),
        "missed": [f["text"] for f in facts if not any(fits(f, x["statement"]) for x in findings)],
        "right": [],
        "wrong": [],
        "open": [],
        "too_sure": [],
    }
    for x in findings:
        said = {"statement": x["statement"], "confidence": x["confidence"]}
        if broken := [w["text"] for w in wrong if fits(w, x["statement"])]:
            result["wrong"].append(said | {"why": broken})
        elif any(fits(f, x["statement"]) for f in facts):
            result["right"].append(said)
        else:
            result["open"].append(said)
        for cap in case.get("caps", []):
            above = CONFIDENCE.index(x["confidence"]) > CONFIDENCE.index(cap["most"])
            if above and fits(cap, x["statement"]):
                result["too_sure"].append(said | {"why": cap["text"]})
    return result


def summary(cases: dict[str, dict], saved: dict) -> dict:
    """The totals. The verdicts of a person on open findings count when the file has them."""
    judged = saved.get("judged", {})  # statement -> right or wrong
    total = {"cases": 0, "failed": 0, "facts": 0, "found": 0, "findings": 0, "right": 0}
    total |= {"wrong": 0, "open": 0, "too_sure": 0}
    by_level = {level: [0, 0] for level in CONFIDENCE}
    for answer in saved["answers"]:
        if "error" in answer:
            total["failed"] += 1
            continue
        case = cases[answer["case"]]
        s = score(case, answer)
        for said in list(s["open"]):
            if verdict := judged.get(said["statement"]):
                s["open"].remove(said)
                s[verdict].append(said)
        total["cases"] += 1
        total["facts"] += s["facts"]
        total["found"] += s["facts"] - len(s["missed"])
        total["findings"] += len(answer["findings"])
        for name in ("right", "wrong", "open", "too_sure"):
            total[name] += len(s[name])
        for name, place in (("right", 0), ("wrong", 1)):
            for said in s[name]:
                by_level[said["confidence"]][place] += 1
    total["cost"] = round(sum(a["cost"] for a in saved["answers"]), 2)
    total["by_confidence"] = {k: {"right": r, "wrong": w} for k, (r, w) in by_level.items()}
    return total


def show(cases: dict[str, dict], saved: dict) -> None:
    for answer in saved["answers"]:
        print(f"\n{answer['case']}: {answer['cost']:.2f} dollars")
        if "error" in answer:
            print(f"  FAILED {answer['error']}")
            continue
        s = score(cases[answer["case"]], answer)
        print(f"  {s['facts'] - len(s['missed'])} of {s['facts']} facts, {len(s['right'])} right")
        for name in ("missed", "wrong", "too_sure", "open"):
            for entry in s[name]:
                line = entry if isinstance(entry, str) else entry["statement"]
                print(f"  {name.upper()}: {line}")
    print("\n" + json.dumps(summary(cases, saved), indent=1))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("action", choices=["run", "score"])
    parser.add_argument("file", nargs="?", type=Path, help="saved answers to score")
    parser.add_argument("--model", default=os.environ.get("INTEL_MODEL", DEFAULT_MODEL))
    parser.add_argument("--cases", default="", help="numbers of the cases, such as 01,05")
    args = parser.parse_args()
    cases = load()
    if args.action == "score":
        if not args.file:
            sys.exit("Give the file with the saved answers")
        show(cases, json.loads(args.file.read_text("utf-8")))
        return
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        sys.exit("Set OPENROUTER_API_KEY. This asks the model twice for every case")
    chosen = {n: c for n, c in cases.items() if not args.cases or n[:2] in args.cases.split(",")}
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(lambda one: ask(*one, args.model, key), chosen.items()))
    target = HERE / "results" / f"{args.model.replace('/', '-')}.json"
    target.parent.mkdir(exist_ok=True)
    before = json.loads(target.read_text("utf-8")) if target.is_file() else {}
    # Cases that were not asked again keep their answers.
    kept = [a for a in before.get("answers", []) if a["case"] in cases and a["case"] not in chosen]
    answers = sorted([*kept, *answers], key=lambda a: a["case"])
    saved = {"model": args.model, "day": f"{dt.date.today()}", "answers": answers}
    saved["judged"] = before.get("judged", {})
    target.write_text(json.dumps(saved, ensure_ascii=False, indent=1), encoding="utf-8")
    show(cases, saved)
    print(f"\nSaved in {target}")


if __name__ == "__main__":
    main()
