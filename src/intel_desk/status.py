"""A short summary for the control center, read from the finished folders only."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from .watch import Watches

NAME = re.compile(r"[a-z0-9-]+")


def runs(output: Path) -> list[dict]:
    """Every report, newest first."""
    found = []
    for path in output.glob("*/run.json") if output.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if NAME.fullmatch(path.parent.name) and isinstance(data, dict):
            found.append(data | {"id": path.parent.name})
    return sorted(found, key=lambda run: run.get("started", ""), reverse=True)


def close_interrupted(output: Path) -> None:
    """Reports that were still running when the program stopped will never finish."""
    for run in runs(output):
        if run.get("state") == "running":
            run |= {"state": "failed", "error": "The program was closed before the report was done"}
            path = output / run["id"] / "run.json"
            path.write_text(json.dumps(run, ensure_ascii=False, indent=1), encoding="utf-8")


def summary(output: Path, mode: str, watches: Watches | None = None) -> dict:
    watches = watches or Watches(output)
    found = runs(output)
    watched = watches.all()
    recent = (dt.datetime.now(dt.UTC) - dt.timedelta(days=7)).isoformat()
    attention = []
    for watch in watched:
        if watch.failures and not watch.paused:
            attention.append(
                {
                    "id": f"{watch.id}-failed-since-{watch.last_check}",
                    "title": f"Check failed: {watch.title}",
                    "detail": watch.error,
                    "at": watch.history[0]["at"],
                    "page": f"/watches/{watch.id}",
                }
            )
    active = sum(not watch.paused for watch in watched)
    if active and mode != "offline" and watches.out_of_money:
        month = f"{watches.now():%Y-%m}"
        attention.append(
            {
                "id": f"watch-budget-{month}",
                "title": "The watches used their budget for this month",
                "detail": "Raise INTEL_WATCH_BUDGET to go on.",
                "at": watches.now().isoformat(),
                "page": "/",
            }
        )
    for run in found:
        if run.get("started", "") < recent or run.get("state") == "running":
            continue
        failed = run["state"] == "failed"
        detail = run.get("error", "") if failed else f"{run.get('findings', 0)} findings to review."
        kind = "Report failed" if failed else "Report ready"
        if "changes" in run and not failed:
            kind, detail = "Changed", f"{run['changes']} changes since the last check."
        attention.append(
            {
                "id": f"{run['id']}-{run['state']}",
                "title": f"{kind}: {run.get('title', '')}",
                "detail": detail,
                "at": run.get("finished") or run["started"],
                "page": f"/reports/{run['id']}",
            }
        )
    count = {s: sum(r.get("state") == s for r in found) for s in ("running", "done", "failed")}
    return {
        "ok": True,
        "mode": mode,
        "counts": [{"label": label, "value": value} for label, value in count.items()]
        + [{"label": "watches", "value": active}],
        "attention": attention,
    }
