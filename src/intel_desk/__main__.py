"""Command line: write a report, open the local page, or sign in to Telegram."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import alerts, competitors, lookalikes, vendors
from .analyst import Analyst, OfflineAnalyst
from .config import ConfigError, load_env_file, load_sources
from .labels import LABELS
from .llm import DEFAULT_MODEL, OpenRouter
from .models import Task
from .net import Fetcher, FetchError
from .output import make_pdf
from .pipeline import Desk, RunError, State, new_folder
from .software import Software, default_task, read
from .status import summary
from .watch import WatchError, Watches, every, interval


def is_offline(args) -> bool:
    return args.offline or not os.environ.get("OPENROUTER_API_KEY")


def make_desk(args) -> Desk:
    if is_offline(args):
        analyst = OfflineAnalyst()
    else:
        try:
            limit = float(os.environ.get("INTEL_MAX_COST", "2"))
        except ValueError as error:
            raise ConfigError("INTEL_MAX_COST must be a number") from error
        model = os.environ.get("INTEL_MODEL", DEFAULT_MODEL)
        analyst = Analyst(OpenRouter(os.environ["OPENROUTER_API_KEY"], model, limit))
    return Desk(load_sources(args.sources), Fetcher(), analyst, args.session)


def make_watches(args) -> Watches:
    try:
        budget = float(os.environ.get("INTEL_WATCH_BUDGET", "10"))
    except ValueError as error:
        raise ConfigError("INTEL_WATCH_BUDGET must be a number") from error
    return Watches(args.output, alerts.from_environment(), budget)


def make_task(args) -> Task:
    text = args.task.strip() or default_task(args.software, args.language)
    text = text or competitors.default_task(args.competitors, args.language)
    text = text or lookalikes.default_task(args.lookalikes, args.language)
    text = text or vendors.default_task(args.vendors, args.language)
    if not text:
        sys.exit(
            "Write what you want to know, or give a list with --software, --competitors, "
            "--lookalikes or --vendors"
        )
    return Task(
        text,
        args.language,
        args.days,
        tuple(args.keywords),
        tuple(args.url),
        tuple(args.channel),
        tuple(args.group),
        not args.no_feeds,
        not args.no_search,
        tuple(args.software),
        tuple(args.competitors),
        args.claim,
        tuple(args.lookalikes),
        args.map,
        tuple(args.vendors),
    )


def report(args) -> None:
    task = make_task(args)
    desk = make_desk(args)
    folder = new_folder(args.output, task)
    try:
        made = desk.run(task, folder, State(folder, task, lambda text: print(f"  {text}")))
    except RunError as error:
        sys.exit(f"No report was made: {error}")
    kind = "findings" if made.assessed else "matching passages (no assessment without a key)"
    print(f"\n{made.plan.title}\n{len(made.findings)} {kind} from {len(made.items)} sources")
    for point in made.summary:
        print(f"- {point.text} [{point.confidence} confidence]")
    urgent = [v for v in made.threats.vulnerabilities if v.urgency in {"now", "days"}]
    if made.task.software:
        found = len(made.threats.vulnerabilities)
        print(f"{found} vulnerabilities in your software, {len(urgent)} to fix within 3 days")
    for one in urgent[:10]:
        print(f"- {one.id} in {one.software} {one.version}")
    if made.trail:
        t = LABELS["en"]
        print(f"The claim: {t['claim_status'][made.trail.status]}")
        if first := made.trail.first:
            print(f"Earliest text found: {first.source}, {first.when.replace('T', ' ')}")
    for rival in made.rivals:
        print(
            f"{rival.name}: {len(rival.current)} prices, {len(rival.price_news)} changed. "
            f"{len(rival.jobs)} open jobs, {len(rival.opened)} new. "
            f"{len(rival.launches)} announcements"
        )
    for check in made.checks:
        print(f"{check.vendor.name}: {LABELS['en']['vendor_levels'][check.level]}")
    for fakes in made.impersonation:
        counts = ", ".join(f"{len(fakes.at(name))} {name}" for name in lookalikes.LEVELS[::-1])
        print(f"{fakes.brand.domain}: {len(fakes.found)} similar domains exist ({counts})")
    if made.cost:
        print(f"Cost: ${made.cost:.2f}")
    if args.pdf and not make_pdf(folder):
        print("No PDF: Chrome, Chromium or Edge could not print it. Open report.html and print it.")
    print(f"Saved in {folder}")


def watch(args) -> None:
    watches = make_watches(args)
    try:
        if args.action == "add":
            made = watches.add(make_task(args), args.every)
            print(f"Added {made.id}, checked {every(made.hours)}.")
            print("The first check runs with `intel-desk serve`, or with `intel-desk watch run`.")
        elif args.action == "list":
            for one in watches.all():
                state = "paused" if one.paused else one.error or f"next {one.next_check[:16]} UTC"
                print(f"{one.id}\n  {one.title}\n  {every(one.hours)}, {state}")
        elif args.action == "run":
            run_watches(args, watches)
        elif args.action == "remove":
            watches.remove(args.id)
        else:
            watches.pause(args.id, args.action == "pause")
    except WatchError as error:
        sys.exit(str(error))


def run_watches(args, watches: Watches) -> None:
    """Check one watch, or all that are due. Made for cron, which reads the exit code."""
    watches.deliver_waiting()
    failed = False
    for name in [args.id] if args.id else [one.id for one in watches.due()]:
        print(name)
        entry = watches.check(name, lambda: make_desk(args), lambda text: print(f"  {text}"))
        if entry["state"] == "failed":
            failed = True
            print(f"  Failed: {entry['error']}")
        elif entry["changes"]:
            what = "findings in the first report" if entry.get("first") else "changes"
            print(f"  {entry['changes']} {what}: {args.output / entry['report']}")
        else:
            print("  Nothing changed")
        if entry["cost"]:
            print(f"  Cost: ${entry['cost']:.2f}")
        if problem := watches.get(name).alert_error:
            print(f"  The alert was not sent: {problem}")
    if failed:
        sys.exit(1)


def alert_test(args) -> None:
    telegram = alerts.from_environment()
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        sys.exit("Set TELEGRAM_BOT_TOKEN first. The user guide shows how.")
    try:
        if not telegram:
            chats = alerts.Telegram(token, "").chats()
            for number, name in chats.items():
                print(f"TELEGRAM_CHAT_ID={number}  ({name})")
            sys.exit("Copy the line of your chat to .env." if chats else "Send your bot /start.")
        telegram.send("Intel Desk can reach you here.")
    except alerts.AlertError as error:
        sys.exit(f"Not sent: {error}")
    print("Sent. Look at Telegram.")


def serve(args) -> None:
    import uvicorn

    from .web import create_app

    make_desk(args)  # Shows a mistake in the settings now instead of after the first task.
    mode = "offline" if is_offline(args) else "ai"
    print(f"Open http://127.0.0.1:{args.port}")
    app = create_app(lambda: make_desk(args), args.output, mode, make_watches(args))
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


def telegram_login(args) -> None:
    from .collect.telegram_account import login

    try:
        print(f"Signed in as {login(args.session)}. The session is in {args.session.parent}.")
    except FetchError as error:
        sys.exit(str(error))


def status(args) -> None:
    found = summary(args.output, "offline" if is_offline(args) else "ai", make_watches(args))
    if args.json:
        print(json.dumps(found))
        return
    print(", ".join(f"{c['value']} {c['label']}" for c in found["counts"]))
    for item in found["attention"]:
        print(f"- {item['title']}\n  {item['detail']}")


def words(text: str) -> list[str]:
    return [word.strip() for word in text.split(",") if word.strip()]


def software(text: str) -> list[Software]:
    try:
        return read(Path(text))
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def companies(text: str) -> list[competitors.Company]:
    try:
        return competitors.parse(Path(text).read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def brands(text: str) -> list[lookalikes.Brand]:
    try:
        return lookalikes.parse(Path(text).read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def vendor_list(text: str) -> list[vendors.Vendor]:
    try:
        return vendors.parse(Path(text).read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def hours(text: str) -> int:
    try:
        return interval(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def days(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 365:
        raise argparse.ArgumentTypeError("choose 1 to 365 days")
    return int(text)


def add_task_options(one: argparse.ArgumentParser) -> None:
    one.add_argument("task", nargs="?", default="", help="what you want to know, in your own words")
    one.add_argument(
        "--software", type=software, default=[], help="a file that lists your software"
    )
    one.add_argument(
        "--claim", action="store_true", help="the task is a claim: trace who said it first"
    )
    one.add_argument(
        "--competitors", type=companies, default=[], help="a file that lists companies to compare"
    )
    one.add_argument(
        "--lookalikes",
        type=brands,
        default=[],
        help="a file that lists your domains, to find others that resemble them",
    )
    one.add_argument(
        "--vendors", type=vendor_list, default=[], help="a file that lists companies to check"
    )
    one.add_argument("--map", action="store_true", help="draw who is connected to whom")
    one.add_argument("--language", choices=["en", "he"], default="en")
    one.add_argument("--days", type=days, default=30, help="how far back to look (default 30)")
    one.add_argument("--keywords", type=words, default=[], help="extra words, comma separated")
    one.add_argument("--url", action="append", default=[], help="a page to include")
    one.add_argument("--channel", action="append", default=[], help="a public Telegram channel")
    one.add_argument("--group", action="append", default=[], help="a group your account is in")
    one.add_argument("--no-feeds", action="store_true", help="skip the feeds in sources.toml")
    one.add_argument("--no-search", action="store_true", help="skip web search")


def main() -> None:
    parser = argparse.ArgumentParser(prog="intel-desk", description=__doc__)
    parser.add_argument("--offline", action="store_true", help="collect only, without a model")
    parser.add_argument("--sources", type=Path, default=Path("sources.toml"))
    parser.add_argument("--output", type=Path, default=Path("output"))
    parser.add_argument("--session", type=Path, default=Path("telegram-session/account"))
    commands = parser.add_subparsers(dest="command", required=True)

    one = commands.add_parser("report", help="work on one task")
    add_task_options(one)
    one.add_argument("--pdf", action="store_true", help="also make a PDF")
    one.set_defaults(run=report)

    many = commands.add_parser("watch", help="repeat a task and report what changed")
    many.set_defaults(run=watch)
    actions = many.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="start following a task")
    add_task_options(add)
    add.add_argument("--every", type=hours, default=24, help="6h, 1d or 2w (default 1d)")
    actions.add_parser("list", help="show all watches")
    check = actions.add_parser("run", help="check what is due, or one watch now")
    check.add_argument("id", nargs="?")
    for name in ("pause", "resume", "remove"):
        actions.add_parser(name).add_argument("id")

    test = commands.add_parser("alert-test", help="send a test message to your Telegram")
    test.set_defaults(run=alert_test)

    page = commands.add_parser("serve", help="open the local page")
    page.add_argument("--port", type=int, default=8040)
    page.set_defaults(run=serve)

    sign_in = commands.add_parser("telegram-login", help="allow reading groups you belong to")
    sign_in.set_defaults(run=telegram_login)

    state = commands.add_parser("status", help="show finished and failed reports")
    state.add_argument("--json", action="store_true", help="print it for the control center")
    state.set_defaults(run=status)

    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    load_env_file()
    try:
        args.run(args)
    except ConfigError as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
