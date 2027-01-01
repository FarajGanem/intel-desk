"""A local page for starting tasks and reading reports. It listens on this computer only."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import competitors, lookalikes
from . import vendors as records
from .models import Task
from .pipeline import Desk, RunError, State, new_folder
from .software import default_task, parse
from .status import close_interrupted, runs
from .watch import Watch, WatchError, Watches, every, interval

log = logging.getLogger(__name__)
FILES = {
    "report.html": "text/html",
    "report.md": "text/markdown",
    "sources.csv": "text/csv",
    "evidence.json": "application/json",
    "vulnerabilities.csv": "text/csv",
    "spread.csv": "text/csv",
    "prices.csv": "text/csv",
    "jobs.csv": "text/csv",
    "lookalikes.csv": "text/csv",
    "connections.csv": "text/csv",
    "vendors.csv": "text/csv",
    "map.svg": "image/svg+xml",
    "stix.json": "application/json",
    "attack-layer.json": "application/json",
}


def split(text: str) -> tuple[str, ...]:
    """Values separated by commas or new lines."""
    return tuple(v.strip() for v in text.replace("\n", ",").split(",") if v.strip())


def create_app(
    make_desk: Callable[[], Desk],
    output: Path,
    mode: str,
    watches: Watches | None = None,
    tick: float = 30,
) -> FastAPI:
    watches = watches or Watches(output)
    queued: set[str] = set()  # watches that wait for a check or are in one
    templates = Jinja2Templates(Path(__file__).parent / "templates")
    worker = ThreadPoolExecutor(max_workers=1)  # One report at a time keeps requests polite.

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        close_interrupted(output)
        schedule = asyncio.create_task(keep_checking())
        yield
        schedule.cancel()
        worker.shutdown(wait=False, cancel_futures=True)

    app = FastAPI(title="Intel Desk", docs_url=None, redoc_url=None, lifespan=lifespan)
    # Without this, a hostile website could point its own name at this computer and read reports.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def work(task: Task, folder: Path, state: State) -> None:
        try:
            make_desk().run(task, folder, state)
        except RunError as error:
            log.warning("Report %s failed: %s", folder.name, error)
        except Exception as error:
            if state.data["state"] == "running":
                state.finish("failed", error=str(error))
            log.exception("Report %s failed", folder.name)

    def look(name: str) -> None:
        try:
            watches.check(name, make_desk)
        except WatchError as error:  # Another window is checking, or there is no money left.
            log.info("%s: %s", name, error)
        except Exception:
            log.exception("The check of %s failed", name)
        finally:
            queued.discard(name)

    def enqueue(name: str) -> None:
        if name not in queued:
            queued.add(name)
            worker.submit(look, name)

    async def keep_checking() -> None:
        while True:
            try:
                due = await asyncio.to_thread(watches.due)
                if mode == "offline" or not watches.out_of_money:
                    for watch in due:
                        enqueue(watch.id)
                await asyncio.to_thread(watches.deliver_waiting)
            except Exception:
                log.exception("The schedule of the watches stopped for a moment")
            await asyncio.sleep(tick)

    def own_page_only(request: Request) -> None:
        if request.headers.get("sec-fetch-site", "same-origin") not in {"same-origin", "none"}:
            raise HTTPException(403, "Send this form from the Intel Desk page")

    def find_watch(name: str) -> Watch:
        try:
            return watches.get(name)
        except WatchError as error:
            raise HTTPException(404, str(error)) from error

    def find(name: str) -> dict:
        run = next((r for r in runs(output) if r["id"] == name), None)
        if not run:
            raise HTTPException(404, "No such report")
        return run

    def files(name: str) -> list[str]:
        return [file for file in FILES if (output / name / file).is_file()]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        view = {
            "runs": runs(output),
            "mode": mode,
            "watches": watches.all(),
            "queued": queued,
            "every": every,
        }
        return templates.TemplateResponse(request, "home.html", view)

    @app.post("/tasks")
    def start(
        request: Request,
        task: Annotated[str, Form(max_length=2000)] = "",
        language: Annotated[Literal["en", "he"], Form()] = "en",
        days: Annotated[int, Form(ge=1, le=365)] = 30,
        keywords: Annotated[str, Form(max_length=1000)] = "",
        channels: Annotated[str, Form(max_length=1000)] = "",
        urls: Annotated[str, Form(max_length=5000)] = "",
        software: Annotated[str, Form(max_length=100_000)] = "",
        kind: Annotated[Literal["question", "claim"], Form()] = "question",
        companies: Annotated[str, Form(max_length=5000)] = "",
        brands: Annotated[str, Form(max_length=2000)] = "",
        vendors: Annotated[str, Form(max_length=5000)] = "",
        mapped: Annotated[bool, Form()] = False,
        repeat: Annotated[Literal["", "6h", "1d", "1w"], Form()] = "",
    ):
        own_page_only(request)
        try:
            listed = tuple(parse(software))
        except ValueError as error:
            raise HTTPException(422, f"Software: {error}") from error
        try:
            rivals = tuple(competitors.parse(companies))
        except ValueError as error:
            raise HTTPException(422, f"Competitors: {error}") from error
        try:
            domains = tuple(lookalikes.parse(brands))
        except ValueError as error:
            raise HTTPException(422, f"Domains: {error}") from error
        try:
            checked = tuple(records.parse(vendors))
        except ValueError as error:
            raise HTTPException(422, f"Vendors: {error}") from error
        task = task.strip() or default_task(listed, language)
        task = task or competitors.default_task(rivals, language)
        task = task or lookalikes.default_task(domains, language)
        task = task or records.default_task(checked, language)
        if len(task) < 5:
            raise HTTPException(422, "Write what you want to know, or fill in one of the lists")
        job = Task(
            task,
            language,
            days,
            keywords=split(keywords),
            channels=split(channels),
            urls=split(urls),
            software=listed,
            companies=rivals,
            claim=kind == "claim",
            brands=domains,
            mapped=mapped,
            vendors=checked,
        )
        if repeat:
            watch = watches.add(job, interval(repeat))
            enqueue(watch.id)
            return RedirectResponse(f"/watches/{watch.id}", 303)
        folder = new_folder(output, job)
        worker.submit(work, job, folder, State(folder, job))
        return RedirectResponse(f"/reports/{folder.name}", 303)

    @app.get("/watches/{name}", response_class=HTMLResponse)
    def show_watch(request: Request, name: str):
        watch = find_watch(name)
        findings = watch.picture.findings.values() if watch.picture else []
        view = {
            "watch": watch,
            "busy": name in queued,
            "findings": sorted(findings, key=lambda f: (f.changed, f.number), reverse=True),
            "every": every(watch.hours),
            "telegram": bool(watches.telegram),
            "spent": watches.spent(),
            "budget": watches.budget,
            "mode": mode,
        }
        return templates.TemplateResponse(request, "watch.html", view)

    @app.post("/watches/{name}/{action}")
    def change_watch(
        request: Request, name: str, action: Literal["check", "pause", "resume", "delete"]
    ):
        own_page_only(request)
        find_watch(name)
        if action == "check":
            enqueue(name)
        elif action == "delete":
            watches.remove(name)
            return RedirectResponse("/", 303)
        else:
            watches.pause(name, action == "pause")
        return RedirectResponse(f"/watches/{name}", 303)

    @app.get("/reports/{name}", response_class=HTMLResponse)
    def show(request: Request, name: str):
        return templates.TemplateResponse(
            request, "run.html", {"run": find(name), "mode": mode, "files": files(name)}
        )

    @app.get("/reports/{name}/{file}")
    def download(name: str, file: str):
        path = output / find(name)["id"] / file
        if file not in FILES or not path.is_file():
            raise HTTPException(404, "No such file")
        shown = "inline" if file == "report.html" else "attachment"
        # The page shows text from strangers. It is escaped, and this blocks scripts as well.
        headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"}
        return FileResponse(
            path,
            media_type=FILES[file],
            headers=headers,
            filename=f"{name}-{file}",
            content_disposition_type=shown,
        )

    return app
