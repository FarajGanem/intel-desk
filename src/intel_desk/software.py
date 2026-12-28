"""The software someone uses, and whether a vulnerability record is about it."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cmp_to_key
from itertools import zip_longest
from pathlib import Path

MAX_SOFTWARE = 25  # names; package lists may be longer
MAX_PACKAGES = 1000
FILLER = "the and for of open source software server appliance appliances product all"
GENERIC = set(FILLER.split())
EARLY = {"a", "alpha", "b", "beta", "c", "rc", "pre", "preview", "dev", "snapshot", "m"}
ANY = {"", "0", "*", "-", "n/a", "all", "any", "unspecified"}


@dataclass(frozen=True)
class Software:
    name: str  # as written, or a package address such as pkg:npm/lodash@4.17.20
    version: str = ""
    exposed: bool | None = None  # reachable from the internet. None means not stated

    @property
    def is_package(self) -> bool:
        return self.name.startswith("pkg:")


def parse(text: str) -> list[Software]:
    """One entry per line: name, version, exposed. Or a CycloneDX file with package addresses."""
    if text.lstrip().startswith("{"):
        return _from_sbom(text)
    found = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip() if not line.startswith("pkg:") else line.strip()
        parts = [part.strip() for part in line.split(",")]
        if not parts[0]:
            continue
        exposed, version = None, ""
        for part in parts[1:]:
            if part.lower() in {"exposed", "internal"}:
                exposed = part.lower() == "exposed"
            elif part:
                version = part.removeprefix("v") if re.match(r"v\d", part) else part
        found.append(Software(parts[0][:200], version[:60], exposed))
    return _checked(found)


def _from_sbom(text: str) -> list[Software]:
    try:
        data = json.loads(text)
        parts = [c.get("purl", "") for c in data.get("components", [])]
    except (ValueError, AttributeError, TypeError) as error:
        raise ValueError("this is not a CycloneDX file") from error
    found = [Software(p.split("?")[0]) for p in parts if p.startswith("pkg:") and "@" in p]
    if not found:
        raise ValueError("the CycloneDX file lists no package addresses with a version")
    return _checked(found)


def _checked(found: list[Software]) -> list[Software]:
    found = list(dict.fromkeys(found))
    if sum(not s.is_package for s in found) > MAX_SOFTWARE:
        raise ValueError(f"list at most {MAX_SOFTWARE} products")
    if len(found) > MAX_PACKAGES:
        raise ValueError(f"list at most {MAX_PACKAGES} packages")
    for one in found:
        if one.is_package and "@" not in one.name[5:]:
            raise ValueError(f"{one.name} has no version, such as pkg:npm/lodash@4.17.20")
    return found


def default_task(found: list[Software] | tuple[Software, ...], language: str) -> str:
    """The question to ask when someone gives a list of software and nothing else."""
    if not found:
        return ""
    names = [s.name.split("@")[0].removeprefix("pkg:") for s in found[:8]]
    listed = ", ".join(names) + (", ..." if len(found) > 8 else "")
    if language == "he":
        return f"אילו איומים ותקיפות פוגעים כרגע בתוכנות האלה: {listed}?"
    return f"Which threats and attacks affect this software now: {listed}?"


def read(path: Path) -> list[Software]:
    try:
        found = parse(path.read_text(encoding="utf-8-sig"))
    except OSError as error:
        raise ValueError(f"{path} could not be read") from error
    if not found:
        raise ValueError(f"{path} lists no software")
    return found


# Names


def words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.casefold()))


def is_about(name: str, vendor: str, product: str) -> bool:
    """True when a record is about this product, and not about one with a longer name.

    "nginx" is about NGINX Open Source, but not about Nginx UI, which is someone else's program.
    """
    wanted, made_by, called = words(name), words(vendor), words(product)
    if "".join(re.findall(r"[a-z0-9]+", name.casefold())) in {
        "".join(re.findall(r"[a-z0-9]+", text.casefold())) for text in (product, vendor + product)
    }:
        return True
    core = called - GENERIC
    return bool(core & wanted and wanted - GENERIC <= called | made_by and core <= wanted | made_by)


def is_similar(name: str, vendor: str, product: str) -> bool:
    return words(name) - GENERIC <= words(vendor) | words(product)


# Versions


def _parts(version: str) -> list[int | str]:
    text = version.casefold().split("+")[0]
    return [int(p) if p.isdigit() else p for p in re.findall(r"\d+|[a-z]+", text)]


def readable(version: str) -> bool:
    """A single version, and not a sentence or a pattern such as 1.x."""
    return bool(re.fullmatch(r"[vVrR]?\d[\w.+~-]*", version.strip())) and not re.search(
        r"\.[xX*]\b|\*", version
    )


def compare(one: str, other: str) -> int:
    """-1, 0 or 1. 1.0-rc1 comes before 1.0, and a hotfix such as 10.2.9-h1 after 10.2.9."""
    for a, b in zip_longest(_parts(one), _parts(other)):
        if a == b:
            continue
        if a is None or b is None:
            left = b if a is None else a
            if left == 0:
                continue
            later = not (isinstance(left, str) and left in EARLY)
            return (1 if later else -1) * (1 if b is None else -1)
        if isinstance(a, int) != isinstance(b, int):
            return 1 if isinstance(a, int) else -1
        return 1 if a > b else -1
    return 0


@dataclass(frozen=True)
class Verdict:
    status: str  # affected, not_affected or unknown
    fixed: str = ""


def _branch_fixes(version: str, entry: dict, start: str, end: str) -> list[str]:
    """Fixes for this release line, which some records give as a small range inside a large one.

    F5 writes "1.29.2 to 1.31.6" and "1.30.4 to 1.30.5" for a flaw that 1.30.5 fixes as well.
    """
    found = []
    for given in entry.get("versions") or []:
        low, high = str(given.get("version", "")), str(given.get("lessThan") or "")
        if given.get("status") != "affected" or not readable(low) or not readable(high):
            continue
        inside = start.casefold() in ANY or compare(low, start) >= 0
        smaller = end == "*" or compare(high, end) < 0
        if inside and smaller and _parts(high)[:2] == _parts(version)[:2]:
            found.append(high)
    return found


def judge(version: str, entry: dict) -> Verdict:
    """Compare a version with one "affected" entry of a CVE record."""
    if not version or not readable(version):
        return Verdict("unknown")
    unclear = passed = False
    affected, fixes = False, []  # One version can be in several ranges, each with its own fix.
    for given in entry.get("versions") or []:
        start = str(given.get("version", "")).strip()
        end = str(given.get("lessThan") or given.get("lessThanOrEqual") or "").strip()
        listed = given.get("status")
        if given.get("versionType") == "git":
            unclear = True
            continue
        if not end:
            if start.casefold() in ANY:
                if listed == "affected":
                    return Verdict("affected")
                continue
            if not readable(start):
                unclear = unclear or listed == "affected"
            elif compare(version, start) == 0:
                if listed == "affected":
                    affected = True
                elif not affected:
                    return Verdict("not_affected")
            continue
        if (start.casefold() not in ANY and not readable(start)) or (
            end != "*" and not readable(end)
        ):
            unclear = True
            continue
        if start.casefold() not in ANY and compare(version, start) < 0:
            continue
        order = -1 if end == "*" else compare(version, end)
        inside = order < 0 or (order == 0 and "lessThanOrEqual" in given)
        if not inside:
            passed = passed or listed == "affected"
            continue
        status, fixed = listed, given.get("lessThan", "") if listed == "affected" else ""
        for change in given.get("changes") or []:
            at = str(change.get("at", ""))
            if readable(at) and compare(version, at) >= 0:
                status = change.get("status")
            elif change.get("status") == "unaffected":
                fixed = at
        if status == "affected":
            branch = _branch_fixes(version, entry, start, end)
            if branch and not next_version(version, branch):
                unclear = True  # Probably fixed, but the record also says that it is affected.
                continue
            affected = True
            fixes += [fix for fix in (fixed, *branch) if readable(fix)]
        elif not affected:
            return Verdict("not_affected")
    if affected:
        return Verdict("affected", next_version(version, fixes))
    if unclear:
        return Verdict("unknown")
    default = entry.get("defaultStatus")
    if default == "affected":
        return Verdict("affected")
    return Verdict("not_affected" if default == "unaffected" or passed else "unknown")


def judge_cpe(version: str, match: dict) -> Verdict:
    """Compare a version with one entry that the NVD analysts wrote."""
    if not version or not readable(version):
        return Verdict("unknown")
    own = match["criteria"].split(":")[5]
    limits = {k: v for k, v in match.items() if k.startswith("version")}
    if own not in {"*", "-"}:
        same = readable(own) and compare(version, own) == 0
        return Verdict("affected" if same else "not_affected")
    if own == "-" and not limits:
        return Verdict("unknown")
    if not all(readable(limit) for limit in limits.values()):
        return Verdict("unknown")
    outside = (
        (
            "versionStartIncluding" in limits
            and compare(version, limits["versionStartIncluding"]) < 0
        )
        or (
            "versionStartExcluding" in limits
            and compare(version, limits["versionStartExcluding"]) <= 0
        )
        or ("versionEndIncluding" in limits and compare(version, limits["versionEndIncluding"]) > 0)
        or (
            "versionEndExcluding" in limits and compare(version, limits["versionEndExcluding"]) >= 0
        )
    )
    if outside:
        return Verdict("not_affected")
    return Verdict("affected", limits.get("versionEndExcluding", ""))


def next_version(version: str, fixes: list[str]) -> str:
    """The lowest fixed version above the one in use."""
    higher = [fix for fix in fixes if compare(fix, version) > 0]
    return min(higher, key=cmp_to_key(compare), default="")


def combine(version: str, verdicts: list[Verdict]) -> Verdict:
    """The most serious answer wins, because a wrong all-clear is the worse mistake."""
    for status in ("affected", "unknown", "not_affected"):
        found = [v for v in verdicts if v.status == status]
        if found:
            return Verdict(status, next_version(version, [v.fixed for v in found if v.fixed]))
    return Verdict("unknown")
