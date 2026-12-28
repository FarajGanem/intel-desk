"""Rules that grade evidence. The model proposes a confidence level, this file can only lower it.

Terms follow two public standards: the Admiralty code (source A-F, information 1-6) and the
likelihood scale and confidence levels of ICD 203.
"""

from __future__ import annotations

from .models import Finding, Item

CONFIDENCE = ["low", "moderate", "high"]
LIKELIHOOD = {
    "almost no chance": "1-5%",
    "very unlikely": "5-20%",
    "unlikely": "20-45%",
    "roughly even chance": "45-55%",
    "likely": "55-80%",
    "very likely": "80-95%",
    "almost certain": "95-99%",
}


def independent_sources(items: list[Item]) -> list[Item]:
    """One item per publisher and per text. Reposts count together with their original."""
    origins: set[str] = set()
    texts: set[int] = set()
    found = []
    for item in sorted(items, key=lambda i: (i.reliability, i.number)):
        text = item.same_as or item.number
        if item.origin not in origins and text not in texts:
            found.append(item)
        origins.add(item.origin)
        texts.add(text)
    return found


def grade(
    finding: Finding,
    items: dict[int, Item],
    *,
    single_origin: bool = False,
    separate_parts: bool = False,
) -> None:
    """Set the information credibility, and cap the confidence by what the sources allow."""
    sources = independent_sources([items[quote.item] for quote in finding.evidence])
    # Sources that repeat each other, or that cover different incidents, do not confirm a claim.
    unconfirmed = (single_origin or separate_parts) and len(sources) > 1
    count = 1 if unconfirmed else len(sources)
    good = [s for s in sources if s.reliability in "AB"]
    known = [s for s in sources if s.reliability in "ABC"]

    if finding.against:
        finding.credibility = 4
    elif count >= 2 and good:
        finding.credibility = 1
    elif count >= 2:
        finding.credibility = 2
    elif known:
        finding.credibility = 3
    else:
        finding.credibility = 6

    if finding.kind == "excerpt":
        return
    if count >= 3 and good and not finding.against:
        cap = "high"
    elif (
        count >= 3
        or (count >= 2 and known)
        or (unconfirmed and good)
        or any(s.reliability == "A" for s in sources)
    ):
        cap = "moderate"
    else:
        cap = "low"
    if unconfirmed:
        finding.notes.append("single_origin" if single_origin else "separate_parts")
    lower(finding, cap)


def step_down(finding: Finding) -> None:
    """One level less, for a finding that its sources support only in part."""
    lower(finding, CONFIDENCE[max(0, CONFIDENCE.index(finding.confidence) - 1)])


def lower(finding: Finding, cap: str) -> None:
    if CONFIDENCE.index(finding.confidence) > CONFIDENCE.index(cap):
        finding.confidence = cap
        if "capped" not in finding.notes:
            finding.notes.append("capped")
