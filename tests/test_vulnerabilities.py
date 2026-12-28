import datetime as dt
import json

import pytest
from conftest import make_fetcher

from intel_desk.software import Software
from intel_desk.vulnerabilities import (
    EPSS,
    KEV,
    NVD,
    OSV,
    TIMELINE,
    Lookup,
    Vulnerability,
    as_items,
    by_product,
    changes,
    estimate,
    order,
)

TODAY = dt.date.today()
RECENT, OLD = (TODAY - dt.timedelta(days=3)).isoformat(), "2023-01-05"
JSON = "application/json"


def record(cve, product="NGINX Open Source", published=RECENT, options=(), **more):
    versions = [{"version": "1.0", "lessThan": "1.30.7", "status": "affected"}]
    affected = {"vendor": "F5", "product": product, "versions": versions}
    ssvc = {"ssvcData": {"options": [{k: v} for k, v in options]}}
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    return {
        "cve": {
            "id": cve,
            "published": f"{published}T10:00:00.000",
            "descriptions": [{"lang": "en", "value": f"A flaw in {product}."}],
            "affected": [{"affectedData": [affected]}],
            "metrics": {
                "ssvcV203": [ssvc],
                "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": vector}}],
            },
            **more,
        }
    }


class Databases(dict):
    """Pages by address. EPSS answers whatever it is asked."""

    def get(self, url, default=None):
        return self.scores if url.startswith(EPSS) else super().get(url, default)


def lookup(software, records=(), kev=(), extra=None, scores=()):
    def page(content):
        return (200, JSON, json.dumps(content))

    found = {"totalResults": len(records), "vulnerabilities": list(records)}
    pages = Databases(
        {
            KEV: page({"vulnerabilities": list(kev)}),
            f"{NVD}?keywordSearch=nginx&noRejected": page(found),
            **{url: page(content) for url, content in (extra or {}).items()},
        }
    )
    pages.scores = page({"data": list(scores)})
    one = Lookup(make_fetcher(pages), TODAY - dt.timedelta(days=30), [])
    return one.find(software), one.limits


def kev(cve, product="NGINX", added=RECENT, ransomware="Unknown"):
    return {
        "cveID": cve,
        "vendorProject": "F5",
        "product": product,
        "dateAdded": added,
        "shortDescription": "Exploited.",
        "knownRansomwareCampaignUse": ransomware,
    }


def test_cisa_table_is_complete():
    assert len(TIMELINE) == 16
    days = [TIMELINE[key] for key in sorted(TIMELINE, reverse=True)]
    assert days == [
        *[(3, True), (3, False), (3, True), (14, False)],
        *[(3, False), (14, False), (14, False), (60, False)],
        *[(3, True), (14, False), (14, False), (14, False)],
        *[(60, False), (60, False), (None, False), (None, False)],
    ]


def test_from_a_product_to_an_ordered_list():
    slow = [("automatable", "no"), ("technicalImpact", "partial")]
    fast = [("automatable", "yes"), ("technicalImpact", "total")]
    records = [
        record("CVE-2026-1", options=slow),
        record("CVE-2026-2", options=fast),
        record("CVE-2026-3", product="nginx-ui", options=fast),
        record("CVE-2023-4", published=OLD, options=slow),
    ]
    scores = [{"cve": "CVE-2026-2", "epss": "0.5"}]
    listed = [kev("CVE-2023-4", added=OLD, ransomware="Known")]
    found, limits = lookup([Software("nginx", "1.30.2", True)], records, listed, scores=scores)
    assert [(v.id, v.urgency) for v in found] == [
        ("CVE-2026-2", "days"),
        ("CVE-2023-4", "weeks"),
        ("CVE-2026-1", "months"),
    ]
    assert found[0].epss == 0.5 and found[0].fixed == "1.30.7" and not found[0].estimated
    assert found[1].exploited == OLD and found[1].ransomware
    assert limits == []
    fixed, _ = lookup([Software("nginx", "1.30.7", True)], records, listed)
    assert fixed == []


def test_without_a_version_only_recent_ones_are_listed_and_the_rest_counted():
    records = [record("CVE-2026-1"), record("CVE-2023-4", published=OLD)]
    found, limits = lookup([Software("nginx")], records)
    assert [(v.id, v.status) for v in found] == [("CVE-2026-1", "unknown")]
    assert limits == ["nginx: 1 older vulnerabilities could not be checked without a version"]


def test_a_name_that_matches_nothing_gets_a_hint():
    found, limits = lookup([Software("nginx", "1")], [record("CVE-2026-3", product="nginx-ui")])
    assert found == [] and "Similar names: nginx-ui" in limits[0]


def test_an_exploited_entry_that_the_search_does_not_know_yet():
    detail = {f"{NVD}?cveId=CVE-2026-9&noRejected": {"vulnerabilities": [record("CVE-2026-9")]}}
    listed = [kev("CVE-2026-9"), kev("CVE-2026-8"), kev("CVE-2020-1", added=OLD)]
    found, limits = lookup([Software("nginx", "1.30.2", False)], [], listed, detail)
    assert {(v.id, v.status) for v in found} == {
        ("CVE-2026-9", "affected"),
        ("CVE-2026-8", "unknown"),
    }
    assert any("1 older" in line for line in limits)


def test_databases_that_do_not_answer_are_reported():
    one = Lookup(make_fetcher({}), TODAY, [])
    assert one.find([Software("nginx", "1"), Software("pkg:npm/a@1")]) == []
    assert [line.split(":")[0] for line in one.limits] == [
        "CISA's list of exploited vulnerabilities",
        "NVD, nginx",
        "OSV",
    ]


def test_packages():
    purl = "pkg:npm/a"
    fixes = {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5"}]}
    advisory = {
        "id": "GHSA-1",
        "aliases": ["CVE-2026-5"],
        "summary": "Bad input",
        "published": "2026-01-02T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H"}],
        "affected": [{"package": {"purl": purl}, "ranges": [fixes]}],
    }
    malware = {"id": "MAL-2026-1", "summary": "Malicious code in b"}
    vulns = [{"vulns": [{"id": "GHSA-1"}]}, {"vulns": [{"id": "MAL-2026-1"}]}, {}]
    extra = {
        f"{OSV}/querybatch": {"results": vulns},
        f"{OSV}/vulns/GHSA-1": advisory,
        f"{OSV}/vulns/MAL-2026-1": malware,
    }
    software = [Software("pkg:npm/a@1.0"), Software("pkg:npm/b@2"), Software("pkg:npm/c@3")]
    (first, second), limits = lookup(software, extra=extra)
    assert (first.id, first.urgency, first.deadline) == ("MAL-2026-1", "now", (0, True))
    assert (second.id, second.fixed, second.urgency) == ("CVE-2026-5", "1.5", "days")
    assert second.estimated and limits == []
    lines = by_product([first, second], software)
    assert [(p.name, p.version, p.upgrade, sum(p.counts.values())) for p in lines] == [
        ("pkg:npm/a", "1.0", "1.5", 1),
        ("pkg:npm/b", "2", "", 1),
        ("pkg:npm/c", "3", "", 0),
    ]


def make(cve="CVE-2026-1", **more):
    return Vulnerability(cve, "nginx", "1.30.2", True, "affected", "Text", RECENT, **more)


def test_missing_answers_count_as_dangerous_and_no_answers_as_unrated():
    assert make().urgency == "unrated"
    assert make(exploited=RECENT).deadline == (3, True)
    local = make()
    estimate(local, "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H")
    assert (local.automatable, local.total, local.urgency) == (False, False, "months")


@pytest.mark.parametrize(
    ("known", "news"),
    [
        (["weeks", ""], "exploited"),
        (["weeks", RECENT], "urgent"),
        (["days", RECENT], ""),
        (None, "new"),
    ],
)
def test_what_is_news(known, news):
    one = make(exploited=RECENT, automatable=True, total=True)
    found = changes([one], {one.key: known} if known else {})
    assert [v.news for v in found] == ([news] if news else [])


def test_evidence_for_the_model_leaves_out_the_version():
    urgent = make(exploited=RECENT, automatable=True, total=True)
    calm = make("CVE-2026-2", automatable=False, total=False)
    (item,) = as_items(order([calm, urgent]))
    assert "known exploited" in item.text and item.reliability == "A"
    assert "1.30.2" not in item.text + item.title and item.url.endswith(f"#exploited-{RECENT}")
