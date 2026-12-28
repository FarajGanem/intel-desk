import json

import pytest

from intel_desk.software import (
    Software,
    combine,
    compare,
    default_task,
    is_about,
    judge,
    judge_cpe,
    next_version,
    parse,
)


def test_a_list_of_software():
    text = "# our servers\nnginx, v1.30.2, exposed\n\nPostgreSQL, 16.1, internal  # x\nExchange"
    assert parse(text) == [
        Software("nginx", "1.30.2", True),
        Software("PostgreSQL", "16.1", False),
        Software("Exchange"),
    ]


def test_packages_and_a_cyclonedx_file():
    assert parse("pkg:npm/%40babel/core@7.0.0, internal")[0].exposed is False
    parts = [{"purl": "pkg:pypi/a@1?x=y"}, {"name": "no address"}, {"purl": "pkg:pypi/a@1"}]
    assert parse(json.dumps({"components": parts})) == [Software("pkg:pypi/a@1")]


@pytest.mark.parametrize(
    "text", ["pkg:npm/lodash", "{", '{"components": []}', "\n".join(f"tool{n}" for n in range(26))]
)
def test_lists_that_cannot_be_used(text):
    with pytest.raises(ValueError):
        parse(text)


@pytest.mark.parametrize(
    ("name", "vendor", "product", "wanted"),
    [
        ("nginx", "F5", "NGINX Open Source", True),
        ("nginx", "0xJacky", "nginx-ui", False),
        ("nginx", "F5", "NGINX Plus", False),
        ("NGINX Plus", "F5", "NGINX Plus", True),
        ("PAN-OS", "Palo Alto Networks", "PAN-OS", True),
        ("panos", "Palo Alto Networks", "PAN-OS", True),
        ("SonicWall SMA1000", "SonicWall", "SMA1000 Appliances", True),
        ("Exchange Server", "Microsoft", "Microsoft Exchange Server", True),
        ("Microsoft", "Microsoft", "Exchange Server", False),
        ("Microsoft Exchange Server", "Microsoft", "Windows Server", False),
        ("exchange server", "microsoft", "exchange_server", True),
    ],
)
def test_names(name, vendor, product, wanted):
    assert is_about(name, vendor, product) is wanted


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.9", "1.10"),
        ("1.0-rc1", "1.0"),
        ("10.2.9", "10.2.9-h1"),
        ("11.1.2-h3", "11.1.2-h14"),
        ("2.4", "2.4.1"),
        ("1.0.0-beta.2", "1.0.0-rc.1"),
        ("8.4p1", "8.4p2"),
    ],
)
def test_order_of_versions(lower, higher):
    assert (compare(lower, higher), compare(higher, lower)) == (-1, 1)


def test_equal_versions():
    assert compare("1.0", "1.0.0") == 0 and compare("1.2+build5", "1.2") == 0


def between(start, end, **more):
    return {"version": start, "lessThan": end, "status": "affected", **more}


def status(version, versions, **more):
    return judge(version, {"versions": versions, **more})


def test_ranges():
    ranges = [between("1.31.0", "1.31.7"), between("0.1.29", "1.30.6")]
    inside = status("1.30.2", ranges, defaultStatus="unaffected")
    assert (inside.status, inside.fixed) == ("affected", "1.30.6")
    assert status("1.30.6", ranges, defaultStatus="unaffected").status == "not_affected"
    assert status("1.31.7", ranges).status == "not_affected"  # Later than a fixed version.
    assert status("0.1.0", ranges).status == "unknown"  # Nobody said anything about it.
    last = [{"version": "0", "lessThanOrEqual": "2.0", "status": "affected"}]
    assert status("2.0", last).status == "affected"


def test_a_fix_inside_a_range():
    changes = [{"at": "10.2.9-h1", "status": "unaffected"}]
    ranges = [between("10.2.0", "10.2.12", changes=changes)]
    assert status("10.2.9", ranges).fixed == "10.2.9-h1"
    assert status("10.2.9-h1", ranges).status == "not_affected"


def test_what_cannot_be_read_is_unknown_and_never_fine():
    text = [{"version": "12.4.3 (hotfix) and older versions", "status": "affected"}]
    assert status("12.4.2", text, defaultStatus="unaffected").status == "unknown"
    assert status("1.0", [between("a1b2c3", "d4e5f6", versionType="git")]).status == "unknown"
    assert status("", [between("0", "2")]).status == "unknown"
    assert status("1.0", [{"version": "n/a", "status": "affected"}]).status == "affected"
    assert status("1.0", []).status == "unknown"


def test_nvd_entries():
    def cpe(version="*", **limits):
        return {"criteria": f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*", **limits}

    limits = {"versionStartIncluding": "1.0", "versionEndExcluding": "1.30.7"}
    assert judge_cpe("1.30.2", cpe(**limits)).fixed == "1.30.7"
    assert judge_cpe("1.30.7", cpe(**limits)).status == "not_affected"
    assert judge_cpe("0.9", cpe(**limits)).status == "not_affected"
    assert judge_cpe("2.0", cpe("2.0")).status == "affected"
    assert judge_cpe("2.1", cpe("2.0")).status == "not_affected"
    assert judge_cpe("2.1", cpe("-")).status == "unknown"
    assert judge_cpe("2.0", cpe(versionEndIncluding="2.0")).status == "affected"


def test_the_worst_answer_wins_and_the_nearest_fix_is_shown():
    ranges = [between("0", "7.1.2"), between("6.4", "6.4.9")]
    answers = [judge("6.4.0", {"versions": [one]}) for one in ranges]
    assert combine("6.4.0", answers).fixed == "6.4.9"
    fine = judge("8.0", {"versions": ranges})
    assert combine("8.0", [fine, judge("", {})]).status == "unknown"
    assert next_version("1.5", ["1.2", "2.10", "2.9"]) == "2.9"


def test_default_question():
    found = parse("nginx, 1.0\npkg:npm/lodash@4.17.20")
    assert default_task(found, "en").endswith("nginx, npm/lodash?")
    assert "nginx" in default_task(found, "he") and default_task([], "en") == ""


def test_the_fix_comes_from_the_nearest_of_overlapping_ranges():
    # As in the record of CVE-2026-42055 for nginx.
    wide = {"version": "1.13.10", "lessThan": "1.31.2", "status": "affected"}
    branch = {"version": "1.30.2", "lessThan": "1.30.3", "status": "affected"}
    for versions in ([wide, branch], [branch, wide]):
        verdict = judge("1.30.2", {"versions": versions})
        assert (verdict.status, verdict.fixed) == ("affected", "1.30.3")
    assert judge("1.29.0", {"versions": [wide, branch]}).fixed == "1.31.2"
    gap = [
        {"version": "1.29.2", "lessThan": "1.31.6", "status": "affected"},
        {"version": "1.30.4", "lessThan": "1.30.5", "status": "affected"},
    ]
    found = {v: judge(v, {"versions": gap}) for v in ("1.30.2", "1.30.5", "1.31.0", "1.31.6")}
    assert (found["1.30.2"].status, found["1.30.2"].fixed) == ("affected", "1.30.5")
    assert found["1.30.5"].status == "unknown"  # Two readings are possible.
    assert (found["1.31.0"].status, found["1.31.0"].fixed) == ("affected", "1.31.6")
    assert found["1.31.6"].status == "not_affected"
