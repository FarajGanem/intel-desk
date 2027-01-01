import xml.etree.ElementTree as ET

from conftest import make_item, make_llm

from intel_desk import relations
from intel_desk.analyst import Analyst, OfflineAnalyst
from intel_desk.labels import LABELS
from intel_desk.models import Finding, Plan, Quote, Report, Task
from intel_desk.output import save
from intel_desk.relations import RELATIONS, box, build, svg

ONE = "Pale Heron attacked Lindhaven Hospital through a gateway made by Corvid Inc."
TWO = "The police say that Pale Heron attacked Lindhaven Hospital on Monday."
ITEMS = {
    1: make_item(1, ONE, origin="a.example"),
    2: make_item(2, TWO, origin="b.example"),
    3: make_item(3, "Corvid denies that it works with Pale Heron.", origin="c.example"),
}
NAMES = [
    {"name": "Pale Heron", "kind": "group", "also": []},
    {"name": "Lindhaven Hospital", "kind": "organisation", "also": ["Lindhaven"]},
    {"name": "Corvid Inc.", "kind": "organisation", "also": ["Corvid"]},
    {"name": "Nobody Ltd", "kind": "organisation", "also": []},
]


def link(source, target, relation, item, quote, stance="stated"):
    names = ("source", "target", "relation", "item", "quote", "stance")
    return dict(zip(names, (source, target, relation, item, quote, stance), strict=True))


GOOD = [
    link("Pale Heron", "Lindhaven Hospital", "attacked", 1, ONE),
    link("Pale Heron", "Lindhaven", "attacked", 2, TWO),
    link("Corvid", "Pale Heron", "works_with", 3, ITEMS[3].text, "denied"),
]


def test_a_line_needs_a_quote_that_names_both_sides():
    wrong = [
        link("Pale Heron", "Corvid", "attacked", 2, TWO),  # does not name Corvid
        link("Pale Heron", "Lindhaven Hospital", "attacked", 3, TWO),  # not in that text
        link("Pale Heron", "Lindhaven Hospital", "attacked", 9, TWO),
        link("Pale Heron", "Pale Heron", "attacked", 1, ONE),
        link("Pale Heron", "Unlisted", "attacked", 1, ONE),
    ]
    network = build(NAMES, [*GOOD, *wrong], ITEMS)
    found = {(r.source, r.target, r.kind, r.stance): r for r in network.relations}
    assert set(found) == {
        ("Pale Heron", "Lindhaven Hospital", "attacked", "stated"),
        ("Corvid Inc.", "Pale Heron", "works_with", "denied"),
    }
    attack = found["Pale Heron", "Lindhaven Hospital", "attacked", "stated"]
    assert len(attack.quotes) == 2 and attack.publishers == 2
    assert network.left_out == len(wrong)
    assert "Nobody Ltd" not in [e.name for e in network.entities]


def test_a_name_inside_another_word_does_not_count():
    items = {1: make_item(1, "Corvidae are birds, and Pale Heron is a group.")}
    raw = [link("Corvid", "Pale Heron", "linked_to", 1, items[1].text)]
    assert build(NAMES, raw, items).relations == []


def test_the_map_has_room_for_everything():
    count = 40
    names = [{"name": f"Company number {n}", "kind": "organisation", "also": []} for n in range(40)]
    text = " and ".join(f"Company number {n}" for n in range(count))
    items = {1: make_item(1, text)}
    raw = [
        link(f"Company number {n}", f"Company number {n * 7 % 9}", "supplies", 1, text)
        for n in range(count)
    ]
    network = build(names, raw, items)
    assert len(network.entities) <= relations.MAX_ENTITIES
    boxes = [(e.x, e.y, *box(e)) for e in network.entities]
    for i, (x, y, w, h) in enumerate(boxes):
        assert w / 2 <= x <= relations.WIDTH - w / 2 and y >= h / 2
        for x2, y2, w2, h2 in boxes[i + 1 :]:
            assert abs(x - x2) >= (w + w2) / 2 or abs(y - y2) >= (h + h2) / 2
    assert [r.number for r in network.relations] == list(range(1, len(network.relations) + 1))
    again = build(names, raw, items)
    assert [(e.x, e.y) for e in again.entities] == [(e.x, e.y) for e in network.entities]


def test_no_line_runs_behind_another_box():
    hub = ["Hub"] + [f"Name {n}" for n in range(5)]
    text = " ".join([*hub, "Far", "Away"])
    names = [{"name": n, "kind": "software", "also": []} for n in [*hub, "Far", "Away"]]
    raw = [link("Hub", name, "affects", 1, text) for name in hub[1:]]
    raw.append(link("Far", "Away", "owns", 1, text))
    network = build(names, raw, {1: make_item(1, text)})
    at = {e.name: (e.x, e.y) for e in network.entities}
    for relation in network.relations:
        ends = relation.source, relation.target
        for e in network.entities:
            if e.name not in ends:
                assert not relations._hits(at[ends[0]], at[ends[1]], at[e.name], box(e))


def test_the_picture_is_safe_and_complete():
    items = {1: make_item(1, "The <script>alert(1)</script> firm owns Lindhaven Hospital.")}
    names = [
        {"name": "<script>alert(1)</script>", "kind": "organisation", "also": []},
        NAMES[1],
    ]
    raw = [link(names[0]["name"], "Lindhaven Hospital", "owns", 1, items[1].text)]
    picture = svg(build(names, raw, items), LABELS["en"]["entity_kinds"], 'A "map"')
    assert "<script" not in picture
    assert len(ET.fromstring(picture).findall("{http://www.w3.org/2000/svg}rect")) == 2


def test_every_word_has_a_label():
    for language in LABELS.values():
        assert set(language["relations"]) == set(RELATIONS.split())
        assert set(language["entity_kinds"]) == set(relations.KINDS)


def make_report():
    task = Task("Who attacked Lindhaven?", mapped=True)
    report = Report(task, Plan("Lindhaven", ["Who?"], ["heron"], []), "m", list(ITEMS.values()))
    quotes = [Quote(1, ONE), Quote(2, TWO), Quote(3, ITEMS[3].text)]
    report.findings = [
        Finding(1, "Pale Heron attacked Lindhaven.", "fact", "", "low", "", quotes, [], number=1)
    ]
    return report


def test_the_second_check_takes_lines_out(tmp_path):
    report = make_report()
    verdicts = [{"number": 1, "supported": True}, {"number": 2, "supported": False}]
    answer = {"entities": NAMES, "relations": GOOD}
    llm = make_llm([answer, {"verdicts": verdicts}])
    Analyst(llm).connect(report)
    assert len(report.network.relations) == 1 and report.network.left_out == 1
    save(report, tmp_path)
    assert "<svg" in (tmp_path / "report.html").read_text()
    assert "Pale Heron attacked Lindhaven Hospital" in (tmp_path / "report.md").read_text()
    assert (tmp_path / "map.svg").is_file()
    assert "a.example" not in (tmp_path / "connections.csv").read_text(encoding="utf-8-sig")[:80]


def test_a_missing_verdict_is_not_a_yes_and_an_error_is_told():
    report = make_report()
    Analyst(make_llm([{"entities": NAMES, "relations": GOOD}, {"verdicts": []}])).connect(report)
    assert report.network.relations == [] and report.network.entities == []
    report = make_report()
    OfflineAnalyst().connect(report)
    assert report.network is None and "needs a model" in report.limits[0]
