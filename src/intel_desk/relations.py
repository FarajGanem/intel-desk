"""The map of who is connected to whom, with a quote behind every line.

The model proposes names and connections. Code draws a line only if one quote from a collected
text names both sides, and works out where everything stands on the map.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from xml.sax.saxutils import escape

from .evidence import contains_quote, plain
from .grading import independent_sources
from .models import Item, Quote

KINDS = ("organisation", "group", "person", "software", "malware", "event", "place")
RELATIONS = (
    "attacked used exploits affects owns part_of invests_in supplies works_with competes_with "
    "leads made reported responds_to located_in linked_to"
)
STANCES = ("stated", "suspected", "denied")
MAX_ENTITIES = 24  # more than this cannot be read on one page
MAX_RELATIONS = 40
COLOURS = {
    "organisation": "#1f4d3f",
    "group": "#97370f",
    "person": "#5b4a86",
    "software": "#1d5c85",
    "malware": "#b3261e",
    "event": "#7a5b00",
    "place": "#59635d",
}
WIDTH = 1000
EDGE, SPACE = 10, 48  # around the picture, and between blocks that are not connected
LEGAL = re.compile(r"[,.]?\s+(inc|ltd|llc|gmbh|corp|corporation|plc|sa|ag|bv|co)\.?$", re.I)


@dataclass
class Entity:
    name: str
    kind: str
    also: list[str] = field(default_factory=list)  # other ways in which the texts write it
    x: float = 0.0
    y: float = 0.0

    @property
    def names(self) -> list[str]:
        return [self.name, *self.also]


@dataclass
class Relation:
    source: str
    target: str
    kind: str
    stance: str = "stated"  # or suspected, or denied
    quotes: list[Quote] = field(default_factory=list)
    publishers: int = 1  # independent ones
    number: int = 0


@dataclass
class Network:
    entities: list[Entity] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    left_out: int = 0


def key(name: str) -> str:
    return plain(LEGAL.sub("", name.strip()))


def names_it(entity: Entity, quote: str) -> bool:
    """The quote has one of the names as a whole word."""
    text = plain(quote)
    return any(
        re.search(rf"(?<!\w){re.escape(plain(name))}(?!\w)", text)
        for name in entity.names
        if len(name.strip()) > 1
    )


def build(raw_entities: list[dict], raw_relations: list[dict], items: dict[int, Item]) -> Network:
    """Keep the connections that a quote proves, and the names that are connected."""
    found: dict[str, Entity] = {}
    lookup: dict[str, Entity] = {}
    for raw in raw_entities:
        name = raw["name"].strip()
        if not key(name) or raw["kind"] not in KINDS:
            continue
        entity = found.setdefault(key(name), Entity(name, raw["kind"]))
        entity.also += [a.strip() for a in raw["also"] if a.strip() and a.strip() != name]
        for one in entity.names:
            lookup.setdefault(key(one), entity)

    network = Network()
    merged: dict[tuple[str, str, str, str], Relation] = {}
    for raw in raw_relations:
        a, b = lookup.get(key(raw["source"])), lookup.get(key(raw["target"]))
        item = items.get(raw["item"])
        proven = (
            a is not None
            and b is not None
            and a is not b
            and item is not None
            and raw["relation"] in RELATIONS.split()
            and raw["stance"] in STANCES
            and contains_quote(item, raw["quote"])
            and names_it(a, raw["quote"])
            and names_it(b, raw["quote"])
        )
        if not proven:
            network.left_out += 1
            continue
        place = (a.name, b.name, raw["relation"], raw["stance"])
        relation = merged.setdefault(place, Relation(*place))
        quote = Quote(raw["item"], raw["quote"].strip())
        if quote not in relation.quotes:
            relation.quotes.append(quote)

    for relation in merged.values():
        sources = independent_sources([items[q.item] for q in relation.quotes])
        relation.publishers = len(sources)
    trim(network, list(merged.values()), list(found.values()))
    return network


def trim(network: Network, relations: list[Relation], entities: list[Entity]) -> None:
    """The names with the most connections, if there are too many for one page."""
    count = {e.name: 0 for e in entities}
    for relation in relations:
        count[relation.source] += 1
        count[relation.target] += 1
    best = sorted((e for e in entities if count[e.name]), key=lambda e: -count[e.name])
    kept = {e.name for e in best[:MAX_ENTITIES]}
    shown = [r for r in relations if {r.source, r.target} <= kept]
    shown = sorted(shown, key=lambda r: -r.publishers)[:MAX_RELATIONS]
    network.left_out += len(relations) - len(shown)
    used = {name for r in shown for name in (r.source, r.target)}
    network.entities = [e for e in entities if e.name in used]
    order = {e.name: n for n, e in enumerate(best)}
    shown.sort(key=lambda r: (order[r.source], order[r.target]))
    for number, relation in enumerate(shown, 1):
        relation.number = number
    network.relations = shown
    arrange(network)


def drop(network: Network, numbers: set[int]) -> None:
    """Take out connections that did not pass the second check."""
    kept = [r for r in network.relations if r.number not in numbers]
    network.left_out += len(network.relations) - len(kept)
    trim(network, kept, network.entities)


# The drawing


def box(entity: Entity) -> tuple[float, float]:
    return max(74.0, 7.6 * len(short(entity.name)) + 22), 40.0


def short(name: str) -> str:
    return name if len(name) <= 21 else name[:20] + "…"


def arrange(network: Network) -> None:
    """Names that are connected, directly or not, form one block. The blocks are put in rows.

    Nothing here is left to chance, so the same map always looks the same.
    """
    blocks = []
    for names in _blocks(network):
        nodes = [node for node in network.entities if node.name in names]
        pairs = {frozenset((r.source, r.target)) for r in network.relations if r.source in names}
        blocks.append((nodes, *_grid(nodes, [tuple(sorted(pair)) for pair in pairs])))
    blocks.sort(key=lambda block: (-block[2], -block[1], block[0][0].name))
    rows: list[list] = []
    for block in blocks:
        for row in rows:
            if sum(b[1] + SPACE for b in row) + block[1] <= WIDTH - 2 * EDGE:
                row.append(block)
                break
        else:
            rows.append([block])
    top = EDGE
    for row in rows:
        spare = (WIDTH - 2 * EDGE - sum(b[1] for b in row)) / (len(row) + 1)
        left = EDGE + spare
        for nodes, wide, _ in row:
            for node in nodes:
                node.x, node.y = node.x + left, node.y + top
            left += wide + spare
        top += max(b[2] for b in row) + SPACE


def _blocks(network: Network) -> list[set[str]]:
    blocks: list[set[str]] = []
    for relation in network.relations:
        joined = {relation.source, relation.target}
        apart = []
        for block in blocks:
            if block & joined:
                joined |= block
            else:
                apart.append(block)
        blocks = [*apart, joined]
    return blocks


def _grid(nodes: list[Entity], pairs: list[tuple[str, str]]) -> tuple[float, float]:
    """Put one block on a grid, with short lines that avoid boxes and each other.

    Every name tries every cell, and a move that makes the picture clearer stays.
    """
    pairs.sort()
    wide = max(box(node)[0] for node in nodes) + 64
    high = box(nodes[0])[1] + 58
    fits = int((WIDTH - 2 * EDGE + 64) // wide)
    columns = min(fits, max(2, math.ceil(math.sqrt(len(nodes) * 1.3))))
    rows = math.ceil(len(nodes) / columns) + 1
    cells = [(x * wide, y * high) for y in range(rows) for x in range(columns)]
    busy = {name: sum(name in pair for pair in pairs) for name in (n.name for n in nodes)}
    middle = ((columns - 1) * wide / 2, (rows - 1) * high / 2)
    near = sorted(cells, key=lambda c: (math.dist(c, middle), c))
    order = sorted(busy, key=lambda name: (-busy[name], name))
    at = dict(zip(order, near, strict=False))
    sizes = {node.name: box(node) for node in nodes}
    cost = _mess(at, pairs, sizes)
    for _ in range(12):
        before = cost
        for name in order:
            for cell in cells:
                here = at[name]
                if cell == here:
                    continue
                other = next((n for n, c in at.items() if c == cell), None)
                at[name] = cell
                if other:
                    at[other] = here
                new = _mess(at, pairs, sizes)
                if new < cost - 1e-6:
                    cost = new
                    continue
                at[name] = here
                if other:
                    at[other] = cell
        if cost == before:
            break
    left = min(at[n.name][0] - box(n)[0] / 2 for n in nodes)
    top = min(y for _, y in at.values()) - box(nodes[0])[1] / 2
    for node in nodes:
        node.x, node.y = at[node.name][0] - left, at[node.name][1] - top
    return (
        max(n.x + box(n)[0] / 2 for n in nodes),
        max(n.y + box(n)[1] / 2 for n in nodes),
    )


def _mess(at: dict, pairs: list[tuple[str, str]], sizes: dict) -> float:
    """How hard the picture is to read: long lines, lines behind boxes, lines that cross."""
    total = 0.0
    lines = [(at[a], at[b], a, b) for a, b in pairs]
    for i, (p, q, a, b) in enumerate(lines):
        total += math.dist(p, q)
        for name, centre in at.items():
            if name != a and name != b and _hits(p, q, centre, sizes[name]):
                total += 900
        for r, s, c, d in lines[i + 1 :]:
            if a not in (c, d) and b not in (c, d) and _cross(p, q, r, s):
                total += 250
    return total


def _hits(p: tuple, q: tuple, centre: tuple, size: tuple) -> bool:
    """Does the line from p to q pass through this box, or right beside it?"""
    low, high = 0.0, 1.0
    for axis in (0, 1):
        half = size[axis] / 2 + 6
        start, move = p[axis] - centre[axis], q[axis] - p[axis]
        if not move:
            if abs(start) >= half:
                return False
            continue
        ends = sorted(((-half - start) / move, (half - start) / move))
        low, high = max(low, ends[0]), min(high, ends[1])
    return low < high


def _cross(p: tuple, q: tuple, r: tuple, s: tuple) -> bool:
    def side(a: tuple, b: tuple, c: tuple) -> float:
        return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])

    return side(p, q, r) * side(p, q, s) < 0 and side(r, s, p) * side(r, s, q) < 0


def _edge(node: Entity, to_x: float, to_y: float) -> tuple[float, float]:
    """Where a line towards a point leaves the box."""
    wide, high = box(node)
    dx, dy = to_x - node.x, to_y - node.y
    if not dx and not dy:
        return node.x, node.y
    share = min(
        (wide / 2 + 3) / abs(dx) if dx else math.inf, (high / 2 + 3) / abs(dy) if dy else math.inf
    )
    return node.x + dx * share, node.y + dy * share


def svg(network: Network, kinds: dict[str, str], title: str) -> str:
    """The map as a picture. The numbers on the lines lead to the table below it."""
    if not network.relations:
        return ""
    place = {node.name: node for node in network.entities}
    top = min(n.y - box(n)[1] / 2 for n in network.entities) - 12
    bottom = max(n.y + box(n)[1] / 2 for n in network.entities) + 12
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 {top:.0f} {WIDTH} {bottom - top:.0f}" '
        f'role="img" aria-label="{escape(title, {chr(34): "&quot;"})}" direction="ltr" '
        'font-family="system-ui, Segoe UI, Arial, sans-serif">',
        '<defs><marker id="tip" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" '
        'markerHeight="8" orient="auto"><path d="M0 0 8 4 0 8z" fill="#59635d"/></marker></defs>',
    ]
    between: dict[frozenset, list[Relation]] = {}
    for relation in network.relations:
        between.setdefault(frozenset((relation.source, relation.target)), []).append(relation)
    lines, dots = [], []
    for group in between.values():
        for n, relation in enumerate(group):
            a, b = place[relation.source], place[relation.target]
            bend = (n - (len(group) - 1) / 2) * 56
            if a.name > b.name:  # Both directions bend away from each other.
                bend = -bend
            dx, dy = b.x - a.x, b.y - a.y
            far = math.hypot(dx, dy) or 1.0
            mid_x, mid_y = (a.x + b.x) / 2 - dy / far * bend, (a.y + b.y) / 2 + dx / far * bend
            x1, y1 = _edge(a, mid_x, mid_y)
            x2, y2 = _edge(b, mid_x, mid_y)
            dash = {"stated": "", "suspected": "7 5", "denied": "2 5"}[relation.stance]
            style = f' stroke-dasharray="{dash}"' if dash else ""
            lines.append(
                f'<path d="M{x1:.1f} {y1:.1f} Q{mid_x:.1f} {mid_y:.1f} {x2:.1f} {y2:.1f}" '
                f'fill="none" stroke="#59635d" stroke-width="{1.2 + 0.6 * relation.publishers:.1f}"'
                f'{style} marker-end="url(#tip)"/>'
            )
            dot_x, dot_y = (x1 + 2 * mid_x + x2) / 4, (y1 + 2 * mid_y + y2) / 4
            dots.append([dot_x, dot_y, relation.number])
    _spread(dots, network.entities)
    parts += lines
    for x, y, number in dots:
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="11" fill="#fff" stroke="#59635d"/>'
            f'<text x="{x:.1f}" y="{y + 4.5:.1f}" font-size="13" text-anchor="middle" '
            f'fill="#1d2420">{number}</text>'
        )
    for node in network.entities:
        wide, high = box(node)
        x, y = node.x - wide / 2, node.y - high / 2
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{wide:.1f}" height="{high:.1f}" rx="5" '
            f'fill="{COLOURS[node.kind]}"/>'
            f'<text x="{node.x:.1f}" y="{node.y - 1:.1f}" font-size="14" font-weight="600" '
            f'text-anchor="middle" fill="#fff" unicode-bidi="plaintext">{escape(short(node.name))}'
            f'</text><text x="{node.x:.1f}" y="{node.y + 14:.1f}" font-size="11" '
            f'text-anchor="middle" fill="#fff">{escape(kinds[node.kind])}</text>'
        )
    return "".join([*parts, "</svg>"])


def _spread(dots: list[list[float]], nodes: list[Entity]) -> None:
    """Keep the numbers apart from each other and off the boxes."""
    for _ in range(60):
        still = True
        for i, a in enumerate(dots):
            for b in dots[i + 1 :]:
                dx, dy = a[0] - b[0], a[1] - b[1]
                far = math.hypot(dx, dy)
                if far < 25:
                    still = False
                    if not far:
                        dx, dy, far = 1.0, 0.0, 1.0
                    push = (25 - far) / 2 + 0.5
                    a[0], a[1] = a[0] + dx / far * push, a[1] + dy / far * push
                    b[0], b[1] = b[0] - dx / far * push, b[1] - dy / far * push
            for node in nodes:
                wide, high = box(node)
                over_x = wide / 2 + 12 - abs(a[0] - node.x)
                over_y = high / 2 + 12 - abs(a[1] - node.y)
                if over_x > 0 and over_y > 0:
                    still = False
                    if over_y <= over_x:
                        a[1] += over_y if a[1] >= node.y else -over_y
                    else:
                        a[0] += over_x if a[0] >= node.x else -over_x
        if still:
            return
