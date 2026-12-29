{% macro price(p) %}{% if p.kind == "paid" %}{{ p.shown|md }} {{ t.periods[p.period] }}{% if p.unit %}, {{ p.unit|md }}{% endif %}{% else %}{{ t.price_kinds[p.kind] }}{% endif %}{% endmacro %}
{% if r.rivals %}
## {{ t.rivals }}

{% if not is_update %}
| {{ t.company }} | {{ t.prices }} | {{ t.price_changes }} | {{ t.open_jobs }} | {{ t.opened_jobs }} | {{ t.launches }} |
|---|---|---|---|---|---|
{% for c in r.rivals %}
| {{ c.name|md }} | {{ c.current|length or "–" }} | {{ c.price_news|length if c.compared_with and c.prices else "–" }} | {{ c.jobs|length if c.board else "–" }} | {{ c.opened|length if c.board else "–" }} | {{ c.launches|length if c.launches else "–" }} |
{% endfor %}

{{ t.rivals_note }}

{% endif %}
{% for c in r.rivals if (c.price_news if is_update else c.prices) %}
{% if loop.first %}
### {{ t.prices }}

| {{ t.company }} | {{ t.plan }} | {{ t.price }} | {{ t.change }} |
|---|---|---|---|
{% endif %}
{% for p in (c.price_news if is_update else c.prices) %}
| {{ c.name|md }} | {{ p.plan|md }} | {{ price(p) }} | {% if p.news %}{{ t.price_news[p.news] }}{% if p.before %}. {{ t.before }}: {{ price(p.before) }}{% endif %} ({{ t.compared_with.format(date=c.compared_with) }}){% elif c.compared_with %}{{ t.no_change.format(date=c.compared_with) }}{% else %}–{% endif %} |
{% endfor %}
{% endfor %}

{% for c in r.rivals if (c.moves if is_update else c.jobs) %}
{% if loop.first %}
### {{ t.hiring }}

{% endif %}
**{{ c.name|md }}:** {{ t.hiring_line.format(open=c.jobs|length, new=c.opened|length) }}{% if c.closed %}, {{ t.closed_line.format(n=c.closed|length) }}{% endif %}


{% if not is_update %}
{% for name, count, new in c.departments[:8] %}
- {{ (name or t.no_department)|md }}: {{ count }}{% if new %} (+{{ new }}){% endif %}

{% endfor %}

{% endif %}
{% for j in c.moves[:8] if is_update %}
- {% if j.news == "closed" %}{{ t.closed }}: {% endif %}{{ j.title|md }}{% if j.department or j.location %} ({{ [j.department, j.location]|select|join(", ")|md }}){% endif %}

{% endfor %}

{% endfor %}
{% for c in r.rivals if c.launches %}
{% if loop.first %}
### {{ t.launches }}

| {{ t.date }} | {{ t.company }} | {{ t.announcement }} |
|---|---|---|
{% endif %}
{% for l in c.launches %}
| {{ l.date }} | {{ c.name|md }} | {{ l.title|md }} |
{% endfor %}
{% endfor %}

{% endif %}
