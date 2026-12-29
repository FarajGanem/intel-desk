{% for g in r.impersonation %}
{% if loop.first %}
## {{ t.lookalikes }}

{% endif %}
{% set shown = g.news if is_update else g.found %}
{% if not is_update %}
{{ t.lookalikes_line.format(names=g.names, domain=g.brand.domain, found=g.found|length) if g.found else t.lookalikes_none if g.complete else "" }}

{% endif %}
{% if shown %}
| {{ t.lookalike_level }} | {{ t.lookalike }} | {{ t.lookalike_how }} | {{ t.registered }} | {{ t.lookalike_seen }} |
|---|---|---|---|---|
{% for d in shown[:rows] %}
| {{ t.lookalike_levels[d.level] }}{% if d.before %} ({{ t.level_before.format(level=t.lookalike_levels[d.before]) }}){% elif d.news %} ({{ t.lookalike_news[d.news] }}){% endif %} | {{ defang(d.domain)|md }}{% if d.shown %} ({{ t.reads_as }} {{ defang(d.shown)|md }}){% endif %} | {{ t.lookalike_hows[d.how] }} | {{ d.registered or t.unknown_date }} | {% for s in d.signs %}{{ t.lookalike_signs[s] }}{{ ", " if not loop.last }}{% else %}–{% endfor %} |
{% endfor %}

{% if shown|length > rows %}
{{ t.lookalikes_more.format(n=shown|length - rows) }}

{% endif %}
{% endif %}
{% if loop.last %}
{{ t.lookalikes_note }}

{% endif %}
{% endfor %}
