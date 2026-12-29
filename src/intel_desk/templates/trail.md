{% if r.trail %}
{% set c = r.trail %}
## {{ t.trail }}

**{{ t.claim }}:** {{ c.claim|md }}

**{{ t.claim_status[c.status] }}**{% if c.changed %} ({{ t.status_before.format(status=t.claim_status[c.before]) }}){% endif %}. {{ t.claim_meaning[c.status] }}

{% if c.appearances %}
- {{ t.first_seen }}: {% if c.first %}{{ c.first.source|md }}, {{ c.first.when|replace("T", " ") }}{% if c.earlier %}. {{ t.earlier_found }}{% endif %}{% else %}{{ t.no_dates }}{% endif %}

{% if c.status != "not_assessed" %}
- {{ t.own_sources }}: {{ c.own|length }}
- {{ t.repeated_by }}: {{ c.repeats }}
{% endif %}
{% if c.outside %}
- {{ t.leads_to }}: {{ c.outside[:5]|join(", ")|md }}
{% endif %}

{{ t.first_note }}{% if c.undated %} {{ t.undated_note.format(n=c.undated) }}{% endif %}


### {{ t.spread }}

| {{ t.date }} | {{ t.source }} | {{ t.what_it_does }} |
|---|---|---|
{% for depth, a in c.tree[:40] if not is_update or a in c.news or a == c.first %}
| {{ a.when|replace("T", " ") if a.when else t.undated_text }}{% if a.when_from_text %} ({{ t.from_text }}){% endif %}{% if a.archived %} ({{ t.archived.format(date=a.archived) }}){% endif %} | {{ "↳ " * depth }}[{{ a.source|md }}]({{ link(a.url)|replace(")", "%29")|replace("|", "%7C") }}){% if a.via %} ({{ t.via[a.via] }}){% elif a.outside %} ({{ t.names_source.format(name=a.outside)|md }}){% endif %} | {% if a.new %}{{ t.news.new }}. {% endif %}{{ t.stances[a.stance] }}{% if a.official %}, {{ t.official }}{% elif a.basis == "own" and a.stance == "support" %}, {{ t.own_basis }}{% endif %}{% if a.hedged and a.stance == "support" %}, {{ t.hedged }}{% endif %}{% if a.quote %}: “{{ a.quote|md }}”{% endif %}{% if a.difference %} {{ t.difference }}: {{ a.difference|md }}{% endif %} |
{% endfor %}

{{ t.trail_note if c.status != "not_assessed" }}

{% endif %}
{% endif %}
