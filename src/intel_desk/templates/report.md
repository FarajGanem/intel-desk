# {{ r.plan.title|md }}

{{ t.report }}

- {{ t.task }}: {{ r.task.text|md }}
- {{ t.written }}: {{ r.created.strftime("%Y-%m-%d %H:%M") }} UTC
- {{ t.basis }}: {{ t.basis_text.format(items=r["items"]|length, origins=origins, seen=r.seen) }}
- {{ t.analysis }}: {{ r.engine if r.assessed else t.offline }}

{% if r.assessed %}
> {{ t.draft }}

{% endif %}
{% if r.task.software %}
> {{ t.handling }}

{% endif %}
{% if r.summary %}
## {{ t.summary }}

{% for point in r.summary %}
- {{ point.text|md }} ({{ t.confidence }}: {{ t[point.confidence] }})
{% endfor %}

{% endif %}
{% include "trail.md" %}
{% include "vendors.md" %}
{% include "rivals.md" %}
{% include "lookalikes.md" %}
{% include "network.md" %}
{% include "threats.md" %}
## {{ t.findings if r.assessed else t.passages }}

{% if not r["items"] %}
{{ t.empty }}

{% endif %}
{% for question in r.plan.questions if r["items"] %}
{% set number = loop.index %}
{% if r.assessed %}
### {{ question|md }}

{% endif %}
{% for f in r.findings if f.question == number %}
{% if f.kind == "excerpt" %}
> {{ f.evidence[0].text|md }} [{{ f.evidence[0].item }}]

{% else %}
**{{ f.number }}. {{ f.statement|md }}**

{{ t[f.kind] }}. {% if f.likelihood %}{{ t.likelihood }}: {{ t.terms.get(f.likelihood, f.likelihood) }} ({{ percent[f.likelihood] }}). {% endif %}{{ t.confidence }}: {{ t[f.confidence] }}. {{ t.grade }}: {{ grade(f) }}.

{% if f.reasoning %}
{{ f.reasoning|md }}

{% endif %}
{% for q in f.evidence %}
> {{ q.text|md }} [{{ q.item }}]

{% endfor %}
{% for q in f.against %}
> {{ t.against }}: {{ q.text|md }} [{{ q.item }}]

{% endfor %}
{% for n in f.notes %}
*{{ note(n)|md }}*

{% endfor %}
{% endif %}
{% else %}
{{ t.none }}

{% endfor %}
{% endfor %}
{% if r.events %}
## {{ t.events }}

| {{ t.date }} | {{ t.event }} | {{ t.source }} |
|---|---|---|
{% for e in r.events %}
| {{ e.date }} | {{ e.text|md }} | [{{ e.quote.item }}] |
{% endfor %}

{% endif %}
{% for title, entries in ((t.alternatives, r.alternatives), (t.gaps, r.gaps), (t.indicators, r.indicators), (t.limits, r.limits)) if entries %}
## {{ title }}

{% for entry in entries %}
- {{ entry|md }}
{% endfor %}

{% endfor %}
{% if r.left_out %}
{{ t.left_out.format(n=r.left_out) }}

{% endif %}
{% if r["items"] %}
{% include "register.md" %}
{% endif %}
