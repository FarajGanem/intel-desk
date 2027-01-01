# {{ r.plan.title|md }}

{{ t.update_title }}

- {{ t.task }}: {{ r.task.text|md }}
- {{ t.last_check }}: {{ r.since.strftime("%Y-%m-%d %H:%M") }} UTC
- {{ t.written }}: {{ r.created.strftime("%Y-%m-%d %H:%M") }} UTC
- {{ t.basis }}: {{ t.update_basis.format(items=r.new_items|length, seen=r.seen) }}
- {{ t.analysis }}: {{ r.engine if r.assessed else t.offline }}

{% if r.assessed %}
> {{ t.draft }}

{% endif %}
{% if r.task.software %}
> {{ t.handling }}

{% endif %}
{% include "trail.md" %}
{% include "vendors.md" %}
{% include "rivals.md" %}
{% include "lookalikes.md" %}
{% include "threats.md" %}
{% if r.changes %}
## {{ t.changes if r.assessed else t.new_passages }}

{% endif %}
{% for c in r.changes %}
{% set f = c.finding %}
{% if c.kind == "passage" %}
> {{ f.evidence[0].text|md }} [{{ f.evidence[0].item }}]

{% else %}
**{{ (c.text if c.kind == "contradiction" else f.statement)|md }}**

{{ t.kinds[c.kind] }}, {{ t.importance[c.importance] }}. {{ t.confidence }}: {{ t[f.confidence] }}. {{ t.grade }}: {{ grade(f) }}.

{% if c.kind == "contradiction" %}
{{ t.disputed }}: {{ c.before|md }}

{% else %}
{% if c.kind == "update" %}
{{ t.before }}: {{ c.before|md }}

{% endif %}
{{ t.compared }}: {{ c.text|md }}

{% endif %}
{% for q in c.news %}
> {{ q.text|md }} [{{ q.item }}]

{% endfor %}
{% if c.indicator %}
{{ t.sign }}: {{ c.indicator|md }}

{% endif %}
{% for n in c.notes + f.notes %}
*{{ note(n)|md }}*

{% endfor %}
{% endif %}
{% endfor %}
{% if r.limits %}
## {{ t.limits }}

{% for entry in r.limits %}
- {{ entry|md }}
{% endfor %}

{% endif %}
{% if r["items"] %}
{% include "register.md" %}
{% endif %}
