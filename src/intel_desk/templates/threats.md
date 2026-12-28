{% if r.task.software and not is_update %}
## {{ t.software }}

| {{ t.product }} | {{ t.version }} | {{ t.reach }} | {{ t.open }} | {{ t.upgrade_to }} |
|---|---|---|---|---|
{% for p in products %}
| {{ p.name|md }} | {{ p.version|md or "–" }} | {{ t.reach_values[p.exposed] }} | {% for key in urgency if p.counts[key] %}{{ t.urgency[key] }}: {{ p.counts[key] }}{{ ", " if not loop.last }}{% else %}{{ t.none_found }}{% endfor %} | {{ p.upgrade|md or "–" }} |
{% endfor %}

{% if clean_packages %}
{{ t.clean_packages.format(n=clean_packages) }}

{% endif %}
{% endif %}
{% if r.threats.vulnerabilities %}
## {{ t.vulnerabilities }}

| {{ t.vulnerability }} | {{ t.product }} | | {{ t.fixed }} | CVSS | {{ t.chance }} |
|---|---|---|---|---|---|
{% for v in r.threats.vulnerabilities[:rows] %}
| [{{ v.id }}]({{ v.url }}) | {{ v.software|md }}{{ " " ~ (v.version|md) if v.version }} | {{ t.urgency[v.urgency] }}{% if v.news %}. {{ t.news[v.news] }}{% endif %}{% if v.exploited %}. {{ t.exploited_since.format(date=v.exploited) }}{% endif %}{% if v.status == "unknown" %}. {{ t.unknown_version }}{% endif %} | {{ v.fixed|md }} | {{ v.cvss if v.cvss is not none }} | {{ percentage(v.epss) if v.epss is not none }} |
{% endfor %}

{% if r.threats.vulnerabilities|length > rows %}
{{ t.more_rows.format(n=r.threats.vulnerabilities|length - rows) }}

{% endif %}
{{ t.urgency_note }}

{% endif %}
{% for x in r.threats.links %}
{% if loop.first %}
## {{ t.techniques }}

{% endif %}
{% if x.kind == "technique" %}
- [{{ x.id }}](https://attack.mitre.org/techniques/{{ x.id|replace(".", "/") }}/) {{ x.name|md }}: {{ x.why|md }}
{% else %}
- {{ t.name_kinds[x.kind] }}: {{ x.name|md }}
{% endif %}
{% if loop.last %}

{% endif %}
{% endfor %}
{% if r.threats.traces %}
## {{ t.traces }}

{{ t.traces_note }}

{% for x in r.threats.traces %}
- {{ t.trace_kinds[x.kind] }}: `{{ defang(x.value) if x.kind != "sha256" else x.value }}` {% for n in x["items"] %}[{{ n }}]{% endfor %}

{% endfor %}

{% endif %}
