{% for c in r.checks %}
{% if loop.first %}
## {{ t.vendors }}

{% endif %}
### {{ c.vendor.name|md }}{% if not is_update %}: {{ t.vendor_levels[c.level] }}{% endif %}


| | | |
|---|---|---|
{% for x in (c.news if is_update else c.records) %}
| {{ t.vendor_marks[x.level] }} | {{ t.vendor_areas[x.area] }} | {{ fact(x)|md }} [{{ t.source }}]({{ x.url }}) |
{% endfor %}
{% if not is_update %}
{% for area, reason in c.unchecked.items() %}
| {{ t.vendor_not_checked }} | {{ t.vendor_areas[area] }} | {{ t.vendor_unchecked[reason] }} |
{% endfor %}
{% endif %}

{% if loop.last %}
{{ t.vendors_note }}

{% endif %}
{% endfor %}
