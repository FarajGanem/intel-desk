{% if r.network %}
## {{ t.network }}

{% if r.network.relations %}
| # | {{ t.connection }} | {{ t.proof }} |
|---|---|---|
{% for x in r.network.relations %}
| {{ x.number }} | {{ x.source|md }} {{ t.relations[x.kind] }} {{ x.target|md }}{% if x.stance != "stated" %} ({{ t.stances_shown[x.stance] }}){% endif %} | {% for q in x.quotes %}“{{ q.text|md }}” [{{ q.item }}]{{ " " if not loop.last }}{% endfor %} |
{% endfor %}

{% else %}
{{ t.network_none }}

{% endif %}
{% if r.network.left_out %}
{{ t.network_left_out.format(n=r.network.left_out) }}

{% endif %}
{% endif %}
