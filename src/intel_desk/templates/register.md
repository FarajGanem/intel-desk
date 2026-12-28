## {{ t.register }}

| # | {{ t.source }} | {{ t.published }} | {{ t.rating }} |
|---|---|---|---|
{% for i in r["items"] %}
| {{ i.number }} | {{ i.source|md }}: {{ i.title|md }} <{{ link(i.url)|replace("|", "%7C")|replace(">", "%3E")|replace("<", "%3C") }}> | {{ i.published.strftime("%Y-%m-%d") if i.published else t.undated }} | {{ i.reliability }} |
{% endfor %}
