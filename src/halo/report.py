"""Self-contained HTML report. Every value is escaped: reverse DNS names and
ASN names come from outside and can contain anything."""
from __future__ import annotations

import datetime as dt
import html
import json

from . import __version__
from .lookup import IPInfo

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Halo report: {source}</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>
:root {{ color-scheme: dark; --bg:#0f1115; --card:#171a21; --line:#262b36; --text:#e6e8ee; --dim:#8b93a7; --accent:#c9a7ff; --red:#ff6b6b; --amber:#f5b94a; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font:14px/1.5 system-ui, sans-serif; background:var(--bg); color:var(--text); }}
main {{ max-width:1200px; margin:0 auto; padding:32px 20px; }}
h1 {{ margin:0; font-size:24px; }} h1 span {{ color:var(--accent); }}
.meta {{ color:var(--dim); margin:4px 0 24px; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
.stat {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }}
.stat b {{ display:block; font-size:24px; }} .stat small {{ color:var(--dim); }}
#map {{ height:380px; border-radius:10px; border:1px solid var(--line); margin-bottom:24px; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border-radius:10px; overflow:hidden; }}
th, td {{ padding:8px 10px; text-align:left; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ color:var(--dim); font-weight:600; font-size:12px; text-transform:uppercase; }}
td.n {{ text-align:right; font-variant-numeric:tabular-nums; }}
.tag {{ display:inline-block; padding:1px 7px; border-radius:99px; font-size:12px; margin:1px 2px 1px 0; border:1px solid var(--line); }}
.bad {{ color:var(--red); border-color:var(--red); }} .warn {{ color:var(--amber); border-color:var(--amber); }}
.dim {{ color:var(--dim); }} code {{ font-size:13px; }}
footer {{ color:var(--dim); font-size:12px; margin-top:24px; }}
</style></head><body><main>
<h1><span>Halo</span> report</h1>
<p class="meta">{source} &middot; generated {when} &middot; halo v{version}</p>
<div class="stats">{stats}</div>
<div id="map"></div>
<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>
<footer>Geolocation is approximate (usually city or ISP level). Hosting flag is a guess from the network owner's name.
IP geolocation by <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0) or MaxMind GeoLite2 when installed.
The map loads tiles from OpenStreetMap when opened.</footer>
</main>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
const points = {points};
const map = L.map('map', {{ worldCopyJump: true }}).setView([20, 0], 2);
L.tileLayer('https://{{s}}.tile.openstreetmap.org/{{z}}/{{x}}/{{y}}.png', {{ maxZoom: 12, attribution: '&copy; OpenStreetMap' }}).addTo(map);
const max = Math.max(1, ...points.map(p => p.w));
for (const p of points) {{
  const m = L.circleMarker([p.lat, p.lon], {{ radius: 5 + 15 * Math.sqrt(p.w / max), color: p.bad ? '#ff6b6b' : '#c9a7ff', weight: 1, fillOpacity: 0.5 }}).addTo(map);
  const div = document.createElement('div'); div.textContent = p.label; m.bindPopup(div);
}}
</script></body></html>
"""


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def build(results: list[IPInfo], source: str, hits: dict | None = None, failures: dict | None = None,
          lines: int | None = None) -> str:
    counted = hits is not None
    ok = [r for r in results if r.status == "ok"]
    flagged = [r for r in ok if r.lists]
    stats = [("IPs in report", len(results)), ("Countries", len({r.country_code for r in ok if r.country_code})),
             ("On blocklists", len(flagged)), ("Tor exits", sum(r.tor for r in ok))]
    if counted:
        stats = [("Lines scanned", lines or 0), ("Failed logins", sum(failures.get(r.ip, 0) for r in results))] + stats
    stat_html = "".join(f'<div class="stat"><b>{_e(v)}</b><small>{_e(k)}</small></div>' for k, v in stats)

    cols = (["Hits", "Failed"] if counted else []) + ["IP", "Location", "Network", "Reverse DNS", "Flags"]
    head = "".join(f"<th>{c}</th>" for c in cols)

    rows, points = [], []
    for r in results:
        cells = []
        if counted:
            f = failures.get(r.ip, 0)
            cells += [f'<td class="n">{hits.get(r.ip, 0)}</td>', f'<td class="n">{f"<b style=color:var(--red)>{f}</b>" if f else 0}</td>']
        if r.status != "ok":
            cells += [f"<td><code>{_e(r.ip)}</code></td>", f'<td colspan="4" class="dim">{_e(r.status)}: {_e(r.note)}</td>']
            rows.append("<tr>" + "".join(cells) + "</tr>")
            continue
        loc = ", ".join(p for p in (r.city, r.region, r.country) if p)
        tags = "".join(f'<span class="tag bad">{_e(l)}</span>' for l in r.lists)
        if r.hosting:
            tags += '<span class="tag warn">hosting</span>'
        cells += [f"<td><code>{_e(r.ip)}</code></td>", f"<td>{_e(loc) or '-'}</td>",
                  f'<td>{_e(r.asn)}<br><span class="dim">{_e(r.org)}</span></td>',
                  f"<td>{_e(r.rdns) or '-'}</td>", f"<td>{tags or '-'}</td>"]
        rows.append("<tr>" + "".join(cells) + "</tr>")
        if r.lat is not None and r.lon is not None:
            w = hits.get(r.ip, 1) if counted else 1
            points.append({"lat": r.lat, "lon": r.lon, "w": w, "bad": bool(r.lists),
                           "label": f"{r.ip} | {loc} | {r.org}" + (f" | {w} hits" if counted else "")})

    # json.dumps output can still close the <script> tag; escape '<' to be safe.
    points_js = json.dumps(points).replace("<", "\\u003c")
    return PAGE.format(source=_e(source), when=dt.datetime.now().strftime("%Y-%m-%d %H:%M"), version=__version__,
                       stats=stat_html, head=head, rows="".join(rows), points=points_js)
