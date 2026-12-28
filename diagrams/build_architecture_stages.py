"""Stage-column architecture diagram in the style of the user's reference image.

Topology is the one traced from the repository at d2a6328 for the Archify
version; only the presentation differs (circular icon nodes, stage columns,
nested sub-panels).
"""
import sys
from pathlib import Path
from html import escape

OUT = Path(sys.argv[1])

W, PANEL_TOP, PANEL_BOT = 1460, 20, 790
OFFSET = 52                                  # room for the title above
R1, R2, R3, R4 = 190, 360, 565, 700
RAD = 31

C = {  # role colours
    "source": "#B5413B", "request": "#3E6DB5", "gate": "#C67F95",
    "pipe": "#6A3F92", "detect": "#2F7F6C", "store": "#69757A",
    "research": "#D3622C", "review": "#7FAE8D", "results": "#5FA3D6",
}

ICON = {
    "person": '<circle cx="12" cy="8" r="4"/><path d="M4 20.5c0-4.2 3.6-6.5 8-6.5s8 2.3 8 6.5"/>',
    "browser": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18"/><path d="M6 6.5h.01M8.5 6.5h.01"/>',
    "upload": '<path d="M12 15V4M7.5 8.5 12 4l4.5 4.5"/><path d="M4 14v5.5h16V14"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "shieldlock": '<path d="M12 2.5 19 5.5v5.5c0 5-3.5 8.3-7 10.5-3.5-2.2-7-5.5-7-10.5V5.5z"/><rect x="9.3" y="10.8" width="5.4" height="4.4" rx="1"/><path d="M10.4 10.8V9.4a1.6 1.6 0 0 1 3.2 0v1.4"/>',
    "flow": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><path d="M10 6.5h4a3 3 0 0 1 3 3V14"/>',
    "plug": '<path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4"/>',
    "grid": '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
    "chip": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx=".6"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
    "shieldx": '<path d="M12 2.5 19 5.5v5.5c0 5-3.5 8.3-7 10.5-3.5-2.2-7-5.5-7-10.5V5.5z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/>',
    "bell": '<path d="M6 16v-5a6 6 0 0 1 12 0v5l2 2H4z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
    "db": '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/><path d="m8.7 10 2.3 2.3 4.3-4.3"/>',
    "pulse": '<path d="M2 12h4l3-7 4 14 3-7h6"/>',
    "flask": '<path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3"/><path d="M7.4 15h9.2"/>',
    "layers": '<path d="M12 2.5l9 4.8-9 4.8-9-4.8z"/><path d="M3 12l9 4.8 9-4.8"/><path d="M3 16.5l9 4.8 9-4.8"/>',
    "file": '<path d="M6 2.5h8l4 4V21a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 6 21z"/><path d="M14 2.5V7h4M8.5 11h7M8.5 14.5h7M8.5 18h7"/>',
    "chart": '<path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 5-6"/>',
    "bars": '<path d="M6 20v-6M11 20V8M16 20V11M3 20.5h18"/>',
}

# id: (x, y, colour, icon, label, sublabel)
N = {
    "analyst":   (125, R1, C["source"],   "person",     "Analyst",              "browser · localhost"),
    "captures":  (125, R3, C["source"],   "pulse",      "IoT-23 Captures",      "data/raw · read-only"),
    "mockgen":   (125, R4, C["source"],   "flask",      "Mock Generator",       "Track B shapes"),
    "webapp":    (325, R1, C["request"],  "browser",    "Starlette App",        "pages + JSON API"),
    "authz":     (325, R2, C["gate"],     "shieldlock", "Session + RBAC",       "cookie · CSRF · perms"),
    "intake":    (480, R1, C["request"],  "upload",     "Upload Intake",        "ext · sniff · size cap"),
    "upstore":   (480, R2, C["store"],    "folder",     "Upload Store",         "data/product/uploads"),
    "pipeline":  (660, R1, C["pipe"],     "flow",       "run_pipeline",         "one transaction"),
    "adapters":  (820, R1, C["pipe"],     "plug",       "Ingest Adapters",      "Zeek conn.log · CSV"),
    "features":  (820, R2, C["pipe"],     "grid",       "Windows + Features",   "300 s · 16 features"),
    "zeek":      (660, R3, C["research"], "layers",     "Zeek Bundle Adapter",  "conn+dns+http+ssl"),
    "csvs":      (820, R3, C["research"], "file",       "Observation CSVs",     "data/processed"),
    "modelgate": (1000, R1, C["gate"],    "shieldx",    "ML Model Gate",        "refuses unvalidated"),
    "engine":    (1000, R2, C["detect"],  "chip",       "Detection Engine",     "rule votes · coverage"),
    "alerts":    (1165, R2, C["detect"],  "bell",       "Alert Writer",         "dedup · review-only"),
    "evaluate":  (1000, R3, C["research"], "chart",     "Evaluation Harness",   "device-level splits"),
    "review":    (1352, R1, C["review"],  "monitor",    "Alert Review",         "dashboard · triage"),
    "sqlite":    (1352, R2, C["store"],   "db",         "SQLite",               "windows · alerts · audit"),
    "results":   (1352, R3, C["results"], "bars",       "Results",              "tables · figures"),
}

PANELS = [  # x, width, heading
    (20, 210, "Sources"),
    (245, 315, "1. Access &amp; Intake"),
    (575, 330, "2. Ingest &amp; Features"),
    (920, 330, "3. Detection"),
    (1265, 175, "4. Store &amp; Review"),
]
SUBPANELS = [  # x, y, w, h, title
    (258, 92, 289, 350, "Local host · 127.0.0.1"),
    (588, 92, 304, 350, "Operational"),
    (933, 92, 304, 350, "Operational"),
    (588, 482, 304, 296, "Research · offline"),
    (933, 482, 304, 166, "Research · offline"),
]
SECTION_TEXT = [(125, 120, "Product"), (125, 508, "Research"), (1352, 120, "Outputs")]

LABEL_BOTTOM = RAD + 40      # below-circle label block


def edge_h(a, b, label, dashed=False, dy=0):
    (x1, y1), (x2, y2) = N[a][:2], N[b][:2]
    return line(x1 + RAD + 8, y1 + dy, x2 - RAD - 11, y2 + dy, label, dashed)


def edge_v(a, b, label, dashed=False):
    (x1, y1), (x2, y2) = N[a][:2], N[b][:2]
    if y2 > y1:      # downward: leave under the label, stop above the circle
        return line(x1, y1 + LABEL_BOTTOM + 6, x2, y2 - RAD - 10, label, dashed, side=True)
    return line(x1, y1 - RAD - 8, x2, y2 + LABEL_BOTTOM + 8, label, dashed, side=True)


def line(x1, y1, x2, y2, label, dashed, side=False):
    dash = ' stroke-dasharray="8 6"' if dashed else ""
    out = (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" class="edge"{dash} '
           f'marker-end="url(#chev)"/>')
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        if side:
            # inline style: the .elabel class sets text-anchor:middle, and CSS
            # outranks a presentation attribute, which put the label on the line
            out += f'<text x="{mx + 9}" y="{my + 4}" class="elabel" style="text-anchor:start">{escape(label)}</text>'
        else:
            mx = clear_of_borders(x1, x2, label)
            out += f'<text x="{mx}" y="{my - 9}" class="elabel">{escape(label)}</text>'
    return out


def clear_of_borders(x1, x2, label):
    """The midpoint if it is clear of every panel edge, otherwise the nearest
    clear position along the line, so a label's halo never cuts a border."""
    borders = [x for px, pw, _ in PANELS for x in (px, px + pw)]
    half = len(label) * 3.1 + 4
    def clear(x):
        return all(abs(x - b) > half for b in borders)
    mid = (x1 + x2) / 2
    if clear(mid):
        return mid
    spots = [x for x in range(int(x1 + half + 4), int(x2 - half - 14) + 1) if clear(x)]
    if not spots:
        raise ValueError(f"no border-clear spot for label {label!r}")
    return min(spots, key=lambda x: abs(x - mid))


def path_edge(d, label, lx, ly, dashed=False):
    dash = ' stroke-dasharray="8 6"' if dashed else ""
    return (f'<path d="{d}" class="edge" fill="none"{dash} marker-end="url(#chev)"/>'
            f'<text x="{lx}" y="{ly}" class="elabel">{escape(label)}</text>')


def node(nid):
    x, y, col, icon, label, sub = N[nid]
    return (f'<g class="node" id="n-{nid}">'
            f'<circle cx="{x}" cy="{y}" r="{RAD}" fill="{col}"/>'
            f'<circle cx="{x}" cy="{y}" r="{RAD - 3.5}" fill="none" stroke="#fff" stroke-opacity=".28"/>'
            f'<g transform="translate({x - 13.8} {y - 13.8}) scale(1.15)" class="icon">{ICON[icon]}</g>'
            f'<text x="{x}" y="{y + RAD + 20}" class="nlabel">{escape(label)}</text>'
            f'<text x="{x}" y="{y + RAD + 35}" class="nsub">{escape(sub)}</text>'
            f'</g>')


edges = [
    edge_h("analyst", "webapp", "HTTPS"),
    edge_h("webapp", "intake", "upload"),
    edge_v("authz", "webapp", "session", dashed=True),
    edge_v("intake", "upstore", "stores", dashed=True),
    edge_h("intake", "pipeline", "runs"),
    edge_h("pipeline", "adapters", "ingest"),
    edge_v("adapters", "features", "derive"),
    # Two short cross-column hops have no border-free spot for a label; both are
    # implied by their endpoints ("300 s · 16 features" is on the source node).
    edge_h("features", "engine", ""),
    edge_v("modelgate", "engine", "gate", dashed=True),
    edge_h("engine", "alerts", "verdicts"),
    edge_h("alerts", "sqlite", ""),
    edge_v("sqlite", "review", "reads"),
    # research track
    edge_h("captures", "zeek", "reads pcap-derived logs"),
    edge_h("zeek", "csvs", "writes", dy=-9),
    path_edge(f"M{125 + RAD + 8} {R4} H742 V{R3 + 9} H{820 - RAD - 9}",
              "writes (synthetic)", 452, R4 - 9, dashed=True),
    edge_h("csvs", "evaluate", "loads"),
    edge_h("evaluate", "results", "tables + figures"),
]

panels = "".join(
    f'<rect x="{x}" y="{PANEL_TOP}" width="{w}" height="{PANEL_BOT - PANEL_TOP}" rx="24" class="panel"/>'
    f'<text x="{x + w / 2}" y="{PANEL_TOP + 34}" class="phead">{h}</text>'
    for x, w, h in PANELS)
subs = "".join(
    f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" class="sub" filter="url(#soft)"/>'
    f'<text x="{x + w / 2}" y="{y + 25}" class="shead">{escape(t)}</text>'
    for x, y, w, h, t in SUBPANELS)
sections = "".join(f'<text x="{x}" y="{y}" class="shead">{t}</text>' for x, y, t in SECTION_TEXT)
nodes = "".join(node(n) for n in N)

H = OFFSET + PANEL_BOT + 64
legend_y = OFFSET + PANEL_BOT + 34

svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img"
  aria-labelledby="t d" font-family="'Segoe UI', 'Helvetica Neue', Arial, sans-serif">
<title id="t">IoT Botnet Detection — System Architecture</title>
<desc id="d">Stage view: sources, access and intake, ingest and features, detection, store and review; with the offline research track below.</desc>
<defs>
  <marker id="chev" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="12" markerHeight="12"
    markerUnits="userSpaceOnUse" orient="auto"><path d="M1 1 L10 6 L1 11" fill="none"
    stroke="#4a4a4a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></marker>
  <filter id="soft" x="-5%" y="-5%" width="110%" height="115%">
    <feDropShadow dx="0" dy="1.5" stdDeviation="2" flood-color="#000" flood-opacity=".08"/></filter>
</defs>
<style>
  .panel {{ fill:#fff; stroke:#a3a3a3; stroke-width:1.4 }}
  .sub   {{ fill:#fcfcfc; stroke:#c4c4c4; stroke-width:1.2 }}
  .phead {{ font-size:18px; font-weight:700; fill:#1f1f1f; text-anchor:middle }}
  .shead {{ font-size:13.5px; font-weight:700; fill:#2b2b2b; text-anchor:middle }}
  .nlabel{{ font-size:12.5px; font-weight:700; fill:#222; text-anchor:middle }}
  .nsub  {{ font-size:10.5px; fill:#6b6b6b; text-anchor:middle }}
  .elabel{{ font-size:10.5px; fill:#6f6f6f; text-anchor:middle; font-style:italic;
            paint-order:stroke; stroke:#fff; stroke-width:4px; stroke-linejoin:round }}
  .edge  {{ stroke:#4a4a4a; stroke-width:2.2; stroke-linecap:round }}
  .icon  {{ fill:none; stroke:#fff; stroke-width:1.7; stroke-linecap:round; stroke-linejoin:round }}
  .legend{{ font-size:11.5px; fill:#555 }}
</style>
<text x="20" y="32" font-size="20" font-weight="700" fill="#1f1f1f">IoT Botnet Detection — System Architecture</text>
<text x="{W - 20}" y="32" font-size="11.5" fill="#777" text-anchor="end">traced from commit d2a6328 · defensive, local-only</text>
<g transform="translate(0 {OFFSET})">
{panels}{subs}{sections}
{"".join(edges)}
{nodes}
</g>
<g transform="translate(20 {legend_y})" class="legend">
  <line x1="0" y1="0" x2="34" y2="0" class="edge" marker-end="url(#chev)"/><text x="44" y="4">main data flow</text>
  <line x1="160" y1="0" x2="194" y2="0" class="edge" stroke-dasharray="8 6" marker-end="url(#chev)"/><text x="204" y="4">gate · store write · synthetic input</text>
  <text x="440" y="4">run_pipeline also writes windows + feature snapshots to SQLite (unmeasured features stored as null, never 0) · Track A and Track B rows are never pooled</text>
</g>
</svg>'''

html = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT Botnet Detection Architecture</title>
<style>
  html,body {{ margin:0; background:#ffffff; }}
  main {{ max-width:1480px; margin:0 auto; padding:16px; box-sizing:border-box; }}
  svg {{ width:100%; height:auto; display:block; }}
</style></head>
<body><main>
{svg}
</main></body></html>
'''
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(html, encoding="utf-8")
(OUT.with_suffix(".svg")).write_text(svg, encoding="utf-8")
print("wrote", OUT, "and", OUT.with_suffix(".svg"), f"viewBox {W}x{H}")
