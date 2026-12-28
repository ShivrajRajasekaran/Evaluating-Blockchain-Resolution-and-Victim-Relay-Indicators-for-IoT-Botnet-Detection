"""Print-sized figures for the Review 2 report that have no slide version (vector SVG + 300 dpi PNG).

    .venv/Scripts/python.exe diagrams/review2/make_report_figures.py

  er        Fig 4.1   generated from src/storage/migrations/0001_init.sql (every table, column and REFERENCES)
  dfd0      Fig 4.2.1 context diagram (same entities and flows as uml/dfd-level0.png)
  perm      Fig 10.11 from results/reports/permutation_importance.json
  blackbox  Ch. 7     black-box testing illustration
Each is drawn at the width it is printed (6.45 in), so 8-10 pt text stays 8-10 pt. Writes to report/.
"""
import json
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, Circle, FancyBboxPatch, Polygon, FancyArrow

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "report"
OUT.mkdir(exist_ok=True)
plt.rcParams.update({"font.family": "Calibri", "svg.fonttype": "path"})
INK, EDGE, HEAD, FILL, PALE = "#1b2a3a", "#1f4e79", "#1f4e79", "#e8f0fa", "#fff4dc"
FK_C, PK_C = "#1f4e79", "#8a5a00"


def canvas(w, h):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, w); ax.set_ylim(0, h); ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(OUT / f"{name}.png", dpi=300, facecolor="white")
    fig.savefig(OUT / f"{name}.svg", facecolor="white")
    plt.close(fig)
    print("wrote", name)


# ------------------------------------------------------------------------------------------------ ER
def parse_schema():
    sql = (ROOT / "src/storage/migrations/0001_init.sql").read_text(encoding="utf-8")
    sql = re.sub(r"--[^\n]*", "", sql)
    tables = {}
    for m in re.finditer(r"CREATE TABLE (\w+) \((.*?)\n\);", sql, re.S):
        name, body = m.group(1), m.group(2)
        if name in ("schema_migrations", "app_meta"):
            continue
        cols, composite = [], set()
        for u in re.findall(r"^\s*UNIQUE\s*\(([^)]*)\)", body, re.M):
            composite |= {c.strip() for c in u.split(",")}
        # split the column list on commas at bracket depth 0 (CHECK (...) and UNIQUE (...) contain commas)
        defs, depth, cur = [], 0, ""
        for ch in body:
            depth += (ch == "(") - (ch == ")")
            if ch == "," and depth == 0:
                defs.append(cur); cur = ""
            else:
                cur += ch
        defs.append(cur)
        for line in defs:
            line = " ".join(line.split())
            if not line or line.startswith(("UNIQUE", "CHECK", "PRIMARY KEY", "FOREIGN")):
                continue
            parts = line.split(" ")
            col, typ = parts[0], parts[1] if len(parts) > 1 else ""
            ref = re.search(r"REFERENCES (\w+)", line)
            key = "PK" if "PRIMARY KEY" in line else ("FK" if ref else "")
            if "UNIQUE" in line.split("REFERENCES")[0] and key != "PK":
                key = (key + ",UQ") if key else "UQ"
            if col in composite:
                key = (key + ",UQ*") if key else "UQ*"
            cols.append((key, col, ("→ " + ref.group(1)) if ref else typ))
        tables[name] = cols
    return tables


def er():
    T = parse_schema()
    assert len(T) == 13, len(T)
    W, H = 6.5, 8.7
    fig, ax = canvas(W, H)
    rh, hh, gap = 0.128, 0.22, 0.16
    widths = [1.76, 2.16, 2.38]           # sized to the longest "column → parent" line in each column
    layout = [
        ["roles", "users", "uploaded_files", "analyst_feedback", "audit_events"],
        ["ingestion_jobs", "detection_models", "detection_runs"],
        ["devices", "observation_windows", "feature_snapshots", "alerts", "alert_evidence"],
    ]
    used = set()
    for ci, col in enumerate(layout):
        cw = widths[ci]
        x = 0.02 + sum(widths[:ci]) + 0.07 * ci
        y = H - 0.03
        for t in col:
            used.add(t)
            rows = T[t]
            h = hh + rh * len(rows) + 0.05
            ax.add_patch(Rectangle((x, y - h), cw, h, fc="white", ec=EDGE, lw=0.9))
            ax.add_patch(Rectangle((x, y - hh), cw, hh, fc=HEAD, ec=EDGE, lw=0.9))
            ax.text(x + cw / 2, y - hh / 2, t + ("  (append-only)" if t == "audit_events" else ""),
                    ha="center", va="center", fontsize=8.5, fontweight="bold", color="white")
            for k, (key, c, typ) in enumerate(rows):
                yy = y - hh - 0.035 - rh * (k + 0.5)
                kc = PK_C if key.startswith("PK") else (FK_C if key.startswith("FK") else INK)
                ax.text(x + 0.04, yy, key, fontsize=6.2, fontweight="bold", color=kc, va="center")
                ax.text(x + 0.33, yy, c, fontsize=7.2, color=FK_C if "FK" in key else INK, va="center",
                        fontweight="bold" if key.startswith("PK") else "normal")
                ax.text(x + cw - 0.04, yy, typ, fontsize=6.5, ha="right", va="center",
                        color=FK_C if typ.startswith("→") else "#5a6570")
            y -= h + gap
        if ci == 1:
            legend_xy = (x, y - 0.05)
    assert used == set(T), set(T) - used
    ax.text(*legend_xy,
            "PK primary key · FK foreign key\n(→ parent table it references)\n"
            "UQ unique · UQ* = UNIQUE(name, version)\nTimestamps: ISO-8601 UTC TEXT\nBooleans: INTEGER 0/1\n"
            "Foreign keys enforced\n(PRAGMA foreign_keys = ON)",
            fontsize=7.4, color="#4a5562", va="top", linespacing=1.35)
    save(fig, "fig4.1-er")


# ------------------------------------------------------------------------------------------------ DFD 0
def dfd0():
    W, H = 6.45, 4.0
    fig, ax = canvas(W, H)
    cx, cy, r = W / 2, 2.0, 0.85
    ax.add_patch(Circle((cx, cy), r, fc=FILL, ec=EDGE, lw=1.4))
    ax.text(cx, cy + 0.42, "0", ha="center", fontsize=10, fontweight="bold", color=EDGE)
    ax.text(cx, cy, "Authorised Log\nAnalytics", ha="center", va="center", fontsize=11, fontweight="bold",
            color=INK)
    ax.text(cx, cy - 0.45, "IoT botnet indicator review", ha="center", fontsize=8, color=EDGE)
    ents = {"A": (0.05, 3.05, "Analyst / Admin", "web browser, role-based login"),
            "L": (4.75, 3.05, "Authorised log source", "Zeek conn.log, flow CSV,\nNetFlow, firewall export"),
            "O": (0.05, 0.25, "Operator", "local console (CLI)"),
            "R": (4.75, 0.25, "Report reader", "exported CSV / JSON")}
    bw, bh = 1.65, 0.7
    for k, (x, y, t, s) in ents.items():
        ax.add_patch(Rectangle((x, y), bw, bh, fc=PALE, ec=INK, lw=1.0))
        ax.text(x + bw / 2, y + bh * 0.68, t, ha="center", va="center", fontsize=9.5, fontweight="bold", color=INK)
        ax.text(x + bw / 2, y + bh * 0.3, s, ha="center", va="center", fontsize=7.5, color="#4a5562",
                linespacing=1.05)

    def flow(p0, p1, lab, lp, ha="left"):
        ax.annotate("", xy=p1, xytext=p0, arrowprops=dict(arrowstyle="-|>,head_length=0.45,head_width=0.22",
                                                          color=INK, lw=1.0))
        ax.text(*lp, lab, fontsize=8, ha=ha, va="center", color=INK, linespacing=1.1)
    flow((1.70, 3.25), (cx - 0.62, cy + 0.62), "credentials · uploaded log file ·\nstatus changes / notes",
         (2.0, 3.55))
    flow((cx - 0.8, cy + 0.3), (1.55, 3.05), "alerts with evidence · devices ·\ningestion history · audit trail",
         (0.15, 2.45))
    flow((4.75, 3.3), (cx + 0.62, cy + 0.62), "authorised log files\n(uploaded, or placed in\ndata/authorised_input)",
         (4.85, 2.55))
    flow((1.70, 0.75), (cx - 0.75, cy - 0.4), "ingest_file.py · create_user.py", (0.15, 1.35))
    flow((cx - 0.6, cy - 0.62), (1.70, 0.5), "run summary (console)", (1.9, 0.32))
    flow((cx + 0.62, cy - 0.62), (4.75, 0.7), "reports & exports\n(CSV or JSON)", (4.6, 1.45))
    ax.text(W / 2, 0.02, "No flow leaves the system towards devices or the log source: it never scans, probes or "
            "connects to a device.", ha="center", va="bottom", fontsize=7.5, color="#4a5562", style="italic")
    save(fig, "fig4.2.1-dfd0")


# ------------------------------------------------------------------------------------------------ permutation
def perm():
    d = json.loads((ROOT / "results/reports/permutation_importance.json").read_text(encoding="utf-8"))
    pf = d["per_feature"]
    items = sorted(pf.items(), key=lambda kv: kv[1]["importance_mean"])
    novel = {"resolution", "relay"}
    fig = plt.figure(figsize=(6.45, 3.9))
    ax = fig.add_axes([0.25, 0.13, 0.72, 0.78])
    ys = range(len(items))
    for y, (f, v) in zip(ys, items):
        ax.barh(y, v["importance_mean"], xerr=v["importance_std"], height=0.7,
                color="#c55a11" if v["group"] in novel else "#5a6b7d", ecolor="#333333", capsize=2,
                error_kw=dict(lw=0.8))
    ax.set_yticks(list(ys)); ax.set_yticklabels([f for f, _ in items], fontsize=8.5)
    ax.axvline(0, color=INK, lw=0.8)
    ax.tick_params(axis="x", labelsize=8.5)
    ax.set_xlabel("Drop in test F1 when the feature is permuted (mean ± sd, 10 repeats)", fontsize=9)
    g = d["by_group"]
    ax.set_title(f"Synthetic Track B · novel groups total {g['resolution'] + g['relay']:+.4f}, "
                 f"base groups {g['infection'] + g['payload']:+.4f}", fontsize=9.5, fontweight="bold")
    from matplotlib.patches import Patch
    ax.legend([Patch(color="#c55a11"), Patch(color="#5a6b7d")],
              ["resolution / relay (novel)", "infection / payload (base)"], fontsize=8.5, loc="lower right",
              frameon=False)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    save(fig, "fig10.11-permutation")


# ------------------------------------------------------------------------------------------------ black box
def blackbox():
    W, H = 4.33, 2.0
    fig, ax = canvas(W, H)
    ax.add_patch(Rectangle((0.05, 1.55), W - 1.1, 0.38, fc="white", ec=INK, lw=1))
    ax.text(0.05 + (W - 1.1) / 2, 1.74, "Black Box Testing", ha="center", va="center", fontsize=11,
            fontweight="bold", color=INK)
    for x0, lab in ((0.05, "Input"), (2.85, "Output")):
        ax.add_patch(FancyArrow(x0, 0.95, 1.05, 0, width=0.42, head_width=0.7, head_length=0.3,
                                length_includes_head=True, fc="#bfe6ec", ec="#3a8fa0", lw=1))
        ax.text(x0 + 0.42, 0.95, lab, ha="center", va="center", fontsize=10.5, color=INK)
    ax.add_patch(Polygon([(1.3, 0.55), (2.65, 0.55), (2.9, 1.35), (1.55, 1.35)], closed=True,
                         fc="#3b1414", ec=INK, lw=1))
    ax.text(2.1, 0.95, "Executable\nProgram", ha="center", va="center", fontsize=10.5, fontweight="bold",
            color="white", linespacing=1.1)
    save(fig, "ch7-blackbox")


if __name__ == "__main__":
    er(); dfd0(); perm(); blackbox()
