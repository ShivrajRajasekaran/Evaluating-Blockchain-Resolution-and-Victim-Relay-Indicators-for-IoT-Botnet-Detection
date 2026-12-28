"""Slide-sized diagrams for the Review 2 presentation (vector SVG + 300 dpi PNG).

    .venv/Scripts/python.exe diagrams/review2/make_slide_diagrams.py

Each figure is drawn at the size of its frame on a 10 x 7.5 in slide, with 11-13 pt text, so it is
readable when projected. Content is taken from the traced Review 2 diagrams in diagrams/review2/uml/
(MANIFEST.md lists the source files each was traced from); only the layout and the level of detail change.
Writes to diagrams/review2/slides/.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, Ellipse, Circle, Polygon, Arc

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "slides"
OUT.mkdir(exist_ok=True)

plt.rcParams.update({"font.family": "Calibri", "font.size": 12, "svg.fonttype": "path",
                     "figure.facecolor": "white", "savefig.facecolor": "white"})
INK = "#1b2a3a"
EDGE = "#1f4e79"
FILL = "#e8f0fa"
PALE = "#fff4dc"
GREEN = "#e6f4ea"
GREY = "#f2f3f5"
LW = 1.2
FS = 12          # body text
FS_S = 10.5      # labels on arrows and secondary lines


def canvas(w, h):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w); ax.set_ylim(0, h); ax.set_aspect("equal"); ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(OUT / f"{name}.png", dpi=300)
    fig.savefig(OUT / f"{name}.svg")
    plt.close(fig)
    print("wrote", name)


def box(ax, x, y, w, h, title, sub=None, fc=FILL, ec=EDGE, fs=FS, r=0.06, ls="-", bold=True):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                                fc=fc, ec=ec, lw=LW, ls=ls, zorder=3))
    if sub:
        ax.text(x + w / 2, y + h * 0.66, title, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold else "normal", color=INK, zorder=4)
        ax.text(x + w / 2, y + h * 0.30, sub, ha="center", va="center", fontsize=FS_S, color=INK,
                zorder=4, linespacing=1.1)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold else "normal", color=INK, zorder=4, linespacing=1.1)


def arrow(ax, pts, label=None, lpos=None, dashed=False, color=INK, ha="center", va="bottom", head=True):
    xs, ys = zip(*pts)
    for (x0, y0), (x1, y1) in zip(pts[:-2], pts[1:-1]):
        ax.plot([x0, x1], [y0, y1], color=color, lw=LW, ls="--" if dashed else "-", zorder=2,
                solid_capstyle="butt")
    (x0, y0), (x1, y1) = pts[-2], pts[-1]
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>,head_length=0.5,head_width=0.25" if head else "-",
                                color=color, lw=LW, ls="--" if dashed else "-", shrinkA=0, shrinkB=0),
                zorder=2)
    if label:
        lx, ly = lpos if lpos else ((x0 + x1) / 2, (y0 + y1) / 2 + 0.04)
        ax.text(lx, ly, label, ha=ha, va=va, fontsize=FS_S, color=INK, zorder=5,
                bbox=dict(fc="white", ec="none", pad=0.6))


def group(ax, x, y, w, h, label):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.08",
                                fc="none", ec="#6b7785", lw=1.0, ls=(0, (5, 3)), zorder=1))
    ax.text(x + 0.12, y + h - 0.08, label, ha="left", va="top", fontsize=FS_S, fontstyle="italic",
            color="#4a5562", zorder=4)


def cylinder(ax, x, y, w, h, title, sub=None):
    e = 0.16
    ax.add_patch(Rectangle((x, y + e / 2), w, h - e, fc=FILL, ec="none", zorder=3))
    ax.add_patch(Ellipse((x + w / 2, y + e / 2), w, e, fc=FILL, ec="none", zorder=3))
    ax.plot([x, x], [y + e / 2, y + h - e / 2], color=EDGE, lw=LW, zorder=4)
    ax.plot([x + w, x + w], [y + e / 2, y + h - e / 2], color=EDGE, lw=LW, zorder=4)
    ax.add_patch(Arc((x + w / 2, y + e / 2), w, e, theta1=180, theta2=360, ec=EDGE, lw=LW, zorder=4))
    ax.add_patch(Ellipse((x + w / 2, y + h - e / 2), w, e, fc=FILL, ec=EDGE, lw=LW, zorder=4))
    cy = y + (h - e) / 2
    if sub:
        ax.text(x + w / 2, cy + 0.12, title, ha="center", va="center", fontsize=FS, fontweight="bold",
                color=INK, zorder=5)
        ax.text(x + w / 2, cy - 0.15, sub, ha="center", va="center", fontsize=FS_S, color=INK, zorder=5)
    else:
        ax.text(x + w / 2, cy, title, ha="center", va="center", fontsize=FS, fontweight="bold",
                color=INK, zorder=5)


# =====================================================================================================
def architecture():
    W, H = 9.5, 5.2
    fig, ax = canvas(W, H)
    bw, bh = 1.7, 0.82
    xs = [0.1, 2.0, 3.9, 5.8, 7.7]
    ya, yb = 4.25, 2.72
    # row A: request path, left to right
    box(ax, xs[0], ya, bw, bh, "Analyst", "browser, local only", fc=PALE)
    box(ax, xs[1], ya, bw, bh, "Web layer", "session · RBAC · CSRF\nrate limit")
    box(ax, xs[2], ya, bw, bh, "Upload intake", "25 MiB cap\nextension allow-list")
    box(ax, xs[3], ya, bw, bh, "Ingest adapters", "conn · flow CSV\nNetFlow · firewall")
    box(ax, xs[4], ya, bw, bh, "Device windows", "300 s · 16 features\nmissing = null, not 0")
    for a, b in zip(xs[:-1], xs[1:]):
        arrow(ax, [(a + bw, ya + bh / 2), (b, ya + bh / 2)])
    # row B: detection and review, right to left
    box(ax, xs[4], yb, bw, bh, "Detection engine", "7 rules · coverage gate\nseverity · confidence", ec="#c55a11")
    box(ax, xs[3], yb, bw, bh, "Alert writer", "24 h dedup\nevidence · lifecycle")
    cylinder(ax, xs[2] + 0.1, yb - 0.04, bw - 0.2, bh + 0.08, "SQLite", "alerts · audit")
    box(ax, xs[1], yb, bw, bh, "Dashboard", "alerts · triage\nreports · audit")
    arrow(ax, [(xs[4] + bw / 2, ya), (xs[4] + bw / 2, yb + bh)], "observations",
          lpos=(xs[4] + bw / 2 + 0.06, (ya + yb + bh) / 2), ha="left", va="center")
    arrow(ax, [(xs[4], yb + bh / 2), (xs[3] + bw, yb + bh / 2)])
    arrow(ax, [(xs[3], yb + bh / 2), (xs[2] + bw - 0.1, yb + bh / 2)])
    arrow(ax, [(xs[2] + 0.1, yb + bh / 2), (xs[1] + bw, yb + bh / 2)])
    arrow(ax, [(xs[1], yb + bh / 2), (xs[0] + bw / 2, yb + bh / 2), (xs[0] + bw / 2, ya)],
          "alerts for review", lpos=(xs[0] + bw / 2 + 0.06, yb + bh / 2 + 0.5), ha="left", va="center")
    ax.text(xs[0], yb - 0.22, "Review prototype: one process on 127.0.0.1:8000; one database transaction per file",
            fontsize=FS_S, fontstyle="italic", color="#4a5562", va="top")
    # row C: research harness
    group(ax, 0.05, 0.05, W - 0.1, 1.95, "Research harness (offline, not reachable from the web)")
    yc = 0.35
    box(ax, 0.25, yc, 1.7, bh, "IoT-23 captures", "packet files (.pcap)", fc=PALE)
    box(ax, 2.35, yc, 1.9, bh, "Zeek + bundle adapter", "conn · dns · http · ssl")
    box(ax, 4.65, yc, 2.2, bh, "Evaluation", "grouped split · 1% FPR\ndevice-level bootstrap", fc=GREEN)
    box(ax, 7.45, yc, 1.85, bh, "Synthetic generator", "seed 42 · never pooled", fc=PALE)
    arrow(ax, [(1.95, yc + bh / 2), (2.35, yc + bh / 2)])
    arrow(ax, [(4.25, yc + bh / 2), (4.65, yc + bh / 2)])
    arrow(ax, [(7.45, yc + bh / 2), (6.85, yc + bh / 2)])
    arrow(ax, [(xs[4] + bw / 2, yb), (xs[4] + bw / 2, 1.55), (5.75, 1.55), (5.75, yc + bh)],
          "same rule table", lpos=(6.95, 1.6), dashed=True, color="#c55a11")
    save(fig, "s10-architecture")


# =====================================================================================================
def actor(ax, x, y, name, sub):
    ax.add_patch(Circle((x, y + 0.42), 0.1, fc="white", ec=INK, lw=LW, zorder=3))
    ax.plot([x, x], [y + 0.32, y + 0.08], color=INK, lw=LW)
    ax.plot([x - 0.16, x + 0.16], [y + 0.24, y + 0.24], color=INK, lw=LW)
    ax.plot([x, x - 0.13], [y + 0.08, y - 0.12], color=INK, lw=LW)
    ax.plot([x, x + 0.13], [y + 0.08, y - 0.12], color=INK, lw=LW)
    ax.text(x, y - 0.2, name, ha="center", va="top", fontsize=FS, fontweight="bold", color=INK)
    ax.text(x, y - 0.42, sub, ha="center", va="top", fontsize=FS_S, color="#4a5562")


def usecase(ax, cx, cy, text, w=2.75, h=0.34, fc=FILL, ls="-"):
    ax.add_patch(Ellipse((cx, cy), w, h, fc=fc, ec=EDGE, lw=LW, ls=ls, zorder=3))
    ax.text(cx, cy, text, ha="center", va="center", fontsize=11, color=INK, zorder=4)


def use_case():
    W, H = 9.5, 5.2
    fig, ax = canvas(W, H)
    ax.add_patch(Rectangle((1.55, 0.05), 6.55, 5.1, fc="none", ec=INK, lw=1.4))
    ax.text(1.7, 5.05, "Authorised Log Analytics (system boundary)", fontsize=FS, fontweight="bold",
            va="top", color=INK)
    cx = 3.25
    viewer = ["Sign in / sign out", "View overview & alert list", "View alert evidence & report",
              "View devices & ingestion history", "View reports / export CSV, JSON"]
    analyst = ["Change alert status", "Add analyst note", "Upload log & run analysis"]
    admin = ["View detection configuration", "View audit trail", "Manage users", "Purge data (no route yet)"]
    ys = [4.6 - 0.39 * k for k in range(5)] + [2.48 - 0.39 * k for k in range(3)] + \
         [1.3 - 0.36 * k for k in range(4)]
    labels = viewer + analyst + admin
    for k, (t, y) in enumerate(zip(labels, ys)):
        usecase(ax, cx, y, t, fc=GREY if "no route" in t else FILL, ls="--" if "no route" in t else "-")
    actors = [(0.55, 3.75, "Viewer", "view", range(0, 5)),
              (0.55, 2.15, "Analyst", "+ triage, upload", range(5, 8)),
              (0.55, 0.75, "Admin", "+ all 7 permissions", range(8, 12))]
    for ax_x, ax_y, n, s, idx in actors:
        actor(ax, ax_x, ax_y, n, s)
        for k in idx:
            ax.plot([ax_x + 0.2, cx - 1.375], [ax_y + 0.24, ys[k]], color=INK, lw=0.9, zorder=1)
    # inheritance (generalisation, hollow head): Analyst -> Viewer, Admin -> Analyst
    for y_from, y_to in ((2.69, 3.15), (1.29, 1.55)):
        ax.annotate("", xy=(0.12, y_to), xytext=(0.12, y_from),
                    arrowprops=dict(arrowstyle="-|>,head_length=0.6,head_width=0.35", fc="white",
                                    ec=INK, lw=LW))
    # right column: pipeline and permissions
    usecase(ax, 6.55, 2.48 - 0.39 * 2, "Run pipeline: ingest → detect → alerts", w=2.85, fc=GREEN)
    usecase(ax, 6.55, 3.0, "Ingest authorised input file", w=2.85)
    arrow(ax, [(cx + 1.375, ys[7]), (6.55 - 1.425, ys[7])], "«include»", dashed=True)
    arrow(ax, [(6.55, 3.0 - 0.17), (6.55, ys[7] + 0.17)], "«include»", dashed=True,
          lpos=(6.62, 2.45), ha="left", va="center")
    # operator sits low on the right, so its line to "Manage users" passes below the pipeline ellipse
    actor(ax, 8.75, 0.95, "Operator", "local console")
    ax.plot([8.55, 6.55 + 1.2], [1.19, 3.0 - 0.1], color=INK, lw=0.9, zorder=1)
    ax.plot([8.55, cx + 1.375], [1.19, ys[10]], color=INK, lw=0.9, zorder=1)
    ax.text(5.2, 4.75, "Permissions (src/auth/rbac.py)", fontsize=11, fontweight="bold", va="top", color=INK)
    ax.text(5.2, 4.47, "Viewer:  view\nAnalyst: view, triage, upload\nAdmin:   all of the above +\n"
            "    manage_users, view_audit,\n    purge_data, view_config", fontsize=11, va="top",
            color=INK, linespacing=1.15)
    save(fig, "s11-use-case")


# =====================================================================================================
def uml(ax, x, y, w, h, name, members, stereo=None):
    hh = 0.34
    ax.add_patch(Rectangle((x, y), w, h, fc="white", ec=EDGE, lw=LW, zorder=3))
    ax.add_patch(Rectangle((x, y + h - hh), w, hh, fc=FILL, ec=EDGE, lw=LW, zorder=3))
    ax.text(x + w / 2, y + h - hh / 2, name, ha="center", va="center", fontsize=FS, fontweight="bold",
            color=INK, zorder=4)
    for k, m in enumerate(members):
        ax.text(x + 0.08, y + h - hh - 0.07 - 0.2 * k, m, ha="left", va="top", fontsize=10.5,
                color=INK, zorder=4)


def diamond_line(ax, x0, y0, x1, y1, label=None, lpos=None):
    """composition: filled diamond at (x0, y0) on the whole's side."""
    import numpy as np
    d = np.array([x1 - x0, y1 - y0]); d = d / np.hypot(*d); n = np.array([-d[1], d[0]])
    p0 = np.array([x0, y0]); s = 0.16
    pts = [p0, p0 + d * s + n * s * 0.45, p0 + 2 * d * s, p0 + d * s - n * s * 0.45]
    ax.add_patch(Polygon(pts, closed=True, fc=INK, ec=INK, zorder=4))
    ax.plot([p0[0] + 2 * d[0] * s, x1], [p0[1] + 2 * d[1] * s, y1], color=INK, lw=LW, zorder=2)
    if label:
        ax.text(*(lpos or ((x0 + x1) / 2, (y0 + y1) / 2 + 0.05)), label, ha="center", va="bottom",
                fontsize=FS_S, color=INK)


def class_diagram():
    W, H = 9.5, 5.2
    fig, ax = canvas(W, H)
    cw, ch = 1.9, 1.02
    cx = [0.1, 2.53, 4.96, 7.39]          # 0.53 in gaps leave room for association labels
    r1, r2, r3 = 3.82, 2.15, 0.48
    C = {
        "DetectionEngine": (cx[0], r1, ["detect_frame(obs)", "mode: rule | model"]),
        "HeuristicDetector": (cx[1], r1, ["7 RULES (feature, op, θ)", "votes(X) · explain(X)"]),
        "SeverityPolicy": (cx[2], r1, ["severity_for(votes, …)", "confidence_for(fraction)"]),
        "GateDecision": (cx[3], r1, ["allowed · reasons", "refused: model mode off"]),
        "DetectionResult": (cx[0], r2, ["verdicts · mode · gate", "ruleset_digest"]),
        "WindowVerdict": (cx[1], r2, ["category · severity", "confidence · votes", "raises_alert"]),
        "RuleHit": (cx[2], r2, ["feature · op · threshold", "value · at_cap"]),
        "CoverageReport": (cx[3], r2, ["groups (per group)", "gated_groups"]),
        "AlertWriter": (cx[0], r3, ["persist(result)", "transition(alert, s)"]),
        "AuditLog": (cx[1], r3, ["record(action, …)", "append-only"]),
        "Repository": (cx[2], r3, ["alerts · devices · audit", "one SQLite connection"]),
        "SessionManager": (cx[3], r3, ["issue() · read(token)", "signed cookie"]),
    }
    for n, (x, y, m) in C.items():
        uml(ax, x, y, cw, ch, n, m)
    mid = lambda n: C[n][0] + cw / 2
    # engine holds detector, policy, gate (association bus above row 1)
    bus = r1 + ch + 0.2
    ax.plot([mid("DetectionEngine"), mid("DetectionEngine")], [r1 + ch, bus], color=INK, lw=LW)
    ax.plot([mid("DetectionEngine"), mid("GateDecision")], [bus, bus], color=INK, lw=LW)
    for n, lab in (("HeuristicDetector", "detector"), ("SeverityPolicy", "policy"), ("GateDecision", "gate")):
        arrow(ax, [(mid(n), bus), (mid(n), r1 + ch)])
        ax.text(mid(n) + 0.06, bus - 0.03, lab, fontsize=FS_S, va="top", color=INK)
    # engine creates result; writer uses result
    arrow(ax, [(mid("DetectionEngine"), r1), (mid("DetectionEngine"), r2 + ch)], "«creates»",
          lpos=(mid("DetectionEngine") + 0.06, (r1 + r2 + ch) / 2), dashed=True, ha="left", va="center")
    arrow(ax, [(mid("AlertWriter"), r3 + ch), (mid("AlertWriter"), r2)], "«uses»",
          lpos=(mid("AlertWriter") + 0.06, (r3 + ch + r2) / 2), dashed=True, ha="left", va="center")
    # compositions
    yv = r2 + ch * 0.45
    diamond_line(ax, cx[0] + cw, yv, cx[1], yv, "1..*", lpos=(cx[1] - 0.17, yv + 0.04))
    diamond_line(ax, cx[1] + cw, yv, cx[2], yv, "0..*", lpos=(cx[2] - 0.17, yv + 0.04))
    # verdict -> coverage (below row 2)
    yr = r2 - 0.17
    ax.plot([mid("WindowVerdict"), mid("WindowVerdict")], [r2, yr], color=INK, lw=LW)
    ax.plot([mid("WindowVerdict"), mid("CoverageReport")], [yr, yr], color=INK, lw=LW)
    arrow(ax, [(mid("CoverageReport"), yr), (mid("CoverageReport"), r2)])
    ax.text(mid("CoverageReport") - 0.08, yr + 0.03, "coverage", fontsize=FS_S, ha="right", va="bottom")
    # writer -> audit -> repository, and writer -> repository below row 3
    y3 = r3 + ch * 0.45
    arrow(ax, [(cx[0] + cw, y3), (cx[1], y3)], "audit", lpos=((cx[0] + cw + cx[1]) / 2, y3 + 0.04))
    arrow(ax, [(cx[1] + cw, y3), (cx[2], y3)], "repo", lpos=((cx[1] + cw + cx[2]) / 2, y3 + 0.04))
    yb = r3 - 0.2
    ax.plot([mid("AlertWriter"), mid("AlertWriter")], [r3, yb], color=INK, lw=LW)
    ax.plot([mid("AlertWriter"), mid("Repository")], [yb, yb], color=INK, lw=LW)
    arrow(ax, [(mid("Repository"), yb), (mid("Repository"), r3)])
    ax.text((mid("AlertWriter") + mid("Repository")) / 2, yb - 0.03, "repo", fontsize=FS_S, ha="center",
            va="top")
    # legend, drawn with real line styles (Calibri has no UML glyphs)
    lx, ly = 6.15, 0.12
    diamond_line(ax, lx, ly, lx + 0.35, ly)
    ax.text(lx + 0.42, ly, "composition", fontsize=10, va="center", color="#4a5562")
    arrow(ax, [(lx + 1.25, ly), (lx + 1.55, ly)])
    ax.text(lx + 1.6, ly, "association", fontsize=10, va="center", color="#4a5562")
    ax.plot([lx + 2.4, lx + 2.65], [ly, ly], color=INK, lw=LW, ls="--")
    ax.text(lx + 2.7, ly, "uses", fontsize=10, va="center", color="#4a5562")
    save(fig, "s13-class")


# =====================================================================================================
def sequence():
    W, H = 9.5, 5.75
    fig, ax = canvas(W, H)
    names = [("Analyst", "browser", PALE), ("Web app", "guard()", FILL), ("Upload", "store_stream", FILL),
             ("Pipeline", "run_pipeline", FILL), ("Ingest", "adapter", FILL),
             ("Detection", "engine", FILL), ("Alert", "writer", FILL), ("SQLite", "database", GREY)]
    n = len(names)
    step = (W - 0.2) / n
    X = [0.1 + step * (k + 0.5) for k in range(n)]
    top = H - 0.08
    for x, (a, b, fc) in zip(X, names):
        box(ax, x - 0.52, top - 0.55, 1.04, 0.55, a, b, fc=fc, fs=11.5)
        ax.plot([x, x], [top - 0.55, 0.05], color="#8c96a0", lw=0.9, ls=(0, (4, 3)), zorder=0)
    msgs = [  # (from, to, label, return?)
        (0, 1, "1. POST /upload (file, CSRF token)", False),
        (1, 1, "2. check session, UPLOAD permission, CSRF", False),
        (1, 2, "3. store file: 25 MiB cap, SHA-256", False),
        (2, 7, "4. BEGIN transaction · file row · audit", False),
        (2, 3, "5. run_pipeline(path, source)", False),
        (3, 4, "6. read log → 300 s windows, 16 features", False),
        (4, 3, "7. observations (NaN kept)", True),
        (3, 7, "8. save windows + features (NaN → null)", False),
        (3, 5, "9. detect_frame(observations)", False),
        (5, 3, "10. verdicts (coverage gate, 7 rules)", True),
        (3, 6, "11. persist(result)", False),
        (6, 7, "12. alerts: dedup / coalesce + evidence", False),
        (2, 7, "13. COMMIT  (any error → ROLLBACK)", False),
        (1, 0, "14. result page: windows, devices, verdicts", True),
    ]
    y = top - 0.85
    dy = (y - 0.25) / (len(msgs) - 1)
    for a, b, lab, ret in msgs:
        if a == b:
            x = X[a]
            ax.plot([x, x + 0.3, x + 0.3], [y + 0.06, y + 0.06, y - 0.12], color=INK, lw=LW)
            arrow(ax, [(x + 0.3, y - 0.12), (x + 0.02, y - 0.12)])
            ax.text(x + 0.38, y - 0.03, lab, fontsize=FS_S, va="center", ha="left", color=INK)
        else:
            lx, ha = (X[a] + X[b]) / 2, "center"
            if min(a, b) == 0:                    # leftmost lifeline: start the label there
                lx, ha = X[0] - 0.05, "left"
            elif max(a, b) == n - 1 and abs(a - b) == 1:   # short hop to the rightmost lifeline
                lx, ha = X[n - 1] + 0.05, "right"
            arrow(ax, [(X[a], y), (X[b], y)], lab, dashed=ret, lpos=(lx, y + 0.03), ha=ha)
        y -= dy
    save(fig, "s14-sequence")


# =====================================================================================================
def process(ax, cx, cy, num, name, r=0.55):
    ax.add_patch(Circle((cx, cy), r, fc=FILL, ec=EDGE, lw=1.4, zorder=3))
    ax.text(cx, cy + 0.24, num, ha="center", va="center", fontsize=11, fontweight="bold", color=EDGE, zorder=4)
    ax.text(cx, cy - 0.06, name, ha="center", va="center", fontsize=FS, fontweight="bold", color=INK,
            zorder=4, linespacing=1.05)


def store(ax, x, y, w, sid, name, h=0.4):
    ax.plot([x, x + w], [y + h, y + h], color=INK, lw=LW)
    ax.plot([x, x + w], [y, y], color=INK, lw=LW)
    ax.plot([x, x], [y, y + h], color=INK, lw=LW)
    ax.plot([x + 0.45, x + 0.45], [y, y + h], color=INK, lw=LW)
    ax.add_patch(Rectangle((x, y), w, h, fc=GREY, ec="none", zorder=1))
    ax.text(x + 0.225, y + h / 2, sid, ha="center", va="center", fontsize=11, fontweight="bold", color=INK)
    ax.text(x + 0.55, y + h / 2, name, ha="left", va="center", fontsize=11, color=INK)


def dfd():
    W, H = 9.5, 5.5
    fig, ax = canvas(W, H)
    P = {1: (1.55, 3.55), 2: (3.95, 3.55), 3: (6.15, 3.55), 4: (8.45, 3.55), 5: (8.45, 1.25), 6: (3.95, 1.25)}
    names = {1: "Authenticate\n& authorise", 2: "Ingest &\nwindow", 3: "Derive\nfeatures", 4: "Detect",
             5: "Write\nalerts", 6: "Review &\ntriage"}
    for k, (x, y) in P.items():
        process(ax, x, y, f"{k}.0", names[k])
    r = 0.55
    # external entities
    box(ax, 0.1, 1.0, 1.25, 0.5, "Analyst", fc=PALE)
    box(ax, 2.75, 4.85, 1.2, 0.5, "Operator", fc=PALE)
    box(ax, 4.15, 4.75, 1.65, 0.62, "Authorised log", "read-only", fc=PALE)
    # data stores
    store(ax, 0.1, 4.9, 2.2, "D2", "users / roles")
    store(ax, 6.2, 4.9, 2.6, "D1", "upload store")
    store(ax, 2.55, 2.15, 2.4, "D3", "uploaded files / jobs")
    store(ax, 5.35, 2.15, 2.4, "D4", "devices / windows / features")
    store(ax, 5.3, 0.05, 2.45, "D5", "detection runs / alerts")
    store(ax, 0.1, 0.05, 2.1, "D6", "analyst feedback")
    store(ax, 2.6, 0.05, 2.35, "D7", "audit events")
    # flows
    arrow(ax, [(1.2, 4.9), (1.35, 3.55 + r - 0.02)], "user record", lpos=(0.62, 4.45), ha="center", va="center")
    arrow(ax, [(0.75, 1.5), (1.25, 3.55 - r + 0.08)], "username +\npassword", lpos=(0.45, 2.35), va="center")
    arrow(ax, [(1.55 + r, 3.55), (3.95 - r, 3.55)], "session + role")
    arrow(ax, [(3.35, 4.85), (3.75, 3.55 + r - 0.03)])
    arrow(ax, [(4.75, 4.75), (4.2, 3.55 + r - 0.04)])
    arrow(ax, [(4.45, 3.82), (6.2, 4.98)], "stored file", lpos=(5.75, 4.42), ha="left", va="center")
    arrow(ax, [(3.95 + r, 3.55), (6.15 - r, 3.55)], "300 s windows")
    arrow(ax, [(6.15 + r, 3.55), (8.45 - r, 3.55)], "observations")
    arrow(ax, [(3.95, 3.55 - r), (3.95, 2.55)], "file + job rows", lpos=(4.02, 2.8), ha="left", va="center")
    arrow(ax, [(6.15, 3.55 - r), (6.15, 2.55)], "NaN → null", lpos=(6.22, 2.8), ha="left", va="center")
    arrow(ax, [(8.45, 3.55 - r), (8.45, 1.25 + r)], "verdicts,\nhits, coverage", lpos=(8.52, 2.4), ha="left", va="center")
    arrow(ax, [(8.0, 0.9), (7.75, 0.35)], "alerts +\nevidence", lpos=(8.6, 0.45), ha="left", va="center")
    arrow(ax, [(5.95, 2.15), (4.4, 1.6)], "feature values", lpos=(5.35, 1.75), ha="left", va="center")
    arrow(ax, [(5.3, 0.3), (4.4, 0.9)], "alerts", lpos=(4.95, 0.75), ha="left", va="center")
    arrow(ax, [(1.35, 1.35), (3.95 - r, 1.35)], "status / note")
    arrow(ax, [(3.95 - r + 0.02, 1.1), (1.35, 1.1)], "alerts, reports", lpos=(2.4, 0.97), va="top")
    arrow(ax, [(3.6, 0.83), (2.0, 0.45)], "comment", lpos=(1.55, 0.6), va="center")
    arrow(ax, [(3.95, 1.25 - r), (3.95, 0.45)])
    save(fig, "s15-dfd")


# =====================================================================================================
def results_chart():
    rep = json.loads((ROOT / "results/reports/incremental_value.json").read_text(encoding="utf-8"))
    base = rep["base_set"]
    names = [base] + list(rep["comparisons"])
    pretty = {base: "Base\n(infection + payload)", "base + resolution": "+ resolution",
              "base + relay": "+ relay", "base + resolution + relay": "+ both"}
    rec = [rep["operating_points"][n]["test"]["recall"] for n in names]
    fig = plt.figure(figsize=(8.4, 3.5))
    ax = fig.add_axes([0.08, 0.2, 0.4, 0.68])
    cols = ["#5a6b7d"] + ["#c55a11"] * (len(names) - 1)
    ax.bar(range(len(names)), rec, color=cols, width=0.62, edgecolor="black", lw=0.6)
    for k, v in enumerate(rec):
        ax.text(k, v + 0.02, f"{v:.3f}", ha="center", va="bottom", fontsize=12)
    ax.set_ylim(0, 1.05); ax.set_xticks(range(len(names)))
    ax.set_xticklabels([pretty.get(n, n) for n in names], fontsize=11)
    ax.set_ylabel("Recall at 1% FPR", fontsize=12); ax.tick_params(labelsize=11)
    ax.set_title("Detection rate by feature set", fontsize=13, fontweight="bold")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax2 = fig.add_axes([0.62, 0.2, 0.34, 0.68])
    aug = names[1:]
    for k, n in enumerate(aug[::-1]):
        d = rep["comparisons"][n]["delta"]["recall"]
        ax2.errorbar([d["point"]], [k], xerr=[[d["point"] - d["ci_low"]], [d["ci_high"] - d["point"]]],
                     fmt="s", ms=7, color="#c55a11", ecolor=INK, elinewidth=1.4, capsize=5)
    ax2.axvline(0, color=INK, lw=1, ls="--")
    ax2.set_yticks(range(len(aug))); ax2.set_yticklabels([pretty[n] for n in aug[::-1]], fontsize=11)
    ax2.set_xlabel("Recall gain vs base (95% CI)", fontsize=12); ax2.tick_params(labelsize=11)
    ax2.set_title("Does a novel group add recall?", fontsize=13, fontweight="bold")
    ax2.set_ylim(-0.6, len(aug) - 0.4)
    for s in ("top", "right"):
        ax2.spines[s].set_visible(False)
    fig.savefig(OUT / "s30-results.png", dpi=300); fig.savefig(OUT / "s30-results.svg"); plt.close(fig)
    print("wrote s30-results", rec)


# =====================================================================================================
def questions():
    fig, ax = canvas(4.1, 2.72)
    ax.add_patch(Circle((2.05, 1.36), 1.2, fc="#f4a64b", ec="none"))
    ax.text(2.05, 1.32, "?", ha="center", va="center", fontsize=110, fontweight="bold", color="white")
    save(fig, "s34-questions")


def thank_you():
    import numpy as np
    fig, ax = canvas(10, 7.5)
    x = np.linspace(0, 10, 400)
    top = 2.4 + 0.9 * np.sin((x - 1.5) / 10 * np.pi * 1.6)
    ax.fill_between(x, 0, top, color="#0e6e8c", zorder=1)
    ax.fill_between(x, top - 0.25, top + 0.35, color="#f4a64b", zorder=2)
    ax.text(5, 4.9, "Thank You", ha="center", va="center", fontsize=72, fontweight="bold", color="#1b2a3a")
    save(fig, "s35-thank-you")


if __name__ == "__main__":
    architecture(); use_case(); class_diagram(); sequence(); dfd(); results_chart(); questions(); thank_you()
