"""
make_ieee_figures.py - IEEE-style figures for the IoT botnet indicator paper.

Run from the project root with the project venv:
    .venv/Scripts/python.exe <scratch>/ieee/make_ieee_figures.py

Writes 600 dpi PNGs to diagrams/ieee/:
    fig-arch.png   system architecture (7.0 in, full width)
    fig-flow.png   per-window verdict flowchart (3.5 in, single column)
    fig-avail.png  16 features x telemetry source availability (3.5 in)
    fig-incr.png   incremental value, delta recall + 95% CI (3.5 in)

Every box / number is traced to code or results (see diagrams/ieee/README.md).
FIG-AVAIL reads src.schema.columns.FEATURE_AVAILABILITY directly; FIG-INCR reads
results/reports/incremental_value.json and multiseed_incremental.json directly.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
from matplotlib.patches import FancyBboxPatch, Rectangle

ROOT = Path(r"C:/Users/shivraj/Desktop/Final/IoT-Botnet-Detection")
sys.path.insert(0, str(ROOT))
OUT = ROOT / "diagrams" / "ieee"
OUT.mkdir(parents=True, exist_ok=True)

from src.schema import columns as K  # noqa: E402

_names = {f.name for f in fm.fontManager.ttflist}
SERIF = "Times New Roman" if "Times New Roman" in _names else "DejaVu Serif"
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": [SERIF, "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8,
    "axes.linewidth": 0.6,
    "savefig.facecolor": "white",
    "figure.facecolor": "white",
    "hatch.linewidth": 0.5,
})

BLACK = "#000000"
DARK = "#404040"
MID = "#8c8c8c"
LIGHT = "#e6e6e6"
PALE = "#f4f4f4"
ACCENT = "#1f4e79"   # the single accent colour (dark blue)

DPI = 600
MIN_PT = 7.0


def save(fig, name):
    """Write the 600 dpi PNG and a vector SVG twin (same name, .svg).

    The builder embeds the SVG in Word with the PNG as fallback, so figures stay sharp at any zoom and
    in Word's PDF export. SVG text is stored as outlines (svg.fonttype 'path'):
    Word mis-spaces SVG <text>, so outlines are what keep labels exact. Edit labels here, then rebuild."""
    path = OUT / name
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight",
                pad_inches=0.03)
    with plt.rc_context({"svg.fonttype": "path"}):
        fig.savefig(path.with_suffix(".svg"), format="svg", facecolor="white",
                    bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    print("wrote", path, "+ .svg")


# ---------------------------------------------------------------------------
# drawing helpers (coordinates in inches; axes span the whole figure)
# ---------------------------------------------------------------------------
def canvas(w, h):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.set_aspect("equal")
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text="", *, fc="white", ec=BLACK, lw=0.7, ls="-",
        fs=7.5, weight="normal", style="normal", r=0.04, ha="center",
        va="center", tx=None, ty=None, color=BLACK, z=2, linespacing=1.15):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                       fc=fc, ec=ec, lw=lw, ls=ls, zorder=z)
    ax.add_patch(p)
    if text:
        if tx is None:
            tx = x + w / 2 if ha == "center" else x + 0.06
        if ty is None:
            ty = y + h / 2
        ax.text(tx, ty, text, ha=ha, va=va, fontsize=fs, fontweight=weight,
                fontstyle=style, color=color, zorder=z + 1,
                linespacing=linespacing)
    return p


def arrow(ax, x0, y0, x1, y1, *, color=BLACK, lw=0.8, ls="-", text=None,
          tdx=0.05, tdy=0.0, fs=7, ha="left", head=5, z=4, style="-|>"):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle=f"{style},head_length={head/10:.2f},"
                                f"head_width={head/20:.2f}",
                                color=color, lw=lw, ls=ls,
                                shrinkA=0, shrinkB=0), zorder=z)
    if text:
        ax.text((x0 + x1) / 2 + tdx, (y0 + y1) / 2 + tdy, text, fontsize=fs,
                ha=ha, va="center", color=color, zorder=z + 1,
                bbox=dict(fc="white", ec="none", pad=0.6))


def poly_arrow(ax, pts, *, color=BLACK, lw=0.8, ls="-", head=5):
    """Orthogonal connector through pts; arrow head on the last segment."""
    for (x0, y0), (x1, y1) in zip(pts[:-2], pts[1:-1]):
        ax.plot([x0, x1], [y0, y1], color=color, lw=lw, ls=ls, zorder=4,
                solid_capstyle="butt")
    (x0, y0), (x1, y1) = pts[-2], pts[-1]
    arrow(ax, x0, y0, x1, y1, color=color, lw=lw, ls=ls, head=head)


# ===========================================================================
# FIG-ARCH
# ===========================================================================
def fig_arch():
    W, H = 7.0, 4.85
    fig, ax = canvas(W, H)

    # ---------------- main column -------------------------------------
    mx, mw = 0.05, 4.45
    inner = mw - 0.16          # usable width inside a container

    # Tier 1: analyst browser
    box(ax, mx, 4.40, mw, 0.42,
        "Analyst browser: server-rendered dashboard + JSON API\n"
        "(local HTTP, 127.0.0.1:8000 by default)", fc=PALE, fs=7.5)
    arrow(ax, mx + 1.2, 4.40, mx + 1.2, 4.18, text="request", fs=7)
    arrow(ax, mx + 3.3, 4.18, mx + 3.3, 4.40, text="HTML / JSON", fs=7)

    # Tier 2: web layer
    wy, wh = 3.12, 1.06
    box(ax, mx, wy, mw, wh, "", fc=LIGHT, lw=0.8)
    ax.text(mx + 0.08, wy + wh - 0.07,
            "Web layer: Starlette application (src/api)", fontsize=7.5,
            va="top", fontweight="bold")
    chips = [
        "Signed session cookie\n(itsdangerous, 8 h)",
        "CSRF token\n(HMAC, per session)",
        "RBAC\nAdmin / Analyst / Viewer",
        "Token-bucket rate limit\n(burst 60, 1 token/s)",
        "Security headers\n(CSP, X-Frame-Options)",
        "Audit trail\n(append-only events)",
    ]
    gap = 0.07
    cw, ch = (inner - 2 * gap) / 3, 0.34
    for i, t in enumerate(chips):
        r, c = divmod(i, 3)
        cx = mx + 0.08 + c * (cw + gap)
        cy = wy + 0.47 - r * (ch + 0.06)
        box(ax, cx, cy, cw, ch, t, fs=7)

    arrow(ax, mx + 1.2, wy, mx + 1.2, 2.90,
          text="authenticated upload (Analyst, Admin)", fs=7)

    # Tier 3: processing core
    py, ph = 0.80, 2.10
    box(ax, mx, py, mw, ph, "", fc=LIGHT, lw=0.8)
    ax.text(mx + 0.08, py + ph - 0.07,
            "Processing core: run_pipeline(), one database transaction "
            "per capture", fontsize=7.5, va="top", fontweight="bold")

    # row A (left -> right)
    ay, ah = py + 1.05, 0.70
    g = 0.13
    bw = (inner - 2 * g) / 3
    xs = [mx + 0.08 + k * (bw + g) for k in range(3)]
    box(ax, xs[0], ay, bw, ah,
        "Upload intake\n25 MiB cap, extension\nallow-list, generated\n"
        "file names", fs=7)
    box(ax, xs[1], ay, bw, ah,
        "Ingest adapters\nop_zeek, op_flow_csv,\nop_netflow, op_firewall",
        fs=7)
    box(ax, xs[2], ay, bw, ah,
        "Device windows (300 s)\n+ 16 features;\nunmeasurable = NaN,\n"
        "never 0", fs=7)
    for a, b in ((0, 1), (1, 2)):
        arrow(ax, xs[a] + bw, ay + ah / 2, xs[b], ay + ah / 2)

    # row B: detection engine (right) -> alert writer (left)
    by, bh = py + 0.08, 0.82
    aw_x, aw_w = mx + 0.08, 1.62
    ex = aw_x + aw_w + 0.14
    ew = mx + mw - 0.08 - ex
    box(ax, ex, by, ew, bh, "", fc="white", ec=ACCENT, lw=1.1)
    ax.text(ex + 0.06, by + bh - 0.05, "Detection engine (src/detection)",
            fontsize=7.5, va="top", fontweight="bold", color=ACCENT)
    eng = ["7 rules", "coverage\ngate", "ML model\ngate (off)",
           "severity,\nconfidence"]
    ew4 = (ew - 0.12 - 3 * 0.05) / 4
    for i, t in enumerate(eng):
        box(ax, ex + 0.06 + i * (ew4 + 0.05), by + 0.07, ew4, 0.44, t,
            fs=7, ec=ACCENT, lw=0.6)
    arrow(ax, xs[2] + bw / 2, ay, xs[2] + bw / 2, by + bh)

    box(ax, aw_x, by, aw_w, bh,
        "Alert writer (src/alerts)\nSUSPICIOUS_* verdicts only;\n"
        "24 h dedup, evidence,\nlifecycle state machine", fs=7)
    arrow(ax, ex, by + bh / 2, aw_x + aw_w, by + bh / 2)

    # Tier 4: persistence
    sy, sh = 0.05, 0.50
    box(ax, mx, sy, mw, sh,
        "Persistence: SQLite (WAL, foreign keys). Windows + feature "
        "snapshots (NaN stored\nas null), alerts, evidence, analyst "
        "feedback, audit events, users; salted device pseudonyms",
        fc=PALE, fs=7)
    arrow(ax, mx + 0.9, py, mx + 0.9, sy + sh, text="commit", fs=7)
    rail = mx + mw + 0.10
    poly_arrow(ax, [(mx + mw, wy + 0.25), (rail, wy + 0.25),
                    (rail, sy + sh / 2), (mx + mw, sy + sh / 2)],
               color=DARK, lw=0.7)
    ax.text(rail + 0.04, 2.45, "read,\ntriage", fontsize=7,
            va="center", ha="left", color=DARK)

    # ---------------- research harness side panel ----------------------
    rx, rw = 5.17, 1.80
    box(ax, rx, 0.05, rw, 4.77, "", fc=PALE, lw=0.8, ls=(0, (4, 2)))
    ax.text(rx + rw / 2, 4.77, "Research harness\n(offline; not reachable\n"
            "from the web)", fontsize=7.5, ha="center", va="top",
            fontweight="bold", linespacing=1.1)
    ix, iw = rx + 0.08, rw - 0.16
    box(ax, ix, 3.80, iw, 0.42,
        "IoT-23 packet captures\nreplayed offline by Zeek (-r)", fs=7)
    box(ax, ix, 3.04, iw, 0.52,
        "Zeek bundle adapter\nconn + dns + http + ssl,\n"
        "joined by time and address", fs=7)
    arrow(ax, ix + iw / 2, 3.80, ix + iw / 2, 3.56)
    hw = (iw - 0.06) / 2
    box(ax, ix, 2.10, hw, 0.70, "Track A:\nreal, labelled\nobservation\n"
        "CSVs", fs=7)
    box(ax, ix + hw + 0.06, 2.10, hw, 0.70,
        "Track B:\nmock\ngenerator,\nsynthetic", fs=7)
    arrow(ax, ix + hw / 2, 3.04, ix + hw / 2, 2.80)
    ey0, eh = 0.98, 0.78
    box(ax, ix, ey0, iw, eh,
        "Evaluation harness\ngrouped split; threshold at\n1% FPR on "
        "validation;\ndevice-level paired bootstrap", fs=7)
    arrow(ax, ix + hw / 2, 2.10, ix + hw / 2, ey0 + eh)
    arrow(ax, ix + hw + 0.06 + hw / 2, 2.10, ix + hw + 0.06 + hw / 2,
          ey0 + eh)
    ax.text(ix + iw / 2, 1.93, "never pooled", fontsize=7, ha="center",
            va="center", style="italic",
            bbox=dict(fc=PALE, ec="none", pad=0.5))
    box(ax, ix, 0.16, iw, 0.56, "results/\nreports, tables, figures\n"
        "(synthetic results labelled)", fs=7)
    arrow(ax, ix + iw / 2, ey0, ix + iw / 2, 0.72)

    # shared rule table: dashed accent link engine <-> harness
    ly = by + bh * 0.62
    arrow(ax, ex + ew, ly, ix, ly, color=ACCENT, lw=0.8, ls=(0, (3, 2)),
          style="<|-|>")
    ax.text((rail + rx) / 2 + 0.02, ly + 0.05, "same rule\ntable",
            fontsize=7, color=ACCENT, ha="center", va="bottom",
            bbox=dict(fc="white", ec="none", pad=0.4))

    save(fig, "fig-arch.png")


# ===========================================================================
# FIG-FLOW
# ===========================================================================
def diamond(ax, cx, cy, w, h, text, fs=7, ec=BLACK):
    xs = [cx, cx + w / 2, cx, cx - w / 2, cx]
    ys = [cy + h / 2, cy, cy - h / 2, cy, cy + h / 2]
    ax.fill(xs, ys, fc="white", ec=ec, lw=0.7, zorder=2)
    ax.text(cx, cy, text, ha="center", va="center", fontsize=fs, zorder=3,
            linespacing=1.1)


def fig_flow():
    W, H = 3.5, 5.75
    fig, ax = canvas(W, H)
    cx = 1.30           # main spine x
    bw = 2.30           # process box width

    def proc(y, h, t, **kw):
        box(ax, cx - bw / 2, y, bw, h, t, fs=7, **kw)

    def term(x, y, w, h, t, *, fc="white", ec=BLACK, lw=0.7):
        box(ax, x, y, w, h, t, fs=7, fc=fc, ec=ec, lw=lw, r=0.10)

    # 0 input
    term(cx - bw / 2, 5.40, bw, 0.32,
         "Observation frame: one row per device\nand 300 s window",
         fc=PALE)
    arrow(ax, cx, 5.40, cx, 5.26)
    # 1 schema check
    diamond(ax, cx, 4.93, 1.95, 0.66,
            "identity columns present and\n"
            "at least one of the 16 feature\ncolumns present?")
    term(2.62, 4.78, 0.84, 0.30, "ABSTAIN\n(every row)")
    arrow(ax, cx + 0.975, 4.93, 2.62, 4.93, text="no", tdx=-0.10, tdy=0.08,
          fs=7)
    arrow(ax, cx, 4.60, cx, 4.46, text="yes", tdx=0.05, fs=7)
    # 2 coerce
    proc(4.10, 0.36, "Coerce features to float; unparsable or\n"
                     "absent cell = NaN (never imputed as 0)")
    arrow(ax, cx, 4.10, cx, 3.96)
    # 3 coverage
    proc(3.48, 0.48, "Coverage per group g: gated if feature\n"
                     "coverage ≤ 0.0 or no rule of g evaluable;\n"
                     r"$n_e$ = number of evaluable rules")
    arrow(ax, cx, 3.48, cx, 3.34)
    # 4 rules
    proc(2.86, 0.48, "Evaluate the 7 rules (each tests one of\n"
                     r"the 16 features; NaN never fires); $v$ = fired" "\n"
                     r"rules, $G$ = fired groups; $v$ = baseline votes")
    arrow(ax, cx, 2.86, cx, 2.72)
    # 5 any fired
    diamond(ax, cx, 2.47, 1.20, 0.50, r"$G \neq \emptyset$ ?")
    # yes branch to the right
    yx, yw = 2.28, 1.19
    ycx = yx + yw / 2
    poly_arrow(ax, [(cx + 0.60, 2.47), (ycx, 2.47), (ycx, 2.30)])
    ax.text(cx + 0.68, 2.53, "yes", fontsize=7, ha="left", va="bottom")
    box(ax, yx, 1.62, yw, 0.68,
        r"category from $G$:" "\nresolution + relay →\nCOMBINED; else\n"
        "RESOLUTION, RELAY\nor CONVENTIONAL", fs=7, ec=ACCENT, lw=0.9)
    arrow(ax, ycx, 1.62, ycx, 1.48)
    box(ax, yx, 0.98, yw, 0.50,
        r"severity from $v$, $|G|$;" "\nCOMBINED ≥ MEDIUM;\n"
        "capped value flagged", fs=7, ec=ACCENT, lw=0.9)
    arrow(ax, ycx, 0.98, ycx, 0.84)
    term(yx, 0.46, yw, 0.38, "SUSPICIOUS_*_PATTERN\n(alert for review)",
         ec=ACCENT, lw=1.1)
    # 6 n_e == 0
    arrow(ax, cx, 2.22, cx, 2.06, text="no", tdx=0.05, fs=7)
    diamond(ax, cx, 1.81, 1.20, 0.50, r"$n_e = 0$ ?")
    ix_, iw_ = 0.02, 0.80
    icx = ix_ + iw_ / 2
    poly_arrow(ax, [(cx - 0.60, 1.81), (icx, 1.81), (icx, 0.86)])
    ax.text(cx - 0.68, 1.87, "yes", fontsize=7, ha="right", va="bottom")
    # 7 gated group not fired?
    arrow(ax, cx, 1.56, cx, 1.42, text="no", tdx=0.05, fs=7)
    diamond(ax, cx, 1.13, 1.20, 0.58, "a non-firing\ngroup gated?")
    ax.plot([cx - 0.60, icx], [1.13, 1.13], color=BLACK, lw=0.8, zorder=4)
    ax.text(cx - 0.68, 1.19, "yes", fontsize=7, ha="right", va="bottom")
    term(ix_, 0.46, iw_, 0.40, "INSUFFICIENT_\nTELEMETRY")
    arrow(ax, cx, 0.84, cx, 0.62, text="no", tdx=0.05, fs=7)
    term(cx - 0.46, 0.24, 0.92, 0.38, "BENIGN_OR_\nNO_ALERT")
    # confidence footnote
    ax.text(0.02, -0.02,
            r"All verdicts carry $c = v/\max(1, n_e)$ and a band:"
            "\nlow < 0.34 ≤ medium < 0.67 ≤ high.",
            fontsize=7, ha="left", va="center", color=DARK)
    save(fig, "fig-flow.png")


# ===========================================================================
# FIG-AVAIL
# ===========================================================================
LABEL = {
    "ens_query_rate": "Gateway contact rate",
    "rpc_endpoint_ratio": "Gateway session proportion",
    "resolution_entropy": "Resolved-name entropy",
    "serverlist_pull": "Infrastructure retrieval",
    "bidir_flow_duration": "Bidirectional flow duration",
    "flow_fanout": "Peer fan-out",
    "upnp_addportmapping": "UPnP port mapping",
    "updownlink_ratio": "Uplink-to-downlink ratio",
    "login_burst_count": "Login-burst count",
    "scan_rate": "Outbound connection rate",
    "distinct_dst_ports": "Destination-port diversity",
    "failed_conn_ratio": "Failed-connection ratio",
    "beacon_interval": "Beacon interval",
    "beacon_jitter": "Beacon jitter",
    "rc4_string_score": "String-content score",
    "mean_pkt_size": "Mean packet size",
}
SOURCES = [
    (K.SOURCE_IOT23, "conn.log\nonly\n(IoT-23)"),
    (K.SOURCE_ZEEK_BUNDLE, "Zeek\nbundle"),
    (K.SOURCE_OP_NETFLOW, "NetFlow\nCSV"),
    (K.SOURCE_OP_FIREWALL, "Firewall\nCSV"),
    (K.SOURCE_MOCK_LOCAL, "Mock\n(syn-\nthetic)"),
]


def fig_avail():
    feats = K.FEATURE_COLS
    assert len(feats) == 16
    W = 3.5
    left = 1.46           # label area (in)
    grp_w = 0.20          # group label strip
    cw = (W - left - 0.04) / len(SOURCES)
    rh = 0.17
    top_h = 0.46
    foot_h = 0.20
    leg_h = 0.30
    H = leg_h + foot_h + rh * 16 + top_h + 0.02
    fig, ax = canvas(W, H)
    y_top = H - top_h

    # column headers
    for j, (_s, lab) in enumerate(SOURCES):
        ax.text(left + (j + 0.5) * cw, y_top + 0.03, lab, ha="center",
                va="bottom", fontsize=7, linespacing=1.0)

    counts = {s: {K.AVAIL_UNAVAILABLE: 0, K.AVAIL_PROXY: 0} for s, _ in SOURCES}
    for i, f in enumerate(feats):
        y = y_top - (i + 1) * rh
        ax.text(left - 0.05, y + rh / 2, LABEL[f], ha="right", va="center",
                fontsize=7)
        for j, (s, _lab) in enumerate(SOURCES):
            status = K.FEATURE_AVAILABILITY[s][f]
            x = left + j * cw
            if status == K.AVAIL_COMPUTABLE:
                ax.add_patch(Rectangle((x, y), cw, rh, fc=MID, ec="white",
                                       lw=0.8, zorder=2))
            elif status == K.AVAIL_PROXY:
                counts[s][K.AVAIL_PROXY] += 1
                ax.add_patch(Rectangle((x, y), cw, rh, fc="white", ec=DARK,
                                       hatch="//////", lw=0.0, zorder=2))
                ax.add_patch(Rectangle((x, y), cw, rh, fc="none", ec="white",
                                       lw=0.8, zorder=3))
            else:
                counts[s][K.AVAIL_UNAVAILABLE] += 1
                ax.add_patch(Rectangle((x + 0.01, y + 0.01), cw - 0.02,
                                       rh - 0.02, fc="white", ec=DARK,
                                       lw=0.5, zorder=2))
                ax.plot([x + cw / 2 - 0.045, x + cw / 2 + 0.045],
                        [y + rh / 2 - 0.045, y + rh / 2 + 0.045],
                        color=BLACK, lw=0.7, zorder=3)
                ax.plot([x + cw / 2 - 0.045, x + cw / 2 + 0.045],
                        [y + rh / 2 + 0.045, y + rh / 2 - 0.045],
                        color=BLACK, lw=0.7, zorder=3)

    # group separators and labels
    i0 = 0
    for g, cols in K.FEATURE_GROUPS.items():
        n = len(cols)
        y_hi = y_top - i0 * rh
        y_lo = y_top - (i0 + n) * rh
        ax.plot([0.0, left + len(SOURCES) * cw], [y_lo, y_lo], color=BLACK,
                lw=0.6, zorder=4)
        ax.text(0.06, (y_hi + y_lo) / 2, g.capitalize(), rotation=90,
                ha="center", va="center", fontsize=7, fontstyle="italic")
        i0 += n
    ax.plot([0.0, left + len(SOURCES) * cw], [y_top, y_top], color=BLACK,
            lw=0.6, zorder=4)
    ax.plot([grp_w - 0.06, grp_w - 0.06], [y_top - 16 * rh, y_top],
            color=BLACK, lw=0.4, zorder=4)

    # footer counts
    y_f = y_top - 16 * rh - foot_h / 2
    ax.text(left - 0.05, y_f, "unavailable / proxy", ha="right", va="center",
            fontsize=7, fontstyle="italic")
    for j, (s, _lab) in enumerate(SOURCES):
        c = counts[s]
        ax.text(left + (j + 0.5) * cw, y_f,
                f"{c[K.AVAIL_UNAVAILABLE]} / {c[K.AVAIL_PROXY]}",
                ha="center", va="center", fontsize=7)
    # cross-check against the schema's own helpers
    for s, _ in SOURCES:
        assert counts[s][K.AVAIL_UNAVAILABLE] == len(K.unavailable_features(s))
        assert counts[s][K.AVAIL_PROXY] == len(K.proxy_features(s))

    # legend
    ly = 0.08
    lx = 0.10
    items = [("computable", "c"), ("proxy (approximation, flagged)", "p"),
             ("unavailable (NaN)", "u")]
    for lab, kind in items:
        if kind == "c":
            ax.add_patch(Rectangle((lx, ly), 0.16, 0.12, fc=MID, ec="none"))
        elif kind == "p":
            ax.add_patch(Rectangle((lx, ly), 0.16, 0.12, fc="white", ec=DARK,
                                   hatch="//////", lw=0.0))
            ax.add_patch(Rectangle((lx, ly), 0.16, 0.12, fc="none", ec=DARK,
                                   lw=0.4))
        else:
            ax.add_patch(Rectangle((lx, ly), 0.16, 0.12, fc="white", ec=DARK,
                                   lw=0.5))
            ax.plot([lx + 0.035, lx + 0.125], [ly + 0.015, ly + 0.105],
                    color=BLACK, lw=0.7)
            ax.plot([lx + 0.035, lx + 0.125], [ly + 0.105, ly + 0.015],
                    color=BLACK, lw=0.7)
        ax.text(lx + 0.20, ly + 0.06, lab, fontsize=7, va="center")
        lx += 0.20 + 0.045 * len(lab) + 0.12
    save(fig, "fig-avail.png")
    return counts


# ===========================================================================
# FIG-INCR
# ===========================================================================
def fig_incr():
    rep = json.loads((ROOT / "results/reports/incremental_value.json")
                     .read_text(encoding="utf-8"))
    ms = json.loads((ROOT / "results/reports/multiseed_incremental.json")
                    .read_text(encoding="utf-8"))
    base = rep["base_set"]
    names = [n for n in rep["comparisons"]]          # 3 augmented sets
    pretty = {"base + resolution": "Base + resolution",
              "base + relay": "Base + relay",
              "base + resolution + relay": "Base + both"}
    r_base = rep["operating_points"][base]["test"]["recall"]

    fig = plt.figure(figsize=(3.5, 2.05))
    ax = fig.add_axes([0.25, 0.22, 0.50, 0.66])
    ys = list(range(len(names)))[::-1]
    for y, n in zip(ys, names):
        d = rep["comparisons"][n]["delta"]["recall"]
        pts = ms["per_set"][n]["delta_points"]
        ax.scatter(pts, [y - 0.10 - 0.075 * k for k in range(len(pts))],
                   s=9, marker="o",
                   facecolors="white", edgecolors=MID, linewidths=0.6,
                   zorder=2)
        ax.errorbar([d["point"]], [y + 0.08],
                    xerr=[[d["point"] - d["ci_low"]],
                          [d["ci_high"] - d["point"]]],
                    fmt="s", ms=3.2, color=BLACK, ecolor=BLACK, elinewidth=0.9,
                    capsize=2.2, capthick=0.8, zorder=3)
        r = rep["operating_points"][n]["test"]["recall"]
        ax.text(1.03, y, f"{r:.3f}", transform=ax.get_yaxis_transform(),
                ha="left", va="center", fontsize=7)
    ax.text(1.03, len(names) - 0.40, f"Recall,\nseed 42\n(base {r_base:.3f})",
            transform=ax.get_yaxis_transform(), ha="left", va="bottom",
            fontsize=7, linespacing=1.0)
    ax.axvline(0.0, color=ACCENT, lw=0.8, ls=(0, (3, 2)), zorder=1)
    ax.set_yticks(ys)
    ax.set_yticklabels([pretty.get(n, n) for n in names], fontsize=7)
    ax.set_ylim(-0.55, len(names) - 0.45)
    ax.set_xlim(-0.0105, 0.0105)
    ax.set_xticks([-0.01, -0.005, 0.0, 0.005, 0.01])
    ax.set_xticklabels(["-0.010", "-0.005", "0", "0.005", "0.010"])
    ax.tick_params(axis="both", labelsize=7, width=0.6, length=2.5)
    ax.set_xlabel(r"$\Delta$ recall vs. base at 1% FPR", fontsize=7.5)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    # legend (below plot)
    h1 = ax.errorbar([], [], xerr=[], fmt="s", ms=3.2, color=BLACK,
                     elinewidth=0.9, capsize=2.2)
    h2 = ax.scatter([], [], s=9, facecolors="white", edgecolors=MID,
                    linewidths=0.6)
    fig.legend([h1, h2], ["seed 42: point and 95% device-level CI",
                          "split seeds 42, 7, 123, 2024, 99 (points, top to bottom)"],
               loc="lower left", bbox_to_anchor=(0.0, -0.13), ncol=1,
               fontsize=7, frameon=False, handletextpad=0.4,
               borderaxespad=0.0)
    ax.text(0.01, 1.0, "Synthetic (Track B)", transform=ax.transAxes,
            ha="left", va="top", fontsize=7, fontstyle="italic", color=DARK)
    save(fig, "fig-incr.png")


# ===========================================================================
# FIG-ARCHC (print style): one-column block diagram in conventional IEEE drawing style
# square blocks, thin rules, dashed subsystem boundaries, standard symbols, short labels
# ===========================================================================
LW = 0.6


def blk(ax, x, y, w, h, text, fs=6.8, fc="white", bold=False):
    ax.add_patch(Rectangle((x, y), w, h, fc=fc, ec=BLACK, lw=LW, zorder=3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", zorder=4, linespacing=1.1)


def group(ax, x, y, w, h, label, fs=6.4):
    ax.add_patch(Rectangle((x, y), w, h, fc="none", ec=DARK, lw=0.5, ls=(0, (3, 1.6)), zorder=1))
    ax.text(x + 0.04, y + h - 0.035, label, ha="left", va="top", fontsize=fs,
            fontstyle="italic", color=DARK, zorder=4)


def doc(ax, x, y, w, h, text, fs=6.6, stack=0):
    """Flow-chart document symbol (wavy lower edge); stack>0 draws offset copies behind."""
    import numpy as np
    for k in range(stack, -1, -1):
        dx, dy = 0.035 * k, 0.035 * k
        xs = np.linspace(x + dx, x + dx + w, 60)
        wave = (y + dy) + 0.035 * np.sin((xs - x - dx) / w * 2 * np.pi)
        px = [x + dx, x + dx, x + dx + w, x + dx + w] + list(xs[::-1])
        py = [wave[0], y + dy + h, y + dy + h, wave[-1]] + list(wave[::-1])
        ax.fill(px, py, fc="white", ec=BLACK, lw=LW, zorder=3 + (stack - k) * 0.01)
    ax.text(x + w / 2, y + h / 2 + 0.015, text, ha="center", va="center", fontsize=fs,
            zorder=5, linespacing=1.1)


def cyl(ax, x, y, w, h, text, fs=6.6):
    """Database (cylinder) symbol: two sides, full top ellipse, front half of the bottom ellipse."""
    from matplotlib.patches import Ellipse, Arc
    e = 0.07
    ax.add_patch(Rectangle((x, y + e / 2), w, h - e, fc="white", ec="none", zorder=3))
    ax.add_patch(Ellipse((x + w / 2, y + e / 2), w, e, fc="white", ec="none", zorder=3))
    ax.plot([x, x], [y + e / 2, y + h - e / 2], color=BLACK, lw=LW, zorder=4)
    ax.plot([x + w, x + w], [y + e / 2, y + h - e / 2], color=BLACK, lw=LW, zorder=4)
    ax.add_patch(Arc((x + w / 2, y + e / 2), w, e, theta1=180, theta2=360, ec=BLACK, lw=LW, zorder=4))
    ax.add_patch(Ellipse((x + w / 2, y + h - e / 2), w, e, fc="white", ec=BLACK, lw=LW, zorder=4))
    ax.text(x + w / 2, y + (h - e) / 2 + 0.01, text, ha="center", va="center", fontsize=fs, zorder=5,
            linespacing=1.1)


def flow(ax, x0, y0, x1, y1, label=None, side="right", fs=6.2, ls="-"):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>,head_length=0.32,head_width=0.13", color=BLACK,
                                lw=LW, ls=ls, shrinkA=0, shrinkB=0), zorder=2)
    if label:
        dx = 0.04 if side == "right" else -0.04
        ax.text((x0 + x1) / 2 + dx, (y0 + y1) / 2, label, ha="left" if side == "right" else "right",
                va="center", fontsize=fs, fontstyle="italic", zorder=5)


def file_blk(ax, x, y, w, h, text, fs=6.8, c=0.07):
    """Input file: plain block with a small folded top-right corner."""
    from matplotlib.patches import Polygon
    ax.add_patch(Polygon([(x, y), (x + w, y), (x + w, y + h - c), (x + w - c, y + h), (x, y + h)],
                         closed=True, fc="white", ec=BLACK, lw=LW, zorder=3))
    ax.plot([x + w - c, x + w - c, x + w], [y + h, y + h - c, y + h - c], color=BLACK, lw=LW, zorder=4)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, zorder=5, linespacing=1.1)


def fig_arch_col():
    W, H = 3.45, 3.42
    fig, ax = canvas(W, H)
    xl, xr, bw = 0.10, 1.83, 1.52          # left/right block x, block width
    cl, cr = xl + bw / 2, xr + bw / 2      # column centres

    # inputs
    file_blk(ax, xl, 3.04, bw, 0.30, "Operational log\n(conn, flow, NetFlow, FW)")
    file_blk(ax, xr, 3.04, bw, 0.30, "IoT-23 captures\n(.pcap)")
    flow(ax, cl, 3.04, cl, 2.80, "upload")
    flow(ax, cr, 3.04, cr, 2.80, "offline replay")
    # extraction
    blk(ax, xl, 2.56, bw, 0.24, "Ingest adapter")
    blk(ax, xr, 2.56, bw, 0.24, "Zeek + bundle adapter")
    flow(ax, cl, 2.56, cl, 2.36)
    flow(ax, cr, 2.56, cr, 2.36)
    blk(ax, xl, 2.06, xr + bw - xl, 0.30, "Device-window features\n(300 s, 16 features; missing = null)")
    flow(ax, (xl + xr + bw) / 2, 2.06, (xl + xr + bw) / 2, 1.86, "observations")

    # detection engine
    group(ax, 0.03, 1.12, W - 0.06, 0.74, "")
    ax.text(W - 0.07, 1.825, "Detection engine", ha="right", va="top", fontsize=6.4,
            fontstyle="italic", color=DARK, zorder=4)
    bx = [0.13, 1.22, 2.31]
    for x, t in zip(bx, ["Rule votes\n(7 rules)", "Coverage\ngate", "Category,\nseverity"]):
        blk(ax, x, 1.20, 1.0, 0.36, t)
    flow(ax, bx[0] + 1.0, 1.38, bx[1], 1.38)
    flow(ax, bx[1] + 1.0, 1.38, bx[2], 1.38)
    blk(ax, 0.13, 1.64, 1.0, 0.17, "Rule table", fs=6.4, fc=PALE)
    flow(ax, 0.63, 1.64, 0.63, 1.56)

    # outputs
    flow(ax, cl, 1.12, cl, 0.86, "alerts")
    flow(ax, cr, 1.12, cr, 0.86, "scores")
    group(ax, 0.03, 0.03, 1.67, 0.83, "Review prototype (local)")
    group(ax, 1.75, 0.03, 1.67, 0.83, "Research harness (offline)")
    blk(ax, 0.12, 0.47, 0.72, 0.26, "Alert\nwriter")
    cyl(ax, 0.98, 0.42, 0.62, 0.34, "SQLite")
    blk(ax, 0.12, 0.10, 1.48, 0.24, "Analyst dashboard")
    flow(ax, 0.84, 0.60, 0.98, 0.60)
    flow(ax, 1.29, 0.42, 1.29, 0.34)
    blk(ax, 1.84, 0.47, 1.48, 0.26, "Threshold at 1% FPR")
    blk(ax, 1.84, 0.10, 1.48, 0.24, "Device-level bootstrap")
    flow(ax, 2.58, 0.47, 2.58, 0.34)
    save(fig, "fig-archc.png")


# ===========================================================================
# FIG-VERDICT: engine verdicts by window label on the real track
# ===========================================================================
def fig_verdict():
    ct = json.loads((ROOT / "results/reports/verdict_by_class_r3.json")
                    .read_text(encoding="utf-8"))["crosstab"]
    rows = [("traditional_c2", "C2-labelled"),
            ("traditional_botnet_activity", "Botnet activity"),
            ("benign_real", "Benign-labelled")]
    # grayscale fills only: Word renders SVG hatching as a checker pattern, and IEEE prints in grey
    segs = [("ALERT", "Alert", "#4d4d4d", None),
            ("INSUFFICIENT_TELEMETRY", "Insufficient telemetry", "white", None),
            ("BENIGN_OR_NO_ALERT", "Benign / no alert", "#bdbdbd", None)]
    fig = plt.figure(figsize=(3.45, 1.62))
    ax = fig.add_axes([0.255, 0.22, 0.715, 0.58])
    for y, (key, name) in enumerate(rows):
        n = ct["All"][key]
        left = 0.0
        for skey, _, col, hatch in segs:
            c = ct[skey][key]
            w = 100.0 * c / n
            ax.barh(y, w, left=left, height=0.62, color=col, hatch=hatch,
                    edgecolor="black", linewidth=0.5, zorder=2)
            if w >= 7:
                ax.text(left + w / 2, y, f"{c:,}", ha="center", va="center", fontsize=6.6,
                        color="white" if col == "#4d4d4d" else "black", zorder=3)
            left += w
        ax.text(-1.5, y, f"{name}\n(n = {n:,})", ha="right", va="center", fontsize=7,
                linespacing=1.0)
    ax.set_yticks([])
    ax.set_xlim(0, 100)
    ax.set_ylim(-0.5, len(rows) - 0.5)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.tick_params(axis="x", labelsize=7, width=0.6, length=2.5)
    ax.set_xlabel("Share of windows (%)", fontsize=7, labelpad=1.5)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    from matplotlib.patches import Patch
    hs = [Patch(fc=col, ec="black", lw=0.5, hatch=h) for _, _, col, h in segs]
    fig.legend(hs, [lab for _, lab, _, _ in segs], loc="upper center", ncol=3, fontsize=6.6,
               frameon=False, bbox_to_anchor=(0.6, 1.0), handlelength=1.2, handletextpad=0.35,
               columnspacing=0.9)
    save(fig, "fig-verdict.png")


# ===========================================================================
# FIG-RATIO: uplink-to-downlink ratio of the benign Amazon Echo's windows
# ===========================================================================
def fig_ratio():
    fa = json.loads((ROOT / "results/reports/relay_false_alarms_r1.json").read_text(encoding="utf-8"))
    ab = json.loads((ROOT / "results/reports/added_benign_rules_r3.json").read_text(encoding="utf-8"))
    doc_ = fa["real"]["CTU-Honeypot-Capture-5-1"]["documented"]
    echo = ab["runs"]["5-1 Amazon Echo (documented)"]
    n = echo["windows"]
    assert echo["measured"]["updownlink_ratio"][0] == n          # ratio measured in every window
    bands = doc_["relay_hits_by_ratio_band"]
    assert bands["at cap (=5.0)"] == 0
    hits = [bands["(0.7,1.0]"], bands["(1.0,2.0]"], bands["(2.0,5.0) below cap"]]
    assert sum(hits) == doc_["relay_rule_hits"] == echo["rules_fired"]["updownlink_ratio"]
    counts = [n - sum(hits)] + hits                                # the rule fires only above 0.7
    labels = ["≤ 0.7", "(0.7, 1.0]", "(1.0, 2.0]", "(2.0, 5.0)"]

    fig = plt.figure(figsize=(3.45, 1.55))
    ax = fig.add_axes([0.13, 0.25, 0.85, 0.62])
    xs = range(len(counts))
    for x, c in zip(xs, counts):
        ax.bar(x, c, width=0.62, color="white" if x == 0 else "#4d4d4d", edgecolor="black",
               linewidth=0.6, zorder=2)
        ax.text(x, c + 0.6, str(c), ha="center", va="bottom", fontsize=7)
    ax.axvline(0.5, color="black", lw=0.7, ls=(0, (3, 2)), zorder=1)
    ax.text(0.45, 15.0, "threshold 0.7", ha="center", va="center", fontsize=6.6, fontstyle="italic",
            rotation=90, bbox=dict(fc="white", ec="none", pad=0.4), zorder=3)
    # bracket over the bars where the relay rule fires
    yb = 27.5
    ax.plot([0.72, 0.72, 3.28, 3.28], [yb - 0.8, yb, yb, yb - 0.8], color="black", lw=0.6)
    ax.text(2.0, yb + 0.4, f"relay rule fires ({sum(hits)} windows)", ha="center", va="bottom",
            fontsize=6.6)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(labels, fontsize=7)
    ax.set_xlim(-0.5, len(counts) - 0.5)
    ax.set_ylim(0, 33)
    ax.set_yticks([0, 10, 20, 30])
    ax.tick_params(axis="both", labelsize=7, width=0.6, length=2.5)
    ax.set_ylabel("Windows", fontsize=7, labelpad=2)
    ax.set_xlabel("Uplink-to-downlink byte ratio", fontsize=7, labelpad=1.5)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    save(fig, "fig-ratio.png")


if __name__ == "__main__":
    if "ratio" in sys.argv[1:]:
        fig_ratio()
    which = sys.argv[1:] or ["arch", "flow", "avail", "incr", "archc", "verdict"]
    if "archc" in which:
        fig_arch_col()
    if "verdict" in which:
        fig_verdict()
    if "arch" in which:
        fig_arch()
    if "flow" in which:
        fig_flow()
    if "avail" in which:
        print(fig_avail())
    if "incr" in which:
        fig_incr()
