"""
scripts/revision_r2_analysis.py — round-2 residual analyses (review items 2, 3,
6, 7, 8 and 12 of docs/review2-peer-review/round2/DECISION-ROUND2.md).

    python -m scripts.revision_r2_analysis upload     # C1  item 6
    python -m scripts.revision_r2_analysis dns        # C3  item 2
    python -m scripts.revision_r2_analysis ctu34      # C4  item 12
    python -m scripts.revision_r2_analysis verify     # items 3 and 7
    python -m scripts.revision_r2_analysis budget     # C2  item 8 (slow)

Each sub-command writes one results/reports/*_r2.json. Old result files are
read, never written. Nothing is retuned: every rule, threshold, generator
constant and model setting is the shipped one; C2 changes only the FPR budget,
as an EXPLORATORY, POST-HOC sensitivity.

CONTAINMENT
    Reads local files, writes local files. No network access.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np                                              # noqa: E402
import pandas as pd                                             # noqa: E402

from src.config import ConfigNode, load_config                  # noqa: E402
from src.schema import columns as K                             # noqa: E402

REPORTS = ROOT / "results" / "reports"
SCEN_ROOT = (ROOT / "references" / "iot_23_datasets_full" / "opt" /
             "Malware-Project" / "BigDataset" / "IoTScenarios")
BUNDLES = ROOT / "data" / "zeek"
DOC_OBS = ROOT / "data" / "processed" / "bundles_r1" / "documented"
HONEYPOT = "CTU-Honeypot-Capture-5-1"
CTU34 = "CTU-IoT-Malware-Capture-34-1"
RATIO_CAP = 5.0


def _dump(name: str, obj: dict) -> Path:
    out = REPORTS / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(obj, indent=2, default=_jsonable), encoding="utf-8")
    print(f"-> {out.relative_to(ROOT)}")
    return out


def _jsonable(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return None if np.isnan(o) else float(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, Path):
        return str(o)
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def _ratio_bands(values) -> dict:
    v = pd.Series(values, dtype="float64")
    return {"at cap (=5.0)": int((v >= RATIO_CAP).sum()),
            "(0.7,1.0]": int(((v > 0.7) & (v <= 1.0)).sum()),
            "(1.0,2.0]": int(((v > 1.0) & (v <= 2.0)).sum()),
            "(2.0,5.0) below cap": int(((v > 2.0) & (v < RATIO_CAP)).sum())}


def _verdict_profile(result) -> dict:
    """Alerting windows, severity split, rule firings and ratio bands."""
    rules = Counter()
    relay_vals = []
    for v in result.verdicts:
        for h in v.hits:
            rules[h.feature] += 1
            if h.feature == "updownlink_ratio":
                relay_vals.append(h.value)
    s = result.summary()
    return {"n_windows": s["n_windows"], "n_alerting": s["n_alerting"],
            "by_category": {k: v for k, v in s["by_category"].items() if v},
            "by_severity": s["by_severity"],
            "rule_firing_counts": dict(rules),
            "relay_hits_by_ratio_band": _ratio_bands(relay_vals),
            "votes_ge2": int(sum(v.votes >= 2 for v in result.verdicts)),
            "votes_ge3": int(sum(v.votes >= 3 for v in result.verdicts))}


# ===========================================================================
# C1 — upload path on the benign honeypot capture (item 6)
# ===========================================================================
def cmd_upload(_args) -> int:
    from src.api import pipeline as P
    from src.detection import DetectionEngine
    from src.ingest import zeek
    from src.storage import Database, Repository, migrate

    capture = SCEN_ROOT / HONEYPOT / "bro" / "conn.log.labeled"
    cfg = load_config()
    tmp = Path(tempfile.mkdtemp(prefix="r2_upload_"))
    out = {"note": ("C1 (round-2 item 6): the benign honeypot capture passed "
                    "through the product's upload function "
                    "src.api.pipeline.run_pipeline (source op_zeek, a Zeek "
                    "conn.log; the upload path does not accept a bundle) with "
                    "a fresh local SQLite database. Rules and thresholds "
                    "unchanged. No network access."),
           "capture": str(capture.relative_to(ROOT)), "runs": {}}

    # The broad is_private set on the same file, for the historical row only.
    raw, _, _ = zeek.read_log(capture, usecols=["id.orig_h", "id.resp_h"])
    hosts = pd.unique(pd.concat([raw["id.orig_h"].astype(str),
                                 raw["id.resp_h"].astype(str)]))

    def _priv(a):
        try:
            return ipaddress.ip_address(a).is_private
        except ValueError:
            return False
    broad = sorted(h for h in hosts if _priv(h))

    runs = {
        "documented (scenario id names the IoT-23 capture)":
            dict(scenario_id=HONEYPOT, device_ips=None),
        "no scenario id (strict RFC 1918 fallback)":
            dict(scenario_id=None, device_ips=None),
        "historical: broad is_private set, passed explicitly":
            dict(scenario_id="historical-is-private", device_ips=broad),
    }
    try:
        for name, kw in runs.items():
            db = Database(tmp / f"{abs(hash(name))}.db")
            migrate(db)
            with db.transaction() as conn:
                oc = P.run_pipeline(capture, source=K.SOURCE_OP_ZEEK,
                                    repo=Repository(conn), cfg=cfg,
                                    source_file="conn.log.labeled", **kw)
            if not oc.ok:
                out["runs"][name] = {"error": oc.error}
                continue
            # Same scope, same adapter, same engine, in memory, for the rule
            # breakdown (run_pipeline returns only the summary).
            scope = P.resolve_device_scope(cfg, device_ips=kw["device_ips"],
                                           names=(kw["scenario_id"]
                                                  or P._default_scenario("conn.log.labeled"),
                                                  "conn.log.labeled"))
            obs, rep = P.ingest_observations(
                capture, source=K.SOURCE_OP_ZEEK, scenario_id="r2", cfg=cfg,
                device_ips=scope["device_ips"])
            prof = _verdict_profile(DetectionEngine(cfg=cfg).detect_frame(obs))
            assert prof["n_alerting"] == oc.summary["n_alerting"], name
            out["runs"][name] = {
                "device_scope": oc.ingest_report["device_scope"],
                "device_basis": oc.ingest_report["devices"]["basis"],
                "devices": oc.ingest_report["devices"]["devices"],
                "n_devices": oc.devices,
                "windows": oc.windows,
                "alerts_created_after_dedup": oc.alerts_created,
                "alerts_coalesced": oc.alerts_coalesced,
                **prof,
            }
            r = out["runs"][name]
            print(f"{name}: {r['n_alerting']}/{r['windows']} alerting, "
                  f"severity {r['by_severity']}, devices {r['n_devices']}, "
                  f"queued alerts {r['alerts_created_after_dedup']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    _dump("upload_device_unit_r2.json", out)
    return 0


# ===========================================================================
# C3 — DNS-side gateway diagnostic (item 2)
# ===========================================================================
def _read_zeek_tsv(path: Path, cols) -> pd.DataFrame:
    fields = None
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line:
                continue
            rows.append(line.split("\t"))
    df = pd.DataFrame(rows, columns=fields)
    return df[list(cols)]


def cmd_dns(_args) -> int:
    from scripts import run_bundles as RB
    from src.ingest import iot23_devices as DU

    cfg = load_config()
    gws = tuple(g.lower() for fam in cfg.resolution.rpc_gateways.as_dict().values()
                for g in fam)
    tlds = tuple(t.lower() for t in cfg.resolution.blockchain_tlds)
    # The wider alternative-root list one reviewer used (R2-N2); reported only
    # as a cross-check, not a configured list.
    wide = tlds + (".bazar", ".lib", ".emc", ".coin")

    def _hit_gw(q: pd.Series) -> pd.Series:
        hit = pd.Series(False, index=q.index)
        for g in gws:
            hit |= (q == g) | q.str.endswith("." + g)
        return hit

    def _hit_tld(q: pd.Series, suffixes) -> pd.Series:
        hit = pd.Series(False, index=q.index)
        for t in suffixes:
            hit |= q.str.endswith(t)
        return hit

    per, tot = {}, Counter()
    for s in [s for s in RB.discover() if s.ready]:
        d = _read_zeek_tsv(s.bundle / "dns.log", ["ts", "id.orig_h", "query"])
        q = d["query"].astype(str).str.lower().str.rstrip(".")
        dev = DU.documented_devices(s.scenario_dir).device_ips
        mine = d["id.orig_h"].isin(dev)
        ts = pd.to_datetime(pd.to_numeric(d["ts"], errors="coerce"), unit="s")
        win = ts.dt.floor("300s")
        obs = pd.read_csv(DOC_OBS / f"{s.name}.observations.csv",
                          usecols=[K.DEVICE_ID, K.WINDOW_START])
        keys = set(zip(obs[K.DEVICE_ID].astype(str),
                       pd.to_datetime(obs[K.WINDOW_START])))
        dev_keys = set(zip(d.loc[mine, "id.orig_h"], win[mine]))
        row = {
            "documented_device": dev,
            "dns_records_all_hosts": int(len(d)),
            "dns_records_device": int(mine.sum()),
            "gateway_matches_all_hosts": int(_hit_gw(q).sum()),
            "gateway_matches_device": int((_hit_gw(q) & mine).sum()),
            "configured_tld_suffix_all_hosts": int(_hit_tld(q, tlds).sum()),
            "configured_tld_suffix_device": int((_hit_tld(q, tlds) & mine).sum()),
            "wide_alt_root_suffix_all_hosts": int(_hit_tld(q, wide).sum()),
            "device_windows_with_dns_query": len(dev_keys & keys),
        }
        per[s.name] = row
        for k, v in row.items():
            if isinstance(v, int):
                tot[k] += v
    out = {"note": ("C3 (round-2 item 2): read-only count over the 12 bundle "
                    "dns.log files. Diagnostic only: dns.log is NOT matched "
                    "against the gateway list by the feature code "
                    "(src/features/applayer.py matches TLS SNI and HTTP Host); "
                    "this count does not change any feature."),
           "gateways": list(gws), "configured_tlds": list(tlds),
           "wide_suffixes": list(wide), "totals": dict(tot), "per_capture": per}
    print(json.dumps(dict(tot), indent=1))
    _dump("dns_gateway_diagnostic_r2.json", out)
    return 0


# ===========================================================================
# C4 — CTU-34-1 cross-tab and label split (item 12)
# ===========================================================================
def cmd_ctu34(_args) -> int:
    from src.detection import DetectionEngine
    from src.ingest import zeek
    from src.ingest.iot23_labels import map_flow_label

    cfg = load_config()
    obs = pd.read_csv(DOC_OBS / f"{CTU34}.observations.csv")
    from src.schema import read_observations
    obs = read_observations(str(DOC_OBS / f"{CTU34}.observations.csv"))
    res = DetectionEngine(cfg=cfg).detect_frame(obs)
    cats = pd.Series([v.category for v in res.verdicts], index=obs.index)
    relay = cats == "SUSPICIOUS_RELAY_PATTERN"
    alert = pd.Series([v.raises_alert for v in res.verdicts], index=obs.index)
    rc = obs[K.RESEARCH_CLASS].astype(str)
    ol = obs[K.ORIGINAL_LABEL].astype(str)

    c2 = rc == K.CLS_TRADITIONAL_C2
    out = {
        "note": ("C4 (round-2 item 12): CTU-IoT-Malware-Capture-34-1, bundle "
                 "path, documented device 192.168.1.195, engine at the "
                 "prototype operating point (alert at >= 1 vote)."),
        "n_windows": int(len(obs)),
        "windows_by_research_class": rc.value_counts().to_dict(),
        "c2_class_windows": int(c2.sum()),
        "c2_class_windows_no_alert": int((c2 & ~alert).sum()),
        "c2_class_windows_by_category": cats[c2].value_counts().to_dict(),
        "relay_pattern_windows": int(relay.sum()),
        "relay_by_research_class": rc[relay].value_counts().to_dict(),
        "relay_by_stored_original_label": ol[relay].value_counts().to_dict(),
        "research_class_x_original_label": {
            f"{a} | {b}": int(n) for (a, b), n in
            obs.groupby([rc, ol]).size().items()},
    }

    # Which windows disagree, and what flows they hold.
    odd = obs[(rc == K.CLS_TRADITIONAL_C2)
              & (ol != "Malicious|C&C")][[K.DEVICE_ID, K.WINDOW_START]]
    lab = SCEN_ROOT / CTU34 / "bro" / "conn.log.labeled"
    raw, _, _ = zeek.read_log(lab)
    raw = zeek.split_combined_fields(raw)
    dev = "192.168.1.195"
    raw = raw[(raw["id.orig_h"].astype(str) == dev)
              | (raw["id.resp_h"].astype(str) == dev)].copy()
    ts = pd.to_datetime(pd.to_numeric(raw["ts"], errors="coerce"), unit="s")
    raw["_win"] = ts.dt.floor("300s")
    raw["_ts"] = ts
    detail_col = "detailed-label" if "detailed-label" in raw.columns else "detailed_label"
    mixed = []
    for _, r in odd.iterrows():
        w = pd.Timestamp(r[K.WINDOW_START])
        sub = raw[raw["_win"] == w].sort_values("_ts", kind="mergesort")
        labels = (sub["label"].astype(str).str.strip() + "|"
                  + sub[detail_col].astype(str).str.strip())
        mal = [x for x in labels if x.lower().startswith("malicious")]
        mixed.append({
            "window_start": str(w), "flows": int(len(sub)),
            "flow_labels": labels.value_counts().to_dict(),
            "flow_classes": Counter(map_flow_label(a, b) for a, b in
                                    zip(sub["label"], sub[detail_col])),
            "first_malicious_flow_label": mal[0] if mal else None,
            "in_relay_pattern": bool(relay[(obs[K.WINDOW_START].astype(str)
                                            == str(r[K.WINDOW_START]))].any()),
        })
    out["c2_class_windows_with_other_stored_label"] = mixed
    out["explanation"] = (
        "research_class uses any-semantics with priority C2 > botnet activity "
        "(src/ingest/iot23_labels.py CLASS_PRIORITY); the stored original_label "
        "of a malicious window is the label of its first malicious flow in file "
        "order (src/ingest/iot23.py resolve_window_labels). A window holding both "
        "port-scan and C&C flows, with a port-scan flow first, is C2-class but "
        "stores the port-scan label.")
    print(json.dumps({k: v for k, v in out.items() if k != "note"}, indent=1,
                     default=_jsonable))
    _dump("ctu34_crosstab_r2.json", out)
    return 0


# ===========================================================================
# Items 3 and 7 — verification of numbers the text will print
# ===========================================================================
def cmd_verify(_args) -> int:
    bundles = json.loads((REPORTS / "real_track_bundles_r1.json")
                         .read_text(encoding="utf-8"))
    tls = {}
    for cap, units in bundles["captures"].items():
        dg = units["documented"]["app_layer"].get("diagnostics", {})
        tls[cap] = {"ssl_records_in_device_windows":
                    dg.get("ssl_records_in_device_windows"),
                    "windows_with_ssl_record": dg.get("windows_with_ssl_record"),
                    "windows_with_session": dg.get("windows_with_session")}
    infected = {c: v for c, v in tls.items() if c != HONEYPOT}
    tls_win_infected = sum(v["windows_with_ssl_record"] or 0 for v in infected.values())
    tls_rec_infected = sum(v["ssl_records_in_device_windows"] or 0 for v in infected.values())
    sess_infected = sum(v["windows_with_session"] or 0 for v in infected.values())

    relay = json.loads((REPORTS / "relay_false_alarms_r1.json")
                       .read_text(encoding="utf-8"))["real"]
    echo = relay[HONEYPOT]["documented"]
    c34 = relay[CTU34]["documented"]
    out = {
        "note": "Round-2 items 3 and 7: verification read from the R1 reports.",
        "tls_by_capture_documented": tls,
        "tls_windows_infected_devices": tls_win_infected,
        "tls_records_infected_devices": tls_rec_infected,
        "tls_windows_echo": tls[HONEYPOT]["windows_with_ssl_record"],
        "tls_records_echo": tls[HONEYPOT]["ssl_records_in_device_windows"],
        "named_session_windows_infected_devices": sess_infected,
        "named_session_windows_echo": tls[HONEYPOT]["windows_with_session"],
        "echo_relay_hits": echo.get("relay_rule_hits"),
        "echo_relay_bands": echo.get("relay_hits_by_ratio_band"),
        "ctu34_relay_hits": c34.get("relay_rule_hits"),
        "ctu34_relay_bands": c34.get("relay_hits_by_ratio_band"),
    }
    print(json.dumps(out, indent=1))
    _dump("verify_items_r2.json", out)
    return 0


# ===========================================================================
# C2 — exploratory lower FPR budget (item 8)
# ===========================================================================
def cmd_budget(args) -> int:
    from src import config as C
    from src.evaluate import experiment as E
    from src.schema.validate import read_observations

    base = load_config()
    data = base.as_dict()
    data["evaluation"]["target_fpr"] = float(args.fpr)
    cfg = ConfigNode(data)
    df = read_observations(str(C.TRACK_B_MOCK_CSV))
    seeds = list(base.seeds.split)
    out = {"note": ("C2 (round-2 item 8). EXPLORATORY and POST-HOC: added "
                    "after the 1% results were seen, on the same test "
                    "partitions. Same data, split seeds, feature sets, random "
                    "forest and calibration procedure as the incremental "
                    "experiment; only the validation FPR budget differs. Not "
                    "a headline; no budget was selected by its result."),
           "fpr_budget": float(args.fpr), "seeds": seeds, "per_seed": {}}
    for seed in seeds:
        r = E.run_incremental(df, cfg=cfg, seed=seed)
        ops = r["operating_points"]
        row = {"base_set": r["base_set"], "label_noise": r.get("label_noise"),
               "sets": {}, "deltas": {}}
        for name, op in ops.items():
            row["sets"][name] = {
                "threshold": op["threshold"],
                "val_k_benign_allowed": None,
                "test_recall_recorded": op["test"]["recall"],
                "test_tp_recorded": op["test"]["tp"],
                "test_fpr_recorded": op["test"]["fpr"],
                "test_fp_recorded": op["test"]["fp"],
                "test_recall_true": op["test_true_label"]["recall"],
                "test_tp_true": op["test_true_label"]["tp"],
                "test_fpr_true": op["test_true_label"]["fpr"],
            }
        for name, c in r["comparisons"].items():
            d = c["delta"]["recall"]
            dt = c["delta_true_label"]["recall"]
            row["deltas"][name] = {
                "recorded": {k: d[k] for k in ("point", "ci_low", "ci_high")},
                "true": {k: dt[k] for k in ("point", "ci_low", "ci_high")}}
        out["per_seed"][str(seed)] = row
        print(f"seed {seed}: " + ", ".join(
            f"{n.split(' ')[0]+(' '+n.split(' ')[2] if len(n.split(' '))>2 else '')}"
            f" {v['test_tp_true']}/{v['test_tp_recorded']}"
            for n, v in row["sets"].items()), flush=True)
    _dump(f"lower_budget_{str(args.fpr).replace('.', 'p')}_r2.json", out)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("upload")
    sub.add_parser("dns")
    sub.add_parser("ctu34")
    sub.add_parser("verify")
    b = sub.add_parser("budget")
    b.add_argument("--fpr", type=float, default=0.001)
    args = ap.parse_args(argv)
    return {"upload": cmd_upload, "dns": cmd_dns, "ctu34": cmd_ctu34,
            "verify": cmd_verify, "budget": cmd_budget}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
