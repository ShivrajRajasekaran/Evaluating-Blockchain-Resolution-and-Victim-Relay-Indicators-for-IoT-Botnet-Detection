"""
scripts/revision_r1_analysis.py — the numbers for revision R1 (review roadmap
items P0-1, P0-2, P0-3, P0-5, P1-6/7), computed from files already produced.

    python -m scripts.revision_r1_analysis

Inputs (all local, all produced by code in this repository):
    results/reports/incremental_value_r1.json      scripts/run_pipeline.py --suffix _r1
    results/reports/multiseed_incremental_r1.json  "
    results/reports/model_comparison_r1.json       "
    results/reports/drop_one.json, drop_one_r1.json
    results/reports/real_track_bundles_r1.json     scripts/revision_r1_bundles.py
    data/processed/bundles/*.observations.csv      the PRE-R1 run (read only)
    data/processed/bundles_r1/<unit>/*.csv         the R1 re-run
    data/processed/track_b_mock_observations.csv   Track B (synthetic)

Outputs (new files only; nothing pre-existing is overwritten):
    results/reports/label_noise_r1.json
    results/reports/real_track_r1.json
    results/reports/relay_false_alarms_r1.json
    results/reports/consistency_checks_r1.json
    diagrams/ieee/values_revision.json

CONTAINMENT
    Reads and writes local files. No network access.
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np                                              # noqa: E402
import pandas as pd                                             # noqa: E402

from src.config import load_config                              # noqa: E402
from src.detection import categories as CAT                     # noqa: E402
from src.detection.engine import DetectionEngine                # noqa: E402
from src.evaluate import experiment as E                        # noqa: E402
from src.evaluate import splits as S                            # noqa: E402
from src.ingest import iot23_devices as DU                      # noqa: E402
from src.schema import columns as K                             # noqa: E402
from src.schema.validate import trainable                       # noqa: E402

REP = ROOT / "results" / "reports"
OLD_OBS = ROOT / "data" / "processed" / "bundles"
NEW_OBS = ROOT / "data" / "processed" / "bundles_r1"
SCEN = (ROOT / "references" / "iot_23_datasets_full" / "opt" /
        "Malware-Project" / "BigDataset" / "IoTScenarios")
HONEYPOT = "CTU-Honeypot-Capture-5-1"
CTU34 = "CTU-IoT-Malware-Capture-34-1"
SEEDS = [42, 7, 123, 2024, 99]
SETS = ["base + resolution", "base + relay", "base + resolution + relay"]
BASE = "base (infection+payload)"
RES_RELAY_FEATS = (K.FEATURE_GROUPS["resolution"] + K.FEATURE_GROUPS["relay"])

VALUES: dict = {}


def put(key, value, meaning, source):
    VALUES[key] = {"value": value, "meaning": meaning, "source": source}


def load(name):
    return json.loads((REP / name).read_text(encoding="utf-8"))


def dump(obj, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)

    def default(o):
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating,)):
            return None if np.isnan(o) else float(o)
        if isinstance(o, np.ndarray):
            return o.tolist()
        if isinstance(o, (np.bool_,)):
            return bool(o)
        return str(o)
    path.write_text(json.dumps(obj, indent=2, default=default), encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


# ===========================================================================
# P0-1  label-noise ceiling and true-label endpoint
# ===========================================================================
def item1() -> dict:
    inc = load("incremental_value_r1.json")
    ms = load("multiseed_incremental_r1.json")
    old_inc = load("incremental_value.json")
    old_ms = load("multiseed_incremental.json")
    drop_old = load("drop_one.json")
    drop_new = load("drop_one_r1.json")
    src_ms = "results/reports/multiseed_incremental_r1.json (experiment.run_incremental_multiseed)"

    # reproduction check: recorded-label results must equal the pre-R1 run
    repro = {}
    for n in [BASE] + SETS:
        a = old_inc["operating_points"][n]
        b = inc["operating_points"][n]
        repro[n] = (a["threshold"] == b["threshold"]
                    and a["test"] == b["test"])
    for n in SETS:
        repro[f"delta {n}"] = (old_inc["comparisons"][n]["delta"]
                               == inc["comparisons"][n]["delta"])
        repro[f"multiseed {n}"] = (old_ms["per_set"][n] == ms["per_set"][n])

    per_seed = {}
    tl = ms["true_label"]
    for s in SEEDS:
        b = tl["by_seed"][str(s)]
        ln = b["label_noise"]
        per_seed[s] = {
            "n_labelled_test_positives": ln["n_labelled_positive"],
            "labelled_positives_generated_benign":
                ln["n_labelled_positive_generated_benign"],
            "labelled_negatives_generated_malicious":
                ln["n_labelled_negative_generated_malicious"],
            "n_true_malicious_test_windows": ln["n_true_positive_class"],
            "ceiling_recall_noisy_label": ln["ceiling_recall"],
            "ceiling_tp_windows": ln["ceiling_tp_windows"],
            "base_recall_noisy_label":
                b["operating_points_noisy_label"][BASE]["recall"],
            "base_tp_noisy_label": ln["base_tp_noisy_label"],
            "base_tp_true_label": ln["base_tp_true_label"],
            "headroom_windows_noisy_label": ln["headroom_windows_noisy_label"],
            "headroom_windows_true_label": ln["headroom_windows_true_label"],
            "tp_by_set": ln["tp_by_set"],
            "true_label_operating_points": b["operating_points_true_label"],
            "noisy_label_operating_points": b["operating_points_noisy_label"],
            "delta_recall_true_label": {
                n: {k: b["delta_recall_true_label"][n][k] for k in
                    ("point", "ci_low", "ci_high", "includes_zero",
                     "n_effective", "n_groups")}
                for n in SETS},
        }
        put(f"p01_seed{s}_ceiling_recall", ln["ceiling_recall"],
            f"seed {s}: label-noise recall ceiling = 1 - generated-benign share "
            "of labelled test positives", src_ms + " true_label.by_seed")
        put(f"p01_seed{s}_labelled_pos", ln["n_labelled_positive"],
            f"seed {s}: test windows labelled malicious", src_ms)
        put(f"p01_seed{s}_labelled_pos_generated_benign",
            ln["n_labelled_positive_generated_benign"],
            f"seed {s}: of those, generated benign (label noise)", src_ms)
        put(f"p01_seed{s}_labelled_neg_generated_malicious",
            ln["n_labelled_negative_generated_malicious"],
            f"seed {s}: test windows labelled benign but generated malicious",
            src_ms)
        put(f"p01_seed{s}_headroom_windows_noisy",
            ln["headroom_windows_noisy_label"],
            f"seed {s}: ceiling TP minus base TP, recorded label "
            "(negative = base exceeds the ceiling by flagging noise windows)",
            src_ms)
        put(f"p01_seed{s}_headroom_windows_true",
            ln["headroom_windows_true_label"],
            f"seed {s}: true-malicious test windows the base set misses",
            src_ms)
        put(f"p01_seed{s}_base_tp_noisy_vs_true",
            [ln["base_tp_noisy_label"], ln["base_tp_true_label"]],
            f"seed {s}: base-set TP against [recorded, true] label", src_ms)
        put(f"p01_seed{s}_tp_by_set", ln["tp_by_set"],
            f"seed {s}: TP per feature set, recorded and true label", src_ms)
        for n in [BASE] + SETS:
            t = b["operating_points_true_label"][n]
            put(f"p01_seed{s}_true_{_short(n)}",
                {k: t[k] for k in ("recall", "fpr", "precision", "tp", "fp")},
                f"seed {s}, {n}: metrics vs TRUE class at the same "
                "validation-calibrated threshold", src_ms)
        for n in SETS:
            d = b["delta_recall_true_label"][n]
            put(f"p01_seed{s}_delta_true_{_short(n)}",
                [d["point"], d["ci_low"], d["ci_high"]],
                f"seed {s}, {n} minus base: recall vs TRUE class, point and "
                "95% paired device bootstrap (B=1000)", src_ms)

    for n in SETS:
        a = tl["per_set"][n]
        put(f"p01_true_delta_points_{_short(n)}", a["delta_points"],
            f"{n}: true-label recall delta per seed 42,7,123,2024,99", src_ms)
        put(f"p01_true_seeds_distinguishable_{_short(n)}",
            a["seeds_distinguishable"],
            f"{n}: seeds whose true-label recall-delta CI lies above 0", src_ms)

    di_old = drop_old["drops"]["infection"]["delta_recall_full_minus_reduced"]
    di_new = drop_new["drops"]["infection"]["delta_recall_full_minus_reduced"]
    put("p01_dropone_infection", [di_old["point"], di_old["ci_low"],
                                  di_old["ci_high"]],
        "negative control: full minus (full without infection group) recall, "
        "seed 42, 95% device CI (includes 0)",
        "results/reports/drop_one.json drops.infection")
    put("p01_reproduced_recorded_label_results", all(repro.values()),
        "R1 re-run reproduces every pre-R1 recorded-label threshold, test "
        "metric, delta and multiseed point exactly",
        "incremental_value(_r1).json, multiseed_incremental(_r1).json")

    out = {
        "note": "Track B (SYNTHETIC). Thresholds are calibrated on recorded "
                "validation labels exactly as before; the true-label endpoint "
                "re-scores the same models at the same thresholds against "
                "original_label.",
        "reproduced_recorded_label_results": repro,
        "per_seed": per_seed,
        "true_label_per_set": tl["per_set"],
        "verdict_true_label_seed42": inc.get("verdict_true_label"),
        "drop_one_negative_control": {
            "infection_old": di_old, "infection_r1": di_new,
            "all_groups_old": {g: drop_old["drops"][g]
                               ["delta_recall_full_minus_reduced"]
                               for g in drop_old["drops"]},
        },
    }
    dump(out, REP / "label_noise_r1.json")
    return out


def _short(n: str) -> str:
    return {"base (infection+payload)": "base", "base + resolution": "res",
            "base + relay": "relay", "base + resolution + relay": "both"}[n]


# ===========================================================================
# P0-2 / P0-3  real-track denominators and device unit
# ===========================================================================
def _read_dir(d: Path) -> dict[str, pd.DataFrame]:
    out = {}
    for f in sorted(glob.glob(str(d / "*.observations.csv"))):
        name = Path(f).name.replace(".observations.csv", "")
        out[name] = pd.read_csv(f, low_memory=False)
    return out


def _totals(frames: dict[str, pd.DataFrame]) -> dict:
    df = pd.concat(frames.values(), ignore_index=True)
    feats = {}
    for f in K.FEATURE_COLS:
        s = pd.to_numeric(df[f], errors="coerce")
        feats[f] = {"measured": int(s.notna().sum()),
                    "nonzero": int(((s != 0) & s.notna()).sum())}
    u = pd.to_numeric(df["updownlink_ratio"], errors="coerce")
    return {
        "n_captures": len(frames),
        "n_windows": int(len(df)),
        "n_devices_distinct_id": int(df[K.DEVICE_ID].nunique()),
        "n_capture_device_pairs": int(df.groupby([K.SCENARIO_ID,
                                                  K.DEVICE_ID]).ngroups),
        "class_counts": {k: int(v) for k, v in
                         df[K.RESEARCH_CLASS].value_counts().items()},
        "feature_counts": feats,
        "updownlink_at_cap": int((u >= 5.0).sum()),
        "updownlink_measured": int(u.notna().sum()),
    }


def _per_capture(frames, bundle_rep, unit) -> list[dict]:
    rows = []
    for cap, df in frames.items():
        doc = DU.documented_devices(SCEN / cap)
        fam = doc.family or (f"benign ({doc.device_model})"
                             if "Honeypot" in cap else None)
        info = (bundle_rep or {}).get(cap, {}).get(unit, {}) if unit else {}
        diag = (info.get("app_layer") or {}).get("diagnostics", {})
        feats = {}
        for f in RES_RELAY_FEATS:
            s = pd.to_numeric(df[f], errors="coerce")
            feats[f] = {"measured": int(s.notna().sum()),
                        "nonzero": int(((s != 0) & s.notna()).sum())}
        rows.append({
            "capture": cap,
            "family_or_benign": fam,
            "documented_device_ips": doc.device_ips,
            "device_rule": info.get("devices_basis",
                                    "private address range (pre-R1 run)"),
            "devices": int(df[K.DEVICE_ID].nunique()),
            "windows": int(len(df)),
            "class_counts": {k: int(v) for k, v in
                             df[K.RESEARCH_CLASS].value_counts().items()},
            "measured_nonzero": feats,
            "logs_present": (info.get("app_layer") or {}).get("logs_present"),
            "denominators": {k: diag.get(k) for k in (
                "windows_with_tls_or_http_record", "windows_with_session",
                "windows_with_gateway_contact", "windows_with_http_request",
                "ssdp_windows", "windows_with_dns_record",
                "windows_with_ssl_record", "windows_with_upnp_marker")},
            "records_per_log": {k: diag.get(k) for k in (
                "dns_records", "http_records", "ssl_records",
                "dns_records_in_device_windows",
                "http_records_in_device_windows",
                "ssl_records_in_device_windows")},
            "gateway_matches": diag.get("gateway_matches"),
            "keyed_get_requests": diag.get("keyed_get_requests"),
            "upnp_soap_requests": diag.get("upnp_soap_requests"),
        })
    return rows


def _sum_denoms(rows) -> dict:
    keys = rows[0]["denominators"].keys()
    out = {}
    for k in keys:
        vals = [r["denominators"][k] for r in rows]
        out[k] = int(sum(v for v in vals if v is not None))
    for k in rows[0]["records_per_log"].keys():
        vals = [r["records_per_log"][k] for r in rows]
        out[k] = int(sum(v for v in vals if v is not None))
    return out


def item23() -> dict:
    bundle_rep = load("real_track_bundles_r1.json")["captures"]
    old = _read_dir(OLD_OBS)
    units = {u: _read_dir(NEW_OBS / u) for u in DU.DEVICE_UNITS
             if (NEW_OBS / u).is_dir()}
    out = {"note": "IoT-23 Zeek bundles (real). 'pre_r1' = the shipped "
                   "data/processed/bundles CSVs (old device rule, 0/0 stored as "
                   "0). 'auto' = old device rule with the R1 NaN fixes. "
                   "'documented' = README device address (corrected unit). "
                   "'local' = strict RFC 1918 hosts (sensitivity).",
           "totals": {"pre_r1": _totals(old)},
           "per_capture": {"pre_r1": _per_capture(old, None, None)},
           "denominator_totals": {}}
    for u, fr in units.items():
        out["totals"][u] = _totals(fr)
        out["per_capture"][u] = _per_capture(fr, bundle_rep, u)
        out["denominator_totals"][u] = _sum_denoms(out["per_capture"][u])

    # Table VIII-style rows
    rows = []
    den_key = {
        "ens_query_rate": "windows_with_session",
        "rpc_endpoint_ratio": "windows_with_session",
        "resolution_entropy": "windows_with_dns_record",
        "serverlist_pull": "windows_with_gateway_contact",
        "upnp_addportmapping": "windows_with_http_request",
    }
    for f in RES_RELAY_FEATS:
        r = {"feature": f}
        for u in ["pre_r1"] + list(units):
            fc = out["totals"][u]["feature_counts"][f]
            r[f"{u}_measured"] = fc["measured"]
            r[f"{u}_nonzero"] = fc["nonzero"]
            if u != "pre_r1" and f in den_key:
                r[f"{u}_informative_denominator"] = (
                    out["denominator_totals"][u][den_key[f]])
        r["informative_denominator_definition"] = {
            "ens_query_rate": "windows with >=1 named TLS/HTTP session",
            "rpc_endpoint_ratio": "windows with >=1 named TLS/HTTP session "
                                  "(= measured after the R1 fix)",
            "resolution_entropy": "windows with >=1 dns.log query",
            "serverlist_pull": "windows with >=1 gateway contact (the rule "
                               "requires one)",
            "upnp_addportmapping": "windows with >=1 http.log request "
                                   "(SSDP windows reported separately)",
        }.get(f, "flow table (conn.log)")
        rows.append(r)
    out["table_viii_rows"] = rows
    dump(out, REP / "real_track_r1.json")

    src = "results/reports/real_track_r1.json"
    for u in ["pre_r1"] + list(units):
        t = out["totals"][u]
        put(f"p03_{u}_windows", t["n_windows"], f"real-track windows ({u})", src)
        put(f"p03_{u}_devices", t["n_devices_distinct_id"],
            f"distinct device ids ({u})", src)
        put(f"p03_{u}_capture_device_pairs", t["n_capture_device_pairs"],
            f"distinct (capture, device) pairs ({u})", src)
        put(f"p03_{u}_class_counts", t["class_counts"],
            f"windows per research class ({u})", src)
        for f in RES_RELAY_FEATS:
            fc = t["feature_counts"][f]
            put(f"p02_{u}_{f}", [fc["measured"], fc["nonzero"]],
                f"{f}: [windows measured, non-zero] ({u})", src)
        put(f"p03_{u}_updownlink_at_cap",
            [t["updownlink_at_cap"], t["updownlink_measured"]],
            f"uplink-to-downlink ratio windows at the 5.0 cap, of measured ({u})",
            src)
    for u in units:
        d = out["denominator_totals"][u]
        for k, v in d.items():
            put(f"p02_{u}_denominator_{k}", v,
                f"sum over captures of {k} ({u})", src + " denominator_totals")
    return out


# ===========================================================================
# P0-5  relay false alarms, rule firing, operating points
# ===========================================================================
BANDS = [(0.7, 1.0, "(0.7,1.0]"), (1.0, 2.0, "(1.0,2.0]"),
         (2.0, 5.0, "(2.0,5.0) below cap")]


def _engine_profile(df: pd.DataFrame, engine: DetectionEngine) -> dict:
    r = engine.detect_frame(df)
    s = r.summary()
    votes = np.array([v.votes for v in r.verdicts])
    n = len(votes)
    rules = {}
    for v in r.verdicts:
        for h in v.hits:
            rules[h.feature] = rules.get(h.feature, 0) + 1
    relay_vals = [h.value for v in r.verdicts for h in v.hits
                  if h.feature == "updownlink_ratio"]
    at_cap = sum(1 for v in r.verdicts for h in v.hits
                 if h.feature == "updownlink_ratio" and h.at_cap)
    bands = {"at cap (=5.0)": at_cap}
    for lo, hi, name in BANDS:
        bands[name] = int(sum(1 for x in relay_vals
                              if lo < x <= hi and not (x >= 5.0)))
    return {
        "n_windows": n,
        "n_alerting": s["n_alerting"],
        "by_category": {k: v for k, v in s["by_category"].items() if v},
        "by_severity": s["by_severity"],
        "rule_firing_counts": rules,
        "votes_ge1": int((votes >= 1).sum()),
        "votes_ge2": int((votes >= 2).sum()),
        "votes_ge3": int((votes >= 3).sum()),
        "share_votes_ge1": round(float((votes >= 1).mean()), 6) if n else None,
        "share_votes_ge2": round(float((votes >= 2).mean()), 6) if n else None,
        "share_votes_ge3": round(float((votes >= 3).mean()), 6) if n else None,
        "relay_rule_hits": len(relay_vals),
        "relay_hits_by_ratio_band": bands,
        "_verdicts": r.verdicts,
    }


def item4() -> dict:
    engine = DetectionEngine()
    out = {"note": "Rule engine (src/detection/engine.py) at its deployed "
                   "operating point: alert at >=1 vote (LOW), MEDIUM at >=2 "
                   "votes, HIGH at >=3 votes in >=2 groups.",
           "real": {}}
    src = "results/reports/relay_false_alarms_r1.json"
    for cap in (HONEYPOT, CTU34):
        out["real"][cap] = {}
        for unit, path in [("pre_r1", OLD_OBS / f"{cap}.observations.csv")] + [
                (u, NEW_OBS / u / f"{cap}.observations.csv")
                for u in DU.DEVICE_UNITS]:
            if not path.exists():
                continue
            df = pd.read_csv(path, low_memory=False)
            prof = _engine_profile(df, engine)
            verdicts = prof.pop("_verdicts")
            if cap == CTU34:
                cats = pd.Series([v.category for v in verdicts])
                relay = (cats == CAT.CAT_SUSPICIOUS_RELAY).to_numpy()
                relay_hit = np.array([any(h.feature == "updownlink_ratio"
                                          for h in v.hits) for v in verdicts])
                prof["relay_pattern_vs_label"] = {
                    "relay_pattern_windows_by_research_class": {
                        k: int(v) for k, v in
                        df.loc[relay, K.RESEARCH_CLASS].value_counts().items()},
                    "relay_pattern_windows_by_original_label": {
                        k: int(v) for k, v in
                        df.loc[relay, K.ORIGINAL_LABEL].value_counts()
                        .head(10).items()},
                    "relay_rule_hit_windows_by_research_class": {
                        k: int(v) for k, v in
                        df.loc[relay_hit, K.RESEARCH_CLASS].value_counts()
                        .items()},
                    "all_windows_by_research_class": {
                        k: int(v) for k, v in
                        df[K.RESEARCH_CLASS].value_counts().items()},
                    "category_by_research_class": {
                        f"{c} | {rc}": int(n) for (c, rc), n in
                        pd.crosstab(cats, df[K.RESEARCH_CLASS]).stack()
                        .items() if n},
                }
            out["real"][cap][unit] = prof
            tag = "hp" if cap == HONEYPOT else "ctu34"
            put(f"p05_{tag}_{unit}_alerting", [prof["n_alerting"],
                                              prof["n_windows"]],
                f"{cap} ({unit}): [alerting windows, windows]", src)
            put(f"p05_{tag}_{unit}_relay_bands", prof["relay_hits_by_ratio_band"],
                f"{cap} ({unit}): relay-rule hits by uplink/downlink ratio band",
                src)
            put(f"p05_{tag}_{unit}_rule_firing", prof["rule_firing_counts"],
                f"{cap} ({unit}): windows on which each rule fired", src)
            put(f"p05_{tag}_{unit}_votes_ge123",
                [prof["votes_ge1"], prof["votes_ge2"], prof["votes_ge3"]],
                f"{cap} ({unit}): windows with >=1, >=2, >=3 votes", src)
            put(f"p05_{tag}_{unit}_categories", prof["by_category"],
                f"{cap} ({unit}): verdict categories", src)
            if cap == CTU34:
                put(f"p05_ctu34_{unit}_relay_vs_label",
                    prof["relay_pattern_vs_label"]
                    ["relay_pattern_windows_by_research_class"],
                    f"{cap} ({unit}): SUSPICIOUS_RELAY_PATTERN windows by "
                    "dataset research class", src)

    # synthetic test set, seed 42, deployed operating point
    cfg = load_config()
    df = pd.read_csv(ROOT / "data" / "processed" /
                     "track_b_mock_observations.csv", low_memory=False)
    work = trainable(df)
    sp = S.make_split(work, strategy=cfg.evaluation.split_strategy, seed=42,
                      test_size=cfg.evaluation.test_size,
                      val_size=cfg.evaluation.val_size,
                      min_windows_per_device=cfg.evaluation.min_windows_per_device)
    te = sp.frame.iloc[sp.test_idx].reset_index(drop=True)
    prof = _engine_profile(te, engine)
    verdicts = prof.pop("_verdicts")
    votes = np.array([v.votes for v in verdicts])
    alert = np.array([v.raises_alert for v in verdicts])
    sev = np.array([v.severity for v in verdicts])
    y = te[K.LABEL_BINARY].to_numpy()
    yt = E.true_binary(te)
    syn = {"profile_all_test": prof}
    for lab, arr in (("recorded_label", y), ("true_label", yt)):
        for cls_name, val in (("benign", 0), ("malicious", 1)):
            m = arr == val
            syn[f"{lab}_{cls_name}"] = {
                "n": int(m.sum()),
                "alerting_ge1_vote": int(alert[m].sum()),
                "alert_rate": round(float(alert[m].mean()), 6),
                "votes_ge2": int((votes[m] >= 2).sum()),
                "rate_votes_ge2": round(float((votes[m] >= 2).mean()), 6),
                "medium_or_higher": int(np.isin(sev[m], ["MEDIUM", "HIGH"])
                                        [alert[m]].sum()),
                "rate_medium_or_higher": round(float(
                    (np.isin(sev[m], ["MEDIUM", "HIGH"]) & alert[m]).mean()), 6),
                "votes_ge5": int((votes[m] >= 5).sum()),
            }
    out["synthetic_test_seed42"] = syn
    for lab in ("recorded_label", "true_label"):
        b = syn[f"{lab}_benign"]
        put(f"p05_syn_seed42_benign_alert_{lab}",
            [b["alerting_ge1_vote"], b["n"], b["alert_rate"]],
            f"synthetic test seed 42, benign windows ({lab}): [alerting at >=1 "
            "vote, n, rate]", src + " synthetic_test_seed42")
        put(f"p05_syn_seed42_benign_medium_{lab}",
            [b["medium_or_higher"], b["n"], b["rate_medium_or_higher"]],
            f"synthetic test seed 42, benign windows ({lab}): [MEDIUM or "
            "higher, n, rate]", src + " synthetic_test_seed42")
        m = syn[f"{lab}_malicious"]
        put(f"p05_syn_seed42_malicious_alert_{lab}",
            [m["alerting_ge1_vote"], m["n"], m["alert_rate"]],
            f"synthetic test seed 42, malicious windows ({lab}): [alerting at "
            ">=1 vote, n, rate]", src + " synthetic_test_seed42")
    dump(out, REP / "relay_false_alarms_r1.json")
    return out


# ===========================================================================
# P1-6 / P1-7  consistency checks
# ===========================================================================
def item6(real: dict) -> dict:
    mc = load("model_comparison_r1.json")
    mc_old = load("model_comparison.json")
    inc = load("incremental_value_r1.json")
    out = {
        "proxy_features_zeek_bundle": K.proxy_features(K.SOURCE_ZEEK_BUNDLE),
        "proxy_features_conn_log": K.proxy_features(K.SOURCE_IOT23),
        "unavailable_features_zeek_bundle":
            K.unavailable_features(K.SOURCE_ZEEK_BUNDLE),
        "pre_r1_absence_measured_windows": {
            f: real["totals"]["pre_r1"]["feature_counts"][f]["measured"]
            for f in ("ens_query_rate", "rpc_endpoint_ratio",
                      "serverlist_pull", "upnp_addportmapping")},
        "pre_r1_total_windows": real["totals"]["pre_r1"]["n_windows"],
        "test_fpr_seed42": {
            "detectors": {n: {"test_fpr": d["test"]["fpr"],
                              "fp": d["test"]["fp"],
                              "n_negative": d["test"]["n_negative"],
                              "val_fpr": d["val_fpr_achieved"],
                              "true_label_fpr": (d.get("test_true_label") or {})
                              .get("fpr")}
                          for n, d in mc["detectors"].items()},
            "incremental_sets": {n: {"test_fpr": o["test"]["fpr"],
                                     "fp": o["test"]["fp"],
                                     "true_label_fpr":
                                         o["test_true_label"]["fpr"],
                                     "true_label_fp":
                                         o["test_true_label"]["fp"]}
                                 for n, o in inc["operating_points"].items()},
        },
        "model_comparison_reproduced": all(
            mc["detectors"][n]["test"] == mc_old["detectors"][n]["test"]
            for n in mc_old["detectors"]),
    }
    dump(out, REP / "consistency_checks_r1.json")
    src = "results/reports/consistency_checks_r1.json"
    put("p17_proxy_features_zeek_bundle", out["proxy_features_zeek_bundle"],
        "proxy features on the Zeek bundle source (one, not two)",
        "src/schema/columns.py K.proxy_features('zeek_bundle')")
    put("p17_proxy_features_conn_log", out["proxy_features_conn_log"],
        "proxy features on conn.log only",
        "src/schema/columns.py K.proxy_features('iot23')")
    put("p17_absence_measured_windows_pre_r1",
        [out["pre_r1_absence_measured_windows"]["ens_query_rate"],
         out["pre_r1_total_windows"]],
        "pre-R1: [windows on which the four zero features were 'measured', "
        "total windows] (the absence was on 8,960, not 9,959)", src)
    for n, d in out["test_fpr_seed42"]["detectors"].items():
        put(f"p17_test_fpr_{n}", d["test_fpr"],
            f"{n}: realised test FPR, seed 42, 16 features (recorded label)",
            "results/reports/model_comparison_r1.json")
        if d["true_label_fpr"] is not None:
            put(f"p17_test_fpr_true_{n}", d["true_label_fpr"],
                f"{n}: test FPR vs TRUE class, seed 42",
                "results/reports/model_comparison_r1.json")
    for n, d in out["test_fpr_seed42"]["incremental_sets"].items():
        put(f"p17_test_fpr_{_short(n)}", [d["test_fpr"], d["fp"]],
            f"{n}: realised test [FPR, FP], seed 42, recorded label",
            "results/reports/incremental_value_r1.json")
        put(f"p17_test_fpr_true_{_short(n)}",
            [d["true_label_fpr"], d["true_label_fp"]],
            f"{n}: test [FPR, FP] vs TRUE class, seed 42",
            "results/reports/incremental_value_r1.json")
    return out


def old_new_pairs() -> None:
    """Explicit old -> new pairs for the numbers the paper states today."""
    def v(k):
        return VALUES[k]["value"] if k in VALUES else None
    pairs = [
        ("windows", "p03_pre_r1_windows", "p03_documented_windows",
         "real-track device windows"),
        ("devices", "p03_pre_r1_devices", "p03_documented_devices",
         "real-track distinct device ids"),
        ("capture_device_pairs", "p03_pre_r1_capture_device_pairs",
         "p03_documented_capture_device_pairs",
         "real-track (capture, device) pairs"),
        ("class_counts", "p03_pre_r1_class_counts",
         "p03_documented_class_counts", "windows per class"),
        ("updownlink_at_cap", "p03_pre_r1_updownlink_at_cap",
         "p03_documented_updownlink_at_cap",
         "uplink/downlink ratio at cap, of measured"),
        ("honeypot_alerting", "p05_hp_pre_r1_alerting",
         "p05_hp_documented_alerting",
         "honeypot 5-1 [alerting, windows]"),
        ("honeypot_relay_bands", "p05_hp_pre_r1_relay_bands",
         "p05_hp_documented_relay_bands", "honeypot relay hits by ratio band"),
        ("honeypot_rule_firing", "p05_hp_pre_r1_rule_firing",
         "p05_hp_documented_rule_firing", "honeypot per-rule firing counts"),
        ("ctu34_alerting", "p05_ctu34_pre_r1_alerting",
         "p05_ctu34_documented_alerting", "CTU-34-1 [alerting, windows]"),
    ]
    for f in RES_RELAY_FEATS:
        pairs.append((f"measured_{f}", f"p02_pre_r1_{f}",
                      f"p02_documented_{f}",
                      f"{f}: [measured, non-zero] windows"))
        pairs.append((f"measured_{f}_old_unit_nan_fix", f"p02_pre_r1_{f}",
                      f"p02_auto_{f}",
                      f"{f}: [measured, non-zero], old device rule, R1 NaN fix"))
    for name, old, new, meaning in pairs:
        if old in VALUES and new in VALUES:
            VALUES[f"old_new_{name}"] = {
                "value": {"old": v(old), "new": v(new)},
                "meaning": f"OLD (pre-R1) -> NEW (R1): {meaning}",
                "source": f"{VALUES[old]['source']} keys {old} -> {new}"}


def main() -> int:
    item1()
    real = item23()
    item4()
    item6(real)
    old_new_pairs()
    meta = {"_meta": {"value": None,
                      "meaning": "Every number for the R1 revision, produced by "
                                 "scripts/revision_r1_analysis.py from local "
                                 "files. Keys p01_* = roadmap P0-1, p02_/p03_ = "
                                 "P0-2/P0-3, p05_ = P0-5, p17_ = P1-7. Old->new "
                                 "pairs: compare the *_pre_r1_* key with the "
                                 "matching *_auto_*/*_documented_* key.",
                      "source": "scripts/revision_r1_analysis.py"}}
    meta.update(VALUES)
    dump(meta, ROOT / "diagrams" / "ieee" / "values_revision.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
