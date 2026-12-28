"""
scripts/final_checks_r3.py - the checks the paper listed as "not done".

    python -m scripts.final_checks_r3 fp      # A. learned-model FPR on real benign devices
    python -m scripts.final_checks_r3 rules   # B. rule engine + telemetry on the added benign captures
    python -m scripts.final_checks_r3 genseed # C. synthetic track under other generator seeds

PLAN, WRITTEN BEFORE ANY OF THESE WAS RUN (2026-11-24). All three are post-hoc
with respect to the earlier results and are reported as such.

A. fp
   Detector : trained and calibrated on Track B only (cross_track_fpr, unchanged),
              1% validation budget, 9 transferable features (no proxies).
   Models   : random forest and XGBoost.  Split seeds: the five configured ones.
   Real data: conn.log.labeled of the benign captures whose README documents the
              device - CTU-Honeypot-5-1 (Amazon Echo) and 4-1 (Philips Hue) -
              restricted to that device, benign windows only.
   Reported : FPR on scored windows, per device and pooled, with abstentions. All
              seeds and both models are reported; none is selected.
   Excluded : CTU-Honeypot-7-1. It ships no README, so no device is documented.
              Benign-labelled windows of INFECTED devices are excluded because
              they are not traffic of a benign device.

B. rules
   The prototype's rule engine at its shipped single-vote alert point, on the
   bundle of 4-1 (documented device). Somfy-01 of 7-1 is run only as a
   sensitivity, on its strict RFC 1918 hosts, and never pooled with the others.

C. genseed
   Generator seeds 42, 7, 123, 2024, 99 with the split seed held at 42; generator
   constants untouched. Same protocol as the headline run (1% budget, random
   forest, B=1000). Reported for every seed on the recorded and the true label.

CONTAINMENT: reads local files, writes local JSON. No network access.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd                                             # noqa: E402

from scripts.revision_r2_analysis import BUNDLES, SCEN_ROOT, _dump  # noqa: E402
from src import config as C                                     # noqa: E402
from src.config import load_config                              # noqa: E402
from src.schema import columns as K                             # noqa: E402

DEVICES = {"CTU-Honeypot-Capture-5-1": "Amazon Echo",
           "CTU-Honeypot-Capture-4-1": "Philips Hue"}


def _documented(scenario: str) -> list[str]:
    from src.ingest import iot23_devices as DU
    ips = list(DU.documented_devices(SCEN_ROOT / scenario).device_ips)
    if not ips:
        raise SystemExit(f"{scenario}: no documented device")
    return ips


def cmd_fp(_a) -> int:
    from src.evaluate import cross_track as X
    from src.ingest import iot23
    from src.models import registry as R
    from src.schema.validate import read_observations

    cfg = load_config()
    mock = read_observations(str(C.TRACK_B_MOCK_CSV))
    frames, info = {}, {}
    for scen in DEVICES:
        ips = _documented(scen)
        obs, _rep = iot23.ingest(SCEN_ROOT / scen / "bro" / "conn.log.labeled",
                                 scenario_id=scen, device_ips=ips)
        counts = Counter(obs[K.RESEARCH_CLASS].astype(str))
        frames[scen] = obs[obs[K.RESEARCH_CLASS] == K.CLS_BENIGN_REAL].reset_index(drop=True)
        info[scen] = {"device": DEVICES[scen], "addresses": ips, "windows": len(obs),
                      "classes": dict(counts), "benign_windows": len(frames[scen])}
        print(scen, info[scen], flush=True)
    frames["pooled"] = pd.concat([frames[s] for s in DEVICES], ignore_index=True)

    out = {"note": "POST-HOC. Plan fixed in the script header before running.",
           "captures": info, "features": X.cross_track_features(), "results": []}
    for model in (R.RANDOM_FOREST, R.XGBOOST):
        for seed in cfg.seeds.split:
            for name, df in frames.items():
                r = X.cross_track_fpr(mock, df, cfg=cfg, seed=seed, model_name=model)
                row = {k: r[k] for k in ("model", "seed", "threshold", "mock_val_fpr_calibrated",
                                         "n_real_total", "n_scored", "n_abstained", "coverage",
                                         "n_false_positive", "fpr_real_benign")}
                row["set"] = name
                row["nan_counts"] = r["abstain_reason_feature_nan_counts"]
                out["results"].append(row)
            print(model, seed, [(x["set"][-6:], x["n_false_positive"], x["n_scored"])
                                for x in out["results"][-3:]], flush=True)
    _dump("real_benign_fpr_r3.json", out)
    return 0


def _profile(obs: pd.DataFrame) -> dict:
    from src.detection.engine import DetectionEngine
    res = DetectionEngine().detect_frame(obs)
    cats, sev, rules = Counter(), Counter(), Counter()
    alerting = 0
    for v in res.verdicts:
        cats[str(v.category)] += 1
        if str(v.category).startswith("SUSPICIOUS"):
            alerting += 1
            sev[str(v.severity)] += 1
            for h in v.hits:
                rules[str(getattr(h, "feature", h))] += 1
    return {"windows": len(res.verdicts), "alerting": alerting, "categories": dict(cats),
            "severity": dict(sev), "rules_fired": dict(rules)}


def cmd_rules(_a) -> int:
    from src.ingest import zeek_bundle
    runs = {
        "4-1 Philips Hue (documented)":
            (BUNDLES / "CTU-Honeypot-Capture-4-1" / "2018-10-25-14-06-32-192.168.1.132",
             SCEN_ROOT / "CTU-Honeypot-Capture-4-1", "CTU-Honeypot-Capture-4-1", "documented"),
        "5-1 Amazon Echo (documented)":
            (BUNDLES / "CTU-Honeypot-Capture-5-1",
             SCEN_ROOT / "CTU-Honeypot-Capture-5-1", "CTU-Honeypot-Capture-5-1", "documented"),
        "7-1 Somfy-01 (RFC 1918, sensitivity only)":
            (BUNDLES / "CTU-Honeypot-Capture-7-1" / "Somfy-01",
             SCEN_ROOT / "CTU-Honeypot-Capture-7-1" / "Somfy-01", "CTU-Honeypot-Capture-7-1", "local"),
    }
    out = {"note": "POST-HOC. 7-1 is a sensitivity, never pooled.", "runs": {}}
    for name, (bundle, scen, sid, unit) in runs.items():
        try:
            obs, _rep = zeek_bundle.ingest(bundle, scen, scenario_id=sid, device_unit=unit)
        except Exception as exc:                       # reported, never swallowed
            out["runs"][name] = {"error": f"{type(exc).__name__}: {exc}"}
            print(name, out["runs"][name], flush=True)
            continue
        prof = _profile(obs)
        prof["devices"] = sorted(obs[K.DEVICE_ID].astype(str).unique())
        prof["classes"] = dict(Counter(obs[K.RESEARCH_CLASS].astype(str)))
        prof["measured"] = {f: [int(obs[f].notna().sum()), int((obs[f].fillna(0) != 0).sum())]
                            for f in ("ens_query_rate", "rpc_endpoint_ratio", "resolution_entropy",
                                      "serverlist_pull", "upnp_addportmapping", "updownlink_ratio")}
        out["runs"][name] = prof
        print(name, prof, flush=True)
    _dump("added_benign_rules_r3.json", out)
    return 0


def cmd_genseed(_a) -> int:
    from src.evaluate import experiment as E
    from src.ingest import mock_generator as G
    cfg = load_config()
    out = {"note": "POST-HOC. Generator seed varied, split seed 42, constants untouched.",
           "per_generator_seed": {}}
    for g in (42, 7, 123, 2024, 99):
        df = G.generate(seed=g, cfg=cfg)
        r = E.run_incremental(df, cfg=cfg, seed=42)
        row = {"label_noise": r.get("label_noise"), "sets": {}, "deltas": {}}
        for n, op in r["operating_points"].items():
            row["sets"][n] = {"recall": op["test"]["recall"], "tp": op["test"]["tp"],
                              "fpr": op["test"]["fpr"],
                              "recall_true": op["test_true_label"]["recall"],
                              "tp_true": op["test_true_label"]["tp"],
                              "fpr_true": op["test_true_label"]["fpr"]}
        for n, c in r["comparisons"].items():
            row["deltas"][n] = {
                "recorded": {k: c["delta"]["recall"][k] for k in ("point", "ci_low", "ci_high")},
                "true": {k: c["delta_true_label"]["recall"][k] for k in ("point", "ci_low", "ci_high")}}
        out["per_generator_seed"][str(g)] = row
        print(g, row["label_noise"], {n[:14]: (v["tp"], v["tp_true"]) for n, v in row["sets"].items()}, flush=True)
    _dump("generator_seeds_r3.json", out)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Checks the paper listed as not done.")
    p.add_argument("what", choices=["fp", "rules", "genseed"])
    a = p.parse_args(argv)
    return {"fp": cmd_fp, "rules": cmd_rules, "genseed": cmd_genseed}[a.what](a)


if __name__ == "__main__":
    raise SystemExit(main())
