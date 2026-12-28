"""
scripts/revision_r1_bundles.py — re-run the real (IoT-23 Zeek bundle) track for
revision R1 (review items P0-2, P0-3, P0-5 and P1-7).

    python -m scripts.revision_r1_bundles            # all 12 ready bundles
    python -m scripts.revision_r1_bundles --only CTU-Honeypot-Capture-5-1

WHAT IT DOES
    For every ready bundle it runs the SAME bundle feature path
    (``src.ingest.zeek_bundle.ingest``) under three device units:

        auto        the original private-address rule (old unit), but with the
                    R1 NaN fixes in src/features/applayer.py
        documented  the device address named in the capture's IoT-23 README
                    (the corrected unit)
        local       strict RFC 1918 hosts (sensitivity)

    The labelled conn log of a capture is read ONCE and reused for the three
    units (a read cache around ``zeek.read_log``); the cache holds one capture
    at a time and only memoises the file read, not any derived value.

    It writes the observation CSVs under data/processed/bundles_r1/<unit>/ and a
    JSON report to results/reports/real_track_bundles_r1.json. The existing
    data/processed/bundles/ CSVs (the pre-R1 run) are read, never written.

CONTAINMENT
    Reads local files, writes local files. No network access.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np                                              # noqa: E402
import pandas as pd                                             # noqa: E402

from scripts import run_bundles as RB                           # noqa: E402
from src.ingest import iot23_devices as DU                      # noqa: E402
from src.ingest import zeek                                     # noqa: E402
from src.ingest import zeek_bundle                              # noqa: E402
from src.schema import columns as K                             # noqa: E402
from src.schema import write_observations                       # noqa: E402

OUT_OBS = ROOT / "data" / "processed" / "bundles_r1"
OUT_JSON = ROOT / "results" / "reports" / "real_track_bundles_r1.json"
UNITS = (DU.UNIT_AUTO, DU.UNIT_DOCUMENTED, DU.UNIT_LOCAL)


class _ReadCache:
    """Memoise zeek.read_log for the labelled conn log of ONE capture."""

    def __init__(self):
        self._orig = zeek.read_log
        self._store: dict = {}

    def __enter__(self):
        def cached(path, *, usecols=None, max_rows=None, **kw):
            if not str(path).endswith("conn.log.labeled"):
                return self._orig(path, usecols=usecols, max_rows=max_rows, **kw)
            key = (str(path), tuple(usecols or ()), max_rows)
            if key not in self._store:
                self._store[key] = self._orig(path, usecols=usecols,
                                              max_rows=max_rows, **kw)
            frame, header, stats = self._store[key]
            # stats is mutated downstream (numeric-coercion counters): copy it.
            return frame, header, copy.deepcopy(stats)
        zeek.read_log = cached
        return self

    def __exit__(self, *exc):
        zeek.read_log = self._orig
        self._store.clear()
        return False


def _jsonable(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if np.isnan(o) else float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, Path):
        return str(o)
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def feature_counts(obs: pd.DataFrame) -> dict:
    """measured (non-NaN) and non-zero windows, per feature."""
    out = {}
    for f in K.FEATURE_COLS:
        s = pd.to_numeric(obs[f], errors="coerce")
        out[f] = {"measured": int(s.notna().sum()),
                  "nonzero": int(((s != 0) & s.notna()).sum())}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--only", action="append", default=None)
    ap.add_argument("--units", nargs="+", default=list(UNITS),
                    choices=list(DU.DEVICE_UNITS))
    ap.add_argument("--out-json", default=str(OUT_JSON))
    args = ap.parse_args(argv)

    scenarios = [s for s in RB.discover() if s.ready]
    if args.only:
        scenarios = [s for s in scenarios if s.name in set(args.only)]
    report = {"note": "revision R1 re-run of the IoT-23 Zeek-bundle track; "
                      "no network access; same feature path as "
                      "scripts/run_bundles.py",
              "units": list(args.units), "captures": {}}
    for s in scenarios:
        print(f"== {s.name} ({s.conn_mb:,.1f} MB)", flush=True)
        cap = {}
        with _ReadCache():
            for unit in args.units:
                t0 = time.time()
                obs, rep = zeek_bundle.ingest(s.bundle, s.scenario_dir,
                                              scenario_id=s.name,
                                              device_unit=unit)
                out = OUT_OBS / unit / f"{s.name}.observations.csv"
                out.parent.mkdir(parents=True, exist_ok=True)
                write_observations(obs, out)
                cap[unit] = {
                    "observations_csv": str(out.relative_to(ROOT)),
                    "seconds": round(time.time() - t0, 1),
                    "n_windows": int(len(obs)),
                    "n_devices": int(obs[K.DEVICE_ID].nunique()),
                    "devices_basis": rep["devices"]["basis"],
                    "device_unit": rep.get("device_unit"),
                    "documented": rep.get("documented"),
                    "class_counts": {k: int(v) for k, v in
                                     obs[K.RESEARCH_CLASS].value_counts()
                                     .items()},
                    "orientation": rep["orientation"],
                    "read": rep["read"],
                    "app_layer": rep["app_layer"],
                    "feature_counts": feature_counts(obs),
                }
                print(f"   {unit:<10} {len(obs):>6} windows "
                      f"{obs[K.DEVICE_ID].nunique():>5} devices "
                      f"({cap[unit]['seconds']}s)", flush=True)
        report["captures"][s.name] = cap

    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=_jsonable)
    print(f"report -> {args.out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
