"""
scripts/run_bundles.py — build Track A observations from every Zeek bundle.

    python -m scripts.run_bundles --list            # what is usable, and why
    python -m scripts.run_bundles --dry-run
    python -m scripts.run_bundles                   # all complete bundles
    python -m scripts.run_bundles --max-flows 500000
    python -m scripts.run_bundles --only CTU-IoT-Malware-Capture-3-1
    python -m scripts.run_bundles --device-unit auto --out-root DIR  # old unit

WHY THIS EXISTS
    ``src/ingest/zeek_bundle.py`` turns ONE scenario into observations, and
    needs two directories to do it: the regenerated logs (conn/dns/http/ssl)
    and the original IoT-23 scenario folder that ships conn.log.labeled. Pairing
    those by hand across seventeen scenarios is where mistakes happen — a bundle
    silently matched to the wrong scenario's labels would poison a result and
    look fine. This pairs them by directory name, refuses anything it cannot
    pair, and says so.

WHAT IT UNLOCKS
    On `conn.log` alone, five features are unavailable and BOTH resolution rules
    are NaN on every window — the two resolution categories can never fire. On a
    bundle only `rc4_string_score` is unavailable, because dns.log, http.log and
    ssl.log carry the resolution and relay evidence. This is the difference
    between "the thesis could not be tested" and "the thesis was tested".

A SCENARIO IS SKIPPED, NOT GUESSED
    Three shapes exist under data/zeek and only one is usable:
      complete  conn.log + dns.log at the top level      -> ingested
      conn-only no dns.log; the app-layer logs were never generated
      nested    per-device subfolders (Somfy-01, ...), not a single bundle
    The last two are reported with the reason rather than half-read. Re-running
    scripts/run_zeek.py over the matching capture is what fixes them.

CONTAINMENT
    Reads local log files, writes local CSVs. No network access.
"""
from __future__ import annotations

import argparse
import sys
import time
import traceback
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import config as cfg_mod                              # noqa: E402
from src.ingest import zeek_bundle                             # noqa: E402
from src.ingest import iot23_devices as DU                     # noqa: E402
from src.schema import columns as K                            # noqa: E402
from src.schema import write_observations                      # noqa: E402

BUNDLE_ROOT = ROOT / "data" / "zeek"
SCENARIO_ROOT = (ROOT / "references" / "iot_23_datasets_full" / "opt" /
                 "Malware-Project" / "BigDataset" / "IoTScenarios")
OUT_ROOT = ROOT / "data" / "processed" / "bundles"

# The log that makes a directory a bundle rather than a bare connection log.
MARKER = "dns.log"


@dataclass
class Scenario:
    name: str
    bundle: Path | None
    scenario_dir: Path | None
    state: str          # "ready" | "conn-only" | "nested" | "unpaired"
    note: str = ""
    conn_mb: float = 0.0

    @property
    def ready(self) -> bool:
        return self.state == "ready"


def discover() -> list[Scenario]:
    """Pair every bundle directory with its labelled scenario folder."""
    out: list[Scenario] = []
    if not BUNDLE_ROOT.is_dir():
        return out
    for entry in sorted(BUNDLE_ROOT.iterdir()):
        if not entry.is_dir():
            continue
        scen = SCENARIO_ROOT / entry.name
        conn = entry / "conn.log"
        size = conn.stat().st_size / 1048576 if conn.exists() else 0.0

        if not (entry / MARKER).exists():
            state = "conn-only" if conn.exists() else "nested"
            note = ("no dns.log — re-run scripts/run_zeek.py over this capture"
                    if state == "conn-only"
                    else "per-device subfolders, not a single bundle")
            out.append(Scenario(entry.name, entry, None, state, note, size))
            continue
        if not scen.is_dir():
            out.append(Scenario(
                entry.name, entry, None, "unpaired",
                f"no matching scenario folder under {SCENARIO_ROOT.name} — "
                "conn.log.labeled is required for Track A labels", size))
            continue
        out.append(Scenario(entry.name, entry, scen, "ready", "", size))
    return out


def show(scenarios: list[Scenario]) -> None:
    ready = [s for s in scenarios if s.ready]
    print(f"{len(scenarios)} directories under data/zeek — "
          f"{len(ready)} usable as bundles\n")
    for s in scenarios:
        if s.ready:
            print(f"  READY      {s.name:<34} conn.log {s.conn_mb:>8.1f} MB")
        else:
            print(f"  {s.state:<10} {s.name:<34} {s.note}")
    if ready:
        total = sum(s.conn_mb for s in ready)
        print(f"\n  {total:,.0f} MB of connection logs to read.")
        print("  The large scenarios take minutes each; --max-flows caps them.")


def run_one(s: Scenario, *, max_flows: int | None,
            device_unit: str = DU.UNIT_DOCUMENTED,
            out_root: Path | None = None) -> dict:
    """Ingest one scenario. Returns a row for the summary table."""
    started = time.time()
    obs, report = zeek_bundle.ingest(
        s.bundle, s.scenario_dir, scenario_id=s.name, max_flows=max_flows,
        device_unit=device_unit)
    root = Path(out_root) if out_root else OUT_ROOT
    root.mkdir(parents=True, exist_ok=True)
    out = root / f"{s.name}.observations.csv"
    write_observations(obs, out)

    classes = obs[K.RESEARCH_CLASS].value_counts().to_dict()
    resolution = {c: int(obs[c].notna().sum()) for c in
                  K.FEATURE_GROUPS["resolution"]}
    return {
        "scenario": s.name,
        "windows": len(obs),
        "devices": int(obs[K.DEVICE_ID].nunique()),
        "classes": classes,
        "resolution_measured": resolution,
        "seconds": round(time.time() - started, 1),
        "out": out,
        "device_unit": report.get("device_unit"),
        "device_basis": report["devices"]["basis"],
        "report": report,
        "capped": (report.get("derive") or {}).get(
            "updownlink_ratio_capped_fraction"),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build Track A observations from every complete Zeek "
                    "bundle. Reads local files only.")
    parser.add_argument("--list", action="store_true",
                        help="report what is usable and exit")
    parser.add_argument("--dry-run", action="store_true",
                        help="same as --list; writes nothing either way")
    parser.add_argument("--only", action="append", default=None,
                        help="scenario name; repeatable")
    parser.add_argument("--max-flows", type=int, default=None,
                        help="cap flows read per scenario (for a quick pass)")
    parser.add_argument("--skip-larger-than", type=float, default=None,
                        metavar="MB",
                        help="skip scenarios whose conn.log exceeds this size")
    parser.add_argument("--device-unit", choices=DU.DEVICE_UNITS,
                        default=DU.UNIT_DOCUMENTED,
                        help="which addresses are devices (revision R1): "
                             "'documented' = the README's device address "
                             "(default), 'local' = strict RFC 1918 hosts, "
                             "'auto' = the original private-range fallback")
    parser.add_argument("--out-root", default=None,
                        help=f"output directory (default: {OUT_ROOT})")
    args = parser.parse_args(argv)

    cfg_mod.ensure_dirs()
    scenarios = discover()
    if not scenarios:
        print(f"nothing under {BUNDLE_ROOT}")
        return 1

    if args.list or args.dry_run:
        show(scenarios)
        return 0

    todo = [s for s in scenarios if s.ready]
    if args.only:
        wanted = set(args.only)
        todo = [s for s in todo if s.name in wanted]
        missing = wanted - {s.name for s in todo}
        for name in sorted(missing):
            print(f"  not a usable bundle: {name}", file=sys.stderr)
    if args.skip_larger_than is not None:
        kept = [s for s in todo if s.conn_mb <= args.skip_larger_than]
        for s in todo:
            if s not in kept:
                print(f"  skipped (>{args.skip_larger_than:g} MB): {s.name}")
        todo = kept

    if not todo:
        print("nothing to do")
        return 1

    print(f"ingesting {len(todo)} scenario(s)"
          + (f", capped at {args.max_flows:,} flows each" if args.max_flows
             else "") + "\n")

    rows, failures = [], []
    for i, s in enumerate(todo, 1):
        print(f"[{i}/{len(todo)}] {s.name}  ({s.conn_mb:,.1f} MB)", flush=True)
        try:
            row = run_one(s, max_flows=args.max_flows,
                          device_unit=args.device_unit,
                          out_root=args.out_root)
        except Exception as exc:          # one bad scenario must not stop the run
            failures.append((s.name, f"{type(exc).__name__}: {exc}"))
            print(f"          FAILED: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            if not isinstance(exc, (zeek_bundle.BundleError, ValueError)):
                traceback.print_exc(limit=3, file=sys.stderr)
            continue
        rows.append(row)
        print(f"          {row['windows']} windows, {row['devices']} devices, "
              f"{row['seconds']}s -> {row['out'].name}", flush=True)

    _summary(rows, failures)
    return 1 if failures else 0


def _summary(rows: list[dict], failures: list[tuple[str, str]]) -> None:
    if not rows:
        print("\nno scenarios ingested")
    else:
        total_w = sum(r["windows"] for r in rows)
        print(f"\n{'=' * 70}\nINGESTED {len(rows)} scenario(s), "
              f"{total_w:,} device-windows\n{'=' * 70}")
        classes: dict[str, int] = {}
        for r in rows:
            for k, v in r["classes"].items():
                classes[k] = classes.get(k, 0) + int(v)
        print("\nresearch classes across all scenarios:")
        for k, v in sorted(classes.items(), key=lambda kv: -kv[1]):
            print(f"  {k:<32} {v:>8,}")

        print("\nresolution features measured (the point of the bundle):")
        for feat in K.FEATURE_GROUPS["resolution"]:
            got = sum(r["resolution_measured"].get(feat, 0) for r in rows)
            print(f"  {feat:<24} {got:>8,} / {total_w:,} windows")
        print(f"\n  unavailable on this source: "
              f"{K.unavailable_features(K.SOURCE_ZEEK_BUNDLE)}")
        print(f"  observations -> {OUT_ROOT}")

    if failures:
        print(f"\n{len(failures)} scenario(s) failed:")
        for name, why in failures:
            print(f"  {name}: {why}")


if __name__ == "__main__":
    sys.exit(main())
