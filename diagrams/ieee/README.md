# diagrams/ieee — assets for the IEEE conference paper (Review 2)

Produced by Agent 1 on 2026-11-18 for "Evaluating Blockchain Name-Resolution and Victim-Relay Indicators for
IoT Botnet Detection". Every number and box is traced to code, configuration or a result file. Nothing in
`src/`, `configs/`, `results/` or the template/reference documents was modified.

## Figures (600 dpi PNG, white background, Times New Roman, black/grey + one accent #1f4e79, no in-image titles, all text ≥ 7 pt at print size)

| File | ID | Print width | What it shows | Traced from |
|---|---|---|---|---|
| `fig-arch.png` | FIG-ARCH | 7.0 in (both columns) | Analyst browser (local HTTP, 127.0.0.1:8000) → Starlette web layer (signed session, CSRF, RBAC, token bucket, security headers, audit) → processing core `run_pipeline()` in one DB transaction (upload intake → op_* ingest adapters → 300 s windows + 16 features → detection engine [7 rules, coverage gate, ML model gate (off), severity/confidence] → alert writer [24 h dedup, evidence, lifecycle]) → SQLite. Side panel: offline research harness (IoT-23 pcaps → Zeek → Zeek bundle adapter → Track A; mock generator → Track B; never pooled → evaluation harness → results/). Dashed accent link: engine and research baseline share one rule table. | `src/api/app.py`, `pipeline.py`, `security.py`, `ratelimit.py`, `uploads.py`, `src/auth/*`, `src/detection/*`, `src/alerts/*`, `src/storage/*`, `scripts/run_zeek.py`, `src/ingest/zeek_bundle.py`, `mock_generator.py`, `src/evaluate/experiment.py`, `configs/default.yaml` |
| `fig-flow.png` | FIG-FLOW | 3.5 in | Per-window verdict flowchart: schema check → ABSTAIN; NaN coercion; per-group coverage gate; 7 rules with baseline-agreement check; G ≠ ∅ → category + severity + cap flag → SUSPICIOUS_*_PATTERN; else n_e = 0 or gated group → INSUFFICIENT_TELEMETRY; else BENIGN_OR_NO_ALERT; confidence c = v / max(1, n_e) with bands 0.34 / 0.67. | `src/detection/engine.py` (`detect_frame`, `_schema_problem`, `_verdict`), `coverage.py`, `categories.py`, `severity.py` |
| `fig-avail.png` | FIG-AVAIL | 3.5 in | 16 features (grouped) × 5 sources: conn.log-only IoT-23, Zeek bundle, NetFlow CSV, firewall CSV, synthetic mock. Grey = computable, hatched = proxy, × = unavailable; footer counts 5/2, 1/1, 5/5, 5/6, 0/0. Generated directly from `src.schema.columns.FEATURE_AVAILABILITY`, with asserts against `unavailable_features()` / `proxy_features()`. (`op_zeek` and `op_flow_csv` are identical to the IoT-23 column and are omitted.) | `src/schema/columns.py:393-531` |
| `fig-incr.png` | FIG-INCR | 3.5 in | Δ recall vs. base at 1% FPR for base + resolution / + relay / + both: seed-42 point with 95% paired device-level bootstrap CI (black), the five split-seed point deltas (grey circles, stacked 42, 7, 123, 2024, 99), zero line (accent), seed-42 recall at right. Labelled "Synthetic (Track B)". | `results/reports/incremental_value.json`, `results/reports/multiseed_incremental.json` |

Suggested captions (Agent 2 may shorten):
- FIG-ARCH: "System architecture. The web layer and processing core run locally over HTTP on 127.0.0.1:8000 by default; each capture is processed in one database transaction. The research harness runs offline and shares the rule table with the detection engine; the real and synthetic tracks are never pooled."
- FIG-FLOW: "Verdict for one device window, as implemented by the detection engine. A quiet window is reported as benign only when every indicator group was measurable."
- FIG-AVAIL: "Feature availability by telemetry source, generated from the schema. A connection log leaves five features unavailable and two approximated; the Zeek bundle leaves one of each."
- FIG-INCR: "Recall difference of each augmented feature set relative to the base at a 1% false-positive budget (synthetic track, random forest). Black: seed 42 with 95% device-level paired bootstrap interval; grey: point differences for five split seeds of one generated dataset."

## Text assets

| File | Contents |
|---|---|
| `tables.md` | Exact cell contents + caption + width + source note for TAB-POSITION, TAB-ERRORS, TAB-FEATURES, TAB-RULES, TAB-ALGO (Algorithm 1 pseudocode, 18 numbered lines), TAB-CONFIG, TAB-TESTS, TAB-MEASURE, TAB-INCR (+ optional extended), TAB-DETECT (+ wording correction), TAB-GEN. |
| `equations.md` | EQ-OBS, EQ-AVAIL, EQ-RULE, EQ-VOTES (+ optional EQ-SCORE-H, EQ-SEV), EQ-VERDICT, EQ-THRESH, EQ-METRICS, EQ-DELTA: LaTeX-like source, symbol definitions, code locations, and differences from the brief. |
| `values.json` | 160+ numbers with value / meaning / source (design, rules, config, real track, synthetic track, incremental, multiseed, detectors, lab-only, separability and importance, prototype, tests). |
| `references.md` | 26 references in IEEE style, numbered by first citation under the brief's outline, with status column; the 9 existing entries verified character-for-character against the Corrected docx. |

## Reproduction

- `make_ieee_figures.py` — figure generator (copy of the scratch script). Run from the project root:
  `.venv/Scripts/python.exe diagrams/ieee/make_ieee_figures.py [arch|flow|avail|incr]`.
- `verification/` — scripts re-run on 2026-11-18 (from the project root) with their saved outputs:
  - `real_measure.py` — 12 bundles, 9,959 windows, 4,854 devices, class shares, measured / non-zero counts,
    1,117 windows at the ratio cap.
  - `single_auc.py` — regenerates Track B (seed 42) and per-feature AUCs (0.935 string-content, 0.914 beacon
    jitter, 0.741 bidirectional flow duration).
  - `heur_thr.py` — shows the calibrated rule-voting threshold flags ≥ 5 of 7 rules.
  - `demo34.py` — op_zeek ingest + detection on capture 34-1 conn.log: 23,145 flows, 289 windows, 124 + 9
    alerting windows, 156 INSUFFICIENT_TELEMETRY.
  - `honeypot.py` — benign honeypot 5-1: 197 of 246 windows alerting (196 relay, 160 of them at the ratio cap).
  - `count_tests.py` — 782 tests in 32 modules (loader only; tests not executed).

## Corrections to the brief / Corrected paper found while tracing

1. Rule-voting detector threshold: `nextafter(4/7)`, so it flags windows with **≥ 5 of 7** rules, not "4 of 7".
2. Login-burst proxy ports are 22, 23, 2323 **and 5555** (`configs/default.yaml:140`).
3. `val_size` 0.20 is a share of the whole set (code), not of the remainder (yaml comment is wrong); the
   50/20/30 device split in the paper is right.
4. EQ-VERDICT: "INSUFFICIENT_TELEMETRY if n_e = 0 or a gated non-firing group" applies only when no rule fired.
5. Confidence c uses evaluable rules (code), not "total rules" (yaml comment); the research detector score in
   TAB-DETECT is v/7, a different quantity.
6. The best conventional single-feature AUC (0.935) is the lab-only string-content score; the best
   network-observable conventional feature is beacon jitter (0.914).
