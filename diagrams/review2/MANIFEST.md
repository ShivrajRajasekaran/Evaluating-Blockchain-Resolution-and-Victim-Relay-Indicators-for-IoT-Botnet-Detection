# Review 2 — image assets manifest

Generated 2026-11-17. All PNGs have a white background. Diagrams are 200 dpi and at least 3000 px wide, except for the two copied result figures, which keep their original size. Screenshots are 1440 px wide, full-page captures of the dashboard.

- Screenshots: `screens/`
- Diagrams: `uml/`
- Diagram generator, kept outside the repo: `make_review2_diagrams.py` in the session scratchpad. It uses matplotlib only. Every box, arrow and label was traced from the source files listed below.

## How the screenshots were taken (and what was NOT touched)

- **Database:** a throwaway copy of `data/product/app.db`, served on `127.0.0.1:8001`.
- **Upload storage:** uploads during the session went to a temporary directory.
- **Clean-up:** the copy and the temporary uploads were deleted afterwards.
- **Not touched:** the real `data/product/app.db`, `data/product/uploads/` and port 8000.
- **Browser:** Microsoft Edge in headless mode, 1440×900 viewport, signed in as `demo` (Admin role).
- **Action 1:** uploaded `data/zeek/CTU-IoT-Malware-Capture-34-1/conn.log` as `op_zeek`.
- **Action 2:** moved alert #4 from Open to Investigating.

### Observed upload result (04-upload-result.png)

| Item | Value shown on the page |
|---|---|
| Device-windows | **289** |
| Devices | **2** |
| New alerts | **0** |
| Coalesced into existing alerts | **133** |
| SUSPICIOUS_RELAY_PATTERN windows | **124** |
| SUSPICIOUS_CONVENTIONAL_BOTNET_PATTERN windows | **9** |
| INSUFFICIENT_TELEMETRY windows | **156** (not counted as benign, no alert) |
| Ingestion job 4 (09-ingestion.png) | 23,145 flows read, 289 windows, succeeded |

**Wording note for the report.** The brief's "133 alerts" means **133 alerting window-verdicts** (124 relay + 9 conventional). These 133 verdicts do not become 133 alert rows. Alerts are deduplicated per device, category, detection version and 24-hour bucket, and repeats are coalesced into one row with a higher occurrence count.

The copied database already held the alerts from the 23 Oct runs of the same file. So this run created 0 new alerts and coalesced all 133 into existing ones. The whole database holds **4 alert rows** (02-overview / 12-reports):
- 2 relay alerts and 1 conventional alert from conn.log;
- 1 conventional alert from sample-conn.log.

Write "133 alerting windows, coalesced into a small number of deduplicated alerts", not "133 alerts". The counts for a first upload into an empty database were not observed in this session.

## Screenshots (`screens/`)

| File | What it shows | Traced from | Suggested use |
|---|---|---|---|
| `01-login.png` | Sign-in page with the review banner ("Alerts indicate suspicious behavioural patterns and require analyst review. They are not confirmation of compromise.") and the note that there is no self-registration and no outbound connections. | `src/api/routes/auth.py`, `templates/login.html` | Ch. 6 Implementation, *Fig. Login page*; slide "Prototype – security". |
| `02-overview.png` | Overview cards (4 awaiting review, 4 alerts, 3 devices, mode = rule), the "can / cannot judge" coverage table per source (resolution is blind on every operational source), recent alerts and ingestion jobs. | `pages.overview`, `templates/overview.html`, `src/detection/coverage.py` | Ch. 6, *Fig. Dashboard overview*; slide "Prototype – dashboard". |
| `03-upload-form.png` | Upload form with conn.log chosen and format `op_zeek`. Shows the "Authorised captures only" notice, the 25 MiB limit, the accepted extensions, and the table of what each format can and cannot be judged on. | `pages.upload_page`, `templates/upload.html`, `src/api/uploads.py` | Ch. 6, *Fig. Upload of an authorised capture*; slide "Demo – step 1". |
| `04-upload-result.png` | "Ingest complete": 289 device-windows from 2 devices, 0 new / 133 coalesced, and verdicts by category (124 relay, 9 conventional, 156 INSUFFICIENT_TELEMETRY), with the explanation that insufficient telemetry is not benign. | `pages.upload_submit`, `src/api/pipeline.py` | Ch. 7 Results, *Fig. Prototype run on CTU-IoT-Malware-Capture-34-1*; slide "Demo – result". |
| `05-alerts-list.png` | Alert queue: 4 alerts with severity, pattern, "partial telemetry" badge, pseudonymised device, confidence, windows, status and source file. | `pages.alerts_index`, `templates/alerts.html` | Ch. 6, *Fig. Alert queue*; slide "Alerts are review-only". |
| `06-alert-detail.png` | Alert #4, a Suspicious conventional botnet pattern (LOW, medium confidence, Open). Shows "This is not a confirmed incident", the partial-telemetry warning, the fired rule (beacon_interval = 64.0001 > 20), evidence rows, all 16 measured features with "not measurable" for NaN, and the triage form. | `pages.alert_detail`, `templates/alert_detail.html`, `src/alerts/builder.py` | Ch. 6, *Fig. Explainable alert with evidence*; slide "Explainability". |
| `07-alert-status-change.png` | The same alert after triage: a "Saved." banner, status Investigating, and a history entry "Open → Investigating" with the analyst note. | `pages.alert_status`, `src/alerts/lifecycle.py`, `AlertWriter.transition` | Ch. 6, *Fig. Alert lifecycle (Open → Investigating)*; slide "Analyst workflow". |
| `08-devices.png` | Device list: 3 devices stored as salted pseudonyms (raw addresses never stored), with alert counts and first and last seen times. | `pages.devices_index`, `src/storage/pseudonymise.py` | Ch. 6, *Fig. Pseudonymised device inventory*; slide "Privacy". |
| `09-ingestion.png` | Ingestion history (4 succeeded `op_zeek` jobs; job 4 = 23,145 flows → 289 windows) and uploaded files with size and SHA-256. Server storage paths are not shown. | `pages.ingestion_index`, `templates/ingestion.html` | Ch. 6, *Fig. Ingestion history*; optional slide. |
| `10-detection.png` | Detection configuration. Covers: mode = rule with ML mode disabled and the reason why; the 7 rules with thresholds and categories (ruleset-1); the severity table (1 vote LOW, 2 votes MEDIUM, 3 votes across 2 groups HIGH); confidence bands; coverage by source; and an empty model registry. | `pages.detection_page`, `src/detection/engine.py`, `severity.py`, `model_gate.py`, `coverage.py` | Ch. 5 Algorithms / Ch. 6, *Fig. Rule set and severity policy as deployed*; slide "Detection engine". |
| `11-audit.png` | Append-only audit trail (30 events): `auth.login`, `file.upload`, `ingest.start`, `detection.run`, `ingest.succeed`, `alert.status` and others, with actor, target and request id. | `pages.audit_page`, `src/audit/events.py` | Ch. 6, *Fig. Audit trail*; slide "Accountability". |
| `12-reports.png` | Reports: totals, alerts by pattern (2 conventional, 2 relay), alerts by status (1 Investigating, 3 Open), CSV/JSON export, and the provenance note ("traffic is real but UNLABELLED … rule-based and not ML-validated"). | `pages.reports_page`, `pages.reports_export` | Ch. 6, *Fig. Reports and export*; optional slide. |

Note: 11-audit.png shows real login names from earlier `auth.login_failed` rows (e.g. "shivraj"). Crop the image if that is not wanted.

## Diagrams (`uml/`)

| File | What it shows | Traced from | Suggested use |
|---|---|---|---|
| `use-case.png` | Use case diagram with actors Viewer, Analyst and Admin (generalisation: Analyst inherits Viewer, Admin inherits Analyst) and Operator (CLI), inside the "Authorised Log Analytics" boundary. Each use case is tagged with its permission. "Run pipeline" is included by both "Upload" and "Ingest authorised input file". "Purge data" is dashed because the `purge_data` permission is declared but no route uses it in this build. "Manage users" is done through `scripts/create_user.py`. | `src/auth/rbac.py` (ROLE_PERMISSIONS), `@guard(permission=…)` in `src/api/routes/pages.py`, `jsonapi.py` and `auth.py`; `scripts/ingest_file.py`, `scripts/create_user.py` | Ch. 4 System design, *Fig. Use case diagram*; slide "Users & roles". |
| `class-diagram.png` | Classes covered: DetectionEngine, HeuristicDetector, SeverityPolicy/SeverityRule, GateDecision, DetectionResult, WindowVerdict, RuleHit, CoverageReport/GroupCoverage, AlertWriter, AuditLog, Repository (+AlertRepo, DeviceRepo, AuditRepo), SessionManager/Session. Each shows its real attributes and methods, with composition, association and dependency arrows. | `src/detection/engine.py`, `coverage.py`, `severity.py`, `model_gate.py`, `src/models/heuristic.py`, `src/alerts/builder.py`, `src/audit/events.py`, `src/storage/repository.py`, `src/auth/sessions.py` | Ch. 4, *Fig. Class diagram*; slide "Software design". |
| `sequence-upload.png` | 30-step sequence for an analyst uploading conn.log. Path: middleware → `guard()` (session, permission, CSRF) → `upload_submit` → `store_stream` (extension, 25 MiB cap, SHA-256, sniff) → one DB transaction → `run_pipeline` → `operational_zeek.ingest` → `assign_windows` / `derive_features` / `assert_valid` → `_persist_windows` → `DetectionEngine.detect_frame` → `AlertWriter.persist` (create or coalesce, evidence, audit) → COMMIT → HTML response. Refusal paths are listed underneath. | `src/api/routes/pages.py` (upload_submit), `src/api/app.py` (RequestContextMiddleware), `src/api/security.py`, `src/api/uploads.py`, `src/api/pipeline.py`, `src/ingest/operational_zeek.py`, `src/features/windowing.py`, `derive.py`, `src/alerts/builder.py`, `src/api/errors.py` | Ch. 4, *Fig. Sequence diagram – upload and analysis*; slide "How an upload is processed". |
| `dfd-level0.png` | Context DFD. Process 0 "Authorised Log Analytics" exchanges data with Analyst/Admin, Operator, the Authorised log source and the Report reader. The footnote states that no flow goes to devices and there are no outbound calls. | `src/api/routes/*`, `scripts/ingest_file.py`, `scripts/create_user.py`, `pages.reports_export`, `configs/default.yaml` (product.input_dir) | Ch. 4, *Fig. DFD Level 0*; slide "Data flow". |
| `dfd-level1.png` | Level-1 DFD. Processes: 1.0 Authenticate & authorise, 2.0 Ingest & window, 3.0 Derive features, 4.0 Detect, 5.0 Write alerts, 6.0 Review & triage. Stores: D1 upload store, D2 users/roles, D3 uploaded_files/ingestion_jobs, D4 devices/observation_windows/feature_snapshots, D5 detection_runs/alerts/alert_evidence, D6 analyst_feedback, D7 audit_events. | `src/api/routes/auth.py`, `src/auth/`, `src/api/uploads.py`, `src/api/pipeline.py`, `src/features/`, `src/detection/engine.py`, `src/alerts/builder.py`, `src/storage/migrations/0001_init.sql` | Ch. 4, *Fig. DFD Level 1*; slide "Data flow (detail)". |
| `er-diagram.png` | The 13 domain tables with all their columns (PK/FK/UQ marked) and all 17 declared foreign keys, with multiplicities (0..1 where the FK is nullable). feature_snapshots is 1:1 with its window, and `audit_events.actor_user_id` is ON DELETE SET NULL. | `src/storage/migrations/0001_init.sql`; `src/storage/db.py` (PRAGMA foreign_keys = ON) | Ch. 4, *Fig. ER diagram of the product database*; slide "Database design". |
| `architecture.png` | Copy of `diagrams/architecture-stages.png` (not redrawn). It shows the stage view: Sources → Access & Intake → Ingest & Features → Detection → Store & Review, with the offline research path. | existing figure (it says "traced from commit d2a6328") | Ch. 4, *Fig. System architecture*; slide "Architecture". **Caveat:** its Analyst → Starlette edge is labelled "HTTPS", but the default deployment serves plain HTTP on 127.0.0.1:8000 (`configs/default.yaml`: `cookie_secure: false # local http dev`). Caption it as "local browser connection" or note that HTTPS needs a TLS front end. |
| `incremental_value.png` | Copy of `results/figures/incremental_value.png`. Left: test recall at 1% FPR per feature set (all 0.88). Right: Δ recall vs base with 95% device-bootstrap CIs touching zero. Labelled SYNTHETIC on the figure. | `results/figures/incremental_value.png` (`src/reports/figures.py`, `src/evaluate/experiment.py`) | Ch. 7 Results, *Fig. Incremental value of resolution/relay groups — Track B, synthetic — not real-world performance*; slide "Result: null effect". |
| `permutation_importance.png` | Copy of `results/figures/permutation_importance.png`. Drop in test F1 when each feature is permuted. rc4_string_score, beacon_jitter and login_burst_count dominate; novel-group total −0.0024 vs base +0.3130. Labelled SYNTHETIC. 1200 px wide (original size). | `results/figures/permutation_importance.png` | Ch. 7, *Fig. Permutation importance — Track B, synthetic — not real-world performance*; slide "Why the null result". |
