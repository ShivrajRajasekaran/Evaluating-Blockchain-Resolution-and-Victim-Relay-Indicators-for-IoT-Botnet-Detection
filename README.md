<div align="center">

<img src="img/banner.svg" alt="IoT Botnet Indicators — Evaluating Blockchain Name-Resolution and Victim-Relay Indicators for IoT Botnet Detection" width="100%"/>

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=18&pause=1200&color=1F4E79&center=true&vCenter=true&width=720&height=45&lines=Can+today's+logs+even+see+blockchain+C2%3F;Unknown+is+stored+as+unknown+%E2%80%94+never+as+zero;Measured+honestly+on+real+IoT-23+traffic)](https://git.io/typing-svg)

<br/>

[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Starlette](https://img.shields.io/badge/Starlette-ASGI-4B8BBE?style=for-the-badge)](https://www.starlette.io/)
[![Zeek](https://img.shields.io/badge/Zeek-8.0-00A0DF?style=for-the-badge)](https://zeek.org/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-RF-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![XGBoost](https://img.shields.io/badge/XGBoost-GBT-189FDD?style=for-the-badge)](https://xgboost.ai/)
[![SQLite](https://img.shields.io/badge/SQLite-local-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)

[![Tests](https://img.shields.io/badge/Tests-825%20passing-success?style=for-the-badge)](tests/)
[![Paper](https://img.shields.io/badge/IEEE%20Paper-Read%20the%20PDF-orange?style=for-the-badge&logo=ieee&logoColor=white)](https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection/raw/main/paper/IoT-Botnet-Indicators-Paper.pdf)
[![Status](https://img.shields.io/badge/Status-Research%20Prototype-yellow?style=for-the-badge)]()
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

<br/>

> **🛡️ A defensive, local-only research pipeline that asks *which network telemetry can actually observe* the blockchain name-resolution and victim-relay behaviour reported for 2026 IoT botnets — and records what it cannot measure as unknown, never as zero.**

<br/>

> **⚠️ Research disclaimer:** Every alert is a *suspicious indicator pattern requiring analyst review* — never a confirmed infection. The rule set is **not** ready for operational alerting (see [Results](#-key-results)).

<br/>

[📄 Paper](#-research-paper) &nbsp;•&nbsp; [🏗️ Architecture](#%EF%B8%8F-architecture) &nbsp;•&nbsp; [📊 Results](#-key-results) &nbsp;•&nbsp; [📸 Screenshots](#-screenshots) &nbsp;•&nbsp; [🚀 Quick Start](#-installation--setup) &nbsp;•&nbsp; [👥 Team](#-authors--contributors)

<br/>

<table>
<tr>
<td align="center"><h2>16</h2><sub>device-window<br/>features</sub></td>
<td align="center"><h2>7</h2><sub>transparent<br/>rules</sub></td>
<td align="center"><h2>3,828</h2><sub>real IoT-23<br/>device windows</sub></td>
<td align="center"><h2>12</h2><sub>IoT-23 captures<br/>reprocessed with Zeek</sub></td>
<td align="center"><h2>825</h2><sub>automated<br/>tests</sub></td>
<td align="center"><h2>0</h2><sub>outbound network<br/>calls</sub></td>
</tr>
</table>

</div>

---

<div align="center">

## 🔍 Why This Project?

</div>

```
Conventional detection  →  Known C2 domains, scanning, DDoS floods — all appear late, all need prior knowledge
2026 IoT botnets        →  Resolve C2 through blockchain name services + turn victims into relays
This project            →  Measure which logs can even see that behaviour, then evaluate it honestly
```

<table align="center">
<tr>
<td align="center" width="210">
<img src="https://img.icons8.com/fluency/64/blockchain-technology.png"/>
<br/><b>Resolution Indicators</b>
<br/><sub>Gateway contacts · RPC session share · name entropy · infrastructure retrieval</sub>
</td>
<td align="center" width="210">
<img src="https://img.icons8.com/fluency/64/network.png"/>
<br/><b>Relay Indicators</b>
<br/><sub>Long two-way flows · peer fan-out · UPnP mapping · byte symmetry</sub>
</td>
<td align="center" width="210">
<img src="https://img.icons8.com/fluency/64/search-more.png"/>
<br/><b>Absent ≠ Zero</b>
<br/><sub>Unmeasurable features are stored as null; blind groups give INSUFFICIENT_TELEMETRY</sub>
</td>
<td align="center" width="210">
<img src="https://img.icons8.com/fluency/64/security-checked.png"/>
<br/><b>Defensive Only</b>
<br/><sub>Reads authorised logs · no scanning · no outbound calls · local-only</sub>
</td>
</tr>
</table>

---

## 📄 Research Paper

<div align="center">

<a href="https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection/raw/main/paper/IoT-Botnet-Indicators-Paper.pdf"><img src="img/paper-preview.jpg" alt="Paper preview" width="100%"/></a>

### Evaluating Blockchain Name-Resolution and Victim-Relay Indicators for IoT Botnet Detection

*Jaba Jasphin E T · S.P. Panimalar · Shivraj R · Ganji Muni Madhuri · R K Jaya Krisnaa*
<br/>
Saveetha Engineering College, Chennai · IEEE conference format · 8 pages · 4 figures · 4 tables · 17 references

[![Read the paper](https://img.shields.io/badge/📄%20Read%20the%20paper-PDF-E63946?style=for-the-badge)](https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection/raw/main/paper/IoT-Botnet-Indicators-Paper.pdf)
[![Status](https://img.shields.io/badge/Status-Submitted%20%C2%B7%20Under%20Review-orange?style=for-the-badge)]()

</div>

> **Preprint.** This is the submitted version of a paper that is under peer review. It may change before publication.

<details>
<summary><b>📝 Abstract</b></summary>

<br/>

Internet of Things (IoT) botnets are usually detected through known command-and-control (C2) infrastructure, scanning behaviour or attack traffic. Threat-intelligence reports from 2026 describe families that resolve C2 addresses through blockchain name services and turn compromised devices into relays for other victims. Before asking whether such indicators help, we ask which telemetry can observe them and how a pipeline should record what it cannot measure. A per-source availability analysis shows that connection logs leave five of sixteen features undefined and two approximable only by proxies; a Zeek bundle regenerated from packet captures leaves only one, which needs plaintext inspection. A value no log can supply is stored as absent, and a group without measured values yields an insufficient-telemetry verdict; structural zeros still pass, and 368 of 735 C2-labelled windows were called benign. On 12 IoT-23 captures, scored on the device address each capture documents (3,828 windows), no logged host name matched a listed gateway in the 70 windows that carried one, 61 of them from a benign device, as the captures' age predicts. On a synthetic track the conventional base set already reaches the recall ceiling set by the generator's label noise, so at the 1% false-positive budget the experiment had almost no headroom and only demonstrates the evaluation protocol. The rules are not fit for alerting: on two benign devices they alerted on 36 of 61 and 85 of 147 windows. The learned models, checked post hoc there, raised 0 to 4 false alarms in 82 scorable windows of 208.

</details>

<details>
<summary><b>🔖 Cite this work</b></summary>

```bibtex
@unpublished{jasphin2027iotbotnetindicators,
  title  = {Evaluating Blockchain Name-Resolution and Victim-Relay Indicators
            for IoT Botnet Detection},
  author = {Jasphin, Jaba E. T. and Panimalar, S. P. and R, Shivraj and
            Madhuri, Ganji Muni and Krisnaa, R. K. Jaya},
  note   = {Submitted, under review},
  year   = {2027}
}
```

</details>

---

## 🌟 Project Overview

Threat-intelligence reports from 2026 (Nokia Deepfield & Comcast, NICT Japan, CNCERT & Qi'anxin X Lab) describe IoT botnet families that **look up their command-and-control address in blockchain name services** through third-party RPC gateways, and that **turn infected devices into relays** for other victims. Both behaviours remove the stable domain name that classic detection relies on.

Before asking whether such indicators *help*, this project asks **which telemetry can observe them**, and builds a pipeline that records what it cannot measure instead of inventing zeros.

> 🎓 **Guide:** Ms. Jaba Jasphin E T · **Co-guide:** S.P. Panimalar
> 🏛️ **Institution:** Saveetha Engineering College, Chennai — B.E. CSE (Internet of Things)
> 📅 **Academic Year:** 2026–2027 (Final-year project)
> 📄 **Paper:** IEEE-format conference paper, submitted and under review

### 🎯 Research Question

> Do blockchain-resolution and victim-relay feature groups improve IoT botnet detection beyond conventional infection and payload features, at a fixed false-positive budget?

The question is posed as an **evaluation, not an assertion**: a null result is reported as the finding.

---

## ✨ Feature Highlights

<details>
<summary><b>📡 Per-source feature availability</b></summary>

- 16 device-window features in 4 groups: **infection, payload, resolution, relay**
- For every telemetry source, each feature is *computable*, *proxy* or *unavailable*
- A Zeek `conn.log` leaves **5 of 16 undefined** and 2 as proxies
- A **Zeek bundle** (conn + dns + http + ssl) regenerated from packet captures leaves only **1** undefined

</details>

<details>
<summary><b>🧮 Absent-versus-zero discipline</b></summary>

- A value a source cannot supply is stored as **null**, never 0
- A feature group with no evaluable rule yields **INSUFFICIENT_TELEMETRY**, never "benign"
- Confidence = fired rules ÷ rules that *could* be evaluated in that window

</details>

<details>
<summary><b>⚖️ Transparent 7-rule detector</b></summary>

- Every alert shows the rule that fired, its value and its threshold
- Severity (LOW / MEDIUM / HIGH) and confidence are kept separate
- One rule table shared by the research harness and the review prototype, checked at runtime

</details>

<details>
<summary><b>🧪 Leakage-aware evaluation protocol</b></summary>

- Device-grouped train / validation / test splits — no device in two partitions
- Thresholds calibrated on validation to a **1% false-positive budget**, then locked
- Device-level paired bootstrap (1,000 resamples) for every recall difference
- Real (IoT-23) and synthetic tracks are **never pooled**; post-hoc analyses are labelled post-hoc

</details>

<details>
<summary><b>🖥️ Local review prototype</b></summary>

- Starlette dashboard on `127.0.0.1:8000` with **Admin / Analyst / Viewer** roles
- Upload authorised logs → windows → verdicts → alerts with evidence → triage lifecycle
- Salted device pseudonyms · CSRF tokens · rate limiting · append-only audit trail
- Makes **no outbound network calls** (enforced by a test that scans the code)

</details>

---

## 🏗️ Architecture

<div align="center">

![Architecture](img/architecture.png)

*Logs → 300 s device windows → one detection engine with a shared rule table → review prototype (local) and research harness (offline)*

</div>

### 🔄 How one device window is judged

```mermaid
flowchart LR
    A[📄 Authorised log<br/>conn · dns · http · ssl] --> B[⏱️ 300 s device window]
    B --> C[🧮 16 features<br/>missing = null]
    C --> D{🚦 Coverage gate<br/>any group blind?}
    C --> E[⚖️ 7 rules vote]
    E -->|a rule fired| F[🚨 Suspicious pattern<br/>needs analyst review]
    E -->|nothing fired| D
    D -->|yes| G[❔ INSUFFICIENT_TELEMETRY]
    D -->|no| H[✅ Benign / no alert]
    F --> I[🗂️ Evidence · severity · confidence<br/>→ triage queue]
```

### 🧩 System Components

| Component | Path | Purpose |
|-----------|------|---------|
| **Schema** | `src/schema/` | Single source of truth for every column and per-source feature availability |
| **Ingest** | `src/ingest/` | Zeek conn.log, flow CSV, NetFlow, firewall and Zeek-bundle adapters |
| **Features** | `src/features/` | Device-window assignment and feature derivation (app-layer logs included) |
| **Detection** | `src/detection/` | Coverage gate, 7 rules, category, severity, confidence |
| **Models** | `src/models/` | Rule baseline, Random Forest, XGBoost |
| **Evaluation** | `src/evaluate/` | Splits, threshold calibration, metrics, bootstrap, incremental-value study |
| **Alerts** | `src/alerts/` | Evidence, 24 h de-duplication, review lifecycle |
| **Web app** | `src/api/` | Dashboard, upload, triage, reports, audit |
| **Storage / Auth / Audit** | `src/storage/`, `src/auth/`, `src/audit/` | SQLite, PBKDF2 passwords, RBAC, append-only audit |
| **Tests** | `tests/` | 825 unit tests in 35 modules |

<details>
<summary><b>📐 UML & data-flow diagrams</b></summary>

<div align="center">

| Use Case | Class Diagram |
|----------|---------------|
| ![Use case](img/use-case.png) | ![Class](img/class-diagram.png) |

| Sequence — upload & analysis | Data Flow — Level 1 |
|------------------------------|---------------------|
| ![Sequence](img/sequence-upload.png) | ![DFD](img/dfd-level1.png) |

</div>
</details>

---

## 📊 Key Results

<div align="center">

| Feature availability by source | Engine verdicts on real IoT-23 traffic |
|--------------------------------|----------------------------------------|
| ![Availability](img/feature-availability.png) | ![Verdicts](img/real-track-verdicts.png) |

| False alarms on a benign Amazon Echo | Synthetic incremental value (Track B) |
|--------------------------------------|---------------------------------------|
| ![Echo](img/echo-ratio.png) | ![Synthetic](img/synthetic-incremental.png) |

</div>

| Finding | Result |
|---------|--------|
| **Telemetry** | conn.log: 5 of 16 features undefined · Zeek bundle: 1 undefined |
| **Real traffic** (12 IoT-23 captures, 3,828 device windows) | No logged host name matched a listed gateway in the 70 windows that carried one — expected, since the captures (2018–19) predate the technique |
| **Coverage gate limit** | 368 of 735 C2-labelled windows were called benign: structural zeros still pass the gate |
| **Synthetic track** | Base recall 0.876 = the label-noise ceiling, so adding the novel groups (+0.002, 95% CI [0.000, 0.008]) could not show a gain. *Synthetic — not real-world performance.* |
| **False alarms** | The rules alerted on **36 of 61** (Amazon Echo) and **85 of 147** (Philips Hue) benign windows — mostly the relay rule firing on ordinary near-symmetric traffic |

> 📌 **Bottom line:** the pipeline measures honestly what current logs can and cannot see. It is a demonstrator of coverage-gated alerting, **not** a deployable detector yet.

---

## 📸 Screenshots

<div align="center">

| Sign-in | Dashboard Overview |
|---------|--------------------|
| ![Login](img/login.png) | ![Overview](img/dashboard-overview.png) |

| Upload Result (CTU-IoT-Malware-Capture-34-1) | Explainable Alert with Evidence |
|----------------------------------------------|---------------------------------|
| ![Upload](img/upload-result.png) | ![Alert](img/alert-detail.png) |

| Detection Rules as Deployed | Reports & Export |
|-----------------------------|------------------|
| ![Detection](img/detection-config.png) | ![Reports](img/reports.png) |

</div>

---

## 📂 Project Structure

```plaintext
IoT-Botnet-Detection/
│
├── 📁 configs/            # default.yaml — every tunable value
├── 📁 src/
│   ├── schema/            # columns, groups, per-source availability
│   ├── ingest/            # Zeek / CSV / NetFlow / firewall / Zeek-bundle adapters
│   ├── features/          # windowing + feature derivation
│   ├── detection/         # coverage gate, rules, severity, confidence
│   ├── models/            # rule baseline, Random Forest, XGBoost
│   ├── evaluate/          # splits, calibration, bootstrap, experiments
│   ├── alerts/            # evidence, dedup, lifecycle
│   ├── api/               # Starlette dashboard + JSON API
│   ├── storage/ auth/ audit/
│   └── reports/
├── 📁 scripts/            # init_db, create_user, run_server, ingest_file, run_pipeline, run_zeek …
├── 📁 tests/              # 825 unit tests
├── 📁 docs/               # methodology, feature catalogue, data provenance, limitations
├── 📁 results/            # evaluation reports (JSON) and tables
├── 📁 img/                # README banner, figures and screenshots
├── 📁 paper/              # the research paper (PDF, under review)
├── 📄 requirements.txt · pyproject.toml · Dockerfile · docker-compose.yml
└── 📄 README.md
```

---

## 🛠️ Tech Stack

| Category | Technologies |
|----------|-------------|
| **Language** | Python 3.12+ (results produced with 3.13) |
| **Data / ML** | pandas · NumPy · scikit-learn (Random Forest) · XGBoost |
| **Network telemetry** | Zeek 8.0 (conn, dns, http, ssl logs) · IoT-23 dataset |
| **Web** | Starlette · Uvicorn · Jinja2 · itsdangerous |
| **Storage** | SQLite (no ORM) |
| **Testing** | unittest — 825 tests |

---

## 📦 Installation & Setup

### 1️⃣ Clone

```bash
git clone https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection.git
cd Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection
```

### 2️⃣ Virtual environment

```bash
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

### 3️⃣ Run the tests

```bash
python -m unittest discover -s tests
```

### 4️⃣ Start the dashboard

```bash
python -m scripts.init_db
python -m scripts.create_user --username admin --role Admin
python -m scripts.run_server            # http://127.0.0.1:8000
```

> Set `PRODUCT_SESSION_SECRET` in your environment, or sessions end whenever the server restarts.

---

## 🚀 Quick Start

```
1️⃣  Sign in     →  http://127.0.0.1:8000/login
2️⃣  Upload     →  an authorised Zeek conn.log, flow CSV, NetFlow or firewall log
3️⃣  Review     →  verdicts per 5-minute device window, alerts with the rules that fired
4️⃣  Triage     →  Open → Investigating → Benign / Confirmed suspicious → Closed
5️⃣  Report     →  CSV / JSON export, each carrying the review banner
```

---

## 🔒 Scope & Ethics

- ✅ Reads only log files placed in the authorised input folder or uploaded by a signed-in user
- ✅ Public, already-captured traffic (IoT-23) and locally generated synthetic data only
- ❌ Never scans, probes or connects to any device; makes no outbound network calls
- ❌ No live blockchain / RPC lookups, no relays, no malware execution
- ⚠️ Datasets, captures and the product database are **not** in this repository (`data/` is git-ignored)

---

## 👥 Authors & Contributors

<div align="center">

<table>
<tr>

<td align="center" width="240">
<a href="https://github.com/ShivrajRajasekaran">
<img src="https://avatars.githubusercontent.com/ShivrajRajasekaran?v=4" width="115" height="115" style="border-radius:50%;"/>
</a>
<br/><br/>
<b>Shivraj R</b>
<br/>
<sub>🚀 Project Lead & Developer</sub>
<br/><br/>
<a href="https://github.com/ShivrajRajasekaran">
<img src="https://img.shields.io/badge/GitHub-ShivrajRajasekaran-181717?style=flat-square&logo=github&logoColor=white"/>
</a>
</td>

<td align="center" width="240">
<a href="https://github.com/Munimadhuriganji">
<img src="https://avatars.githubusercontent.com/Munimadhuriganji?v=4" width="115" height="115" style="border-radius:50%;"/>
</a>
<br/><br/>
<b>Ganji Muni Madhuri</b>
<br/>
<sub>🔬 Research & Documentation</sub>
<br/><br/>
<a href="https://github.com/Munimadhuriganji">
<img src="https://img.shields.io/badge/GitHub-Munimadhuriganji-181717?style=flat-square&logo=github&logoColor=white"/>
</a>
</td>

<td align="center" width="240">
<img src="https://img.shields.io/badge/-RK-1F4E79?style=for-the-badge" height="40"/>
<br/><br/>
<b>R K Jaya Krisnaa</b>
<br/>
<sub>🧪 Testing & Evaluation</sub>
</td>

</tr>
</table>

### 🎓 Academic Guidance

| Role | Name | Institution |
|------|------|-------------|
| Guide | **Ms. Jaba Jasphin E T** | Saveetha Engineering College |
| Co-guide | **S.P. Panimalar** | Saveetha Engineering College |

</div>

---

## 📄 License

Released under the **MIT License** — see [LICENSE](LICENSE).

---

## 🙏 Acknowledgments

<div align="center">

| Contribution | Source |
|-------------|--------|
| Real IoT traffic | **IoT-23** — Stratosphere Laboratory, Czech Technical University |
| Network telemetry | **Zeek** network security monitor |
| Threat intelligence | Nokia Deepfield & Comcast · NICT (NICTER) · CNCERT & Qi'anxin X Lab |
| ML libraries | scikit-learn · XGBoost |
| Institution | **Saveetha Engineering College**, Chennai |

</div>

---

<div align="center">

<img src="img/banner.svg" width="60%"/>

**⭐ Star this repository if it helped your research!**

*Saveetha Engineering College · Chennai, India 🇮🇳*

[🐛 Report Bug](https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection/issues) · [💡 Request Feature](https://github.com/ShivrajRajasekaran/Evaluating-Blockchain-Resolution-and-Victim-Relay-Indicators-for-IoT-Botnet-Detection/issues)

</div>
