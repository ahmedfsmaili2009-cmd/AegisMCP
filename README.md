# AegisMCP (Local Network Triage Lab)

Offline Windows desktop application for ranking network flows, comparing machine learning models under a fixed review budget, and inspecting local evidence through the Model Context Protocol (MCP).

**Portfolio & Live Showcase** — [ahmed-smail.me](https://ahmed-smail.me/)

---

## Overview

AegisMCP explores a practical constraint in network security. If an analyst has time to inspect only 20 connections, which ones should appear first? The application ranks flows on the local CPU and measures how many labelled malicious flows enter the review queue. A separate blind review workflow records the analyst's decisions before revealing the labels.

I developed AegisMCP independently to apply concepts from the AI for Cybersecurity Specialization from Johns Hopkins University on Coursera. I applied its machine learning coursework by comparing three models on the same test captures, its network anomaly detection material by examining timing patterns in Zeek logs, and its model evaluation techniques by testing what changes when byte counts are missing.

---

## Key Features

- **Review Queue Comparison** — Compare logistic regression, random forest and a multilayer perceptron at review limits of 5, 10, 20 and 50 flows.
- **Local Data Import** — Import labelled CSV or Zeek records for evaluation, or rank unlabelled flows without assigning accuracy scores.
- **Blind Review** — Record a decision for every queued flow before revealing the labels. The application marks repeated attempts on revealed data as practice.
- **Behavior & Visibility** — Inspect connection timing and evidence quality through static files, incremental updates or synthetic replay.
- **Privacy Gateway** — Keep private analysis local. Optional general help uses predefined topics in a separate session after the private workspace closes.

[View Application Screenshots](docs/screenshots/README.md)

---

## Architecture & Module Breakdown

| Module | Responsibility |
| :--- | :--- |
| `desktop.py` | Launches the Windows desktop application. |
| `src/aegis_app/` | Provides the PyQt6 interface, review controls and connection settings. |
| `src/aegis/custom_data.py` | Validates custom datasets and handles evaluation splits. |
| `src/aegis/behavior.py` | Examines timing, peer activity and evidence quality separately from model rankings. |
| `src/aegis/mcp_tools.py` | Exposes five read-only investigation tools over local evidence. |
| `src/aegis/privacy.py` | Enforces outbound request policy and checks approval scope. |
| `metrics.csv` | Records 48 aggregate results from the public IoT-23 reference study. |

The ranking models run locally. Optional language model providers and external MCP connections start disabled and do not score private flows.

---

## Reference Evaluation

The random forest trained on IoT-23 captures 8 and 20. On capture 44, 26 of 237 flows were labelled malicious. Using the original fields produced the following results.

| Review limit | Malicious flows in queue | Benign flows in queue | Precision | Recall |
| ---: | ---: | ---: | ---: | ---: |
| 5 | 5 | 0 | 100% | 19.2% |
| 10 | 10 | 0 | 100% | 38.5% |
| 20 | 18 | 2 | 90% | 69.2% |
| 50 | 26 | 24 | 52% | 100% |

With only 20 reviews, even a perfect ranking would miss six of the 26 malicious flows. The random forest missed eight. Two of those misses therefore came from the ranking. Increasing the queue to 50 added eight malicious flows and 22 benign ones.

When I masked both byte-count fields at inference and substituted training medians, the same model placed 19 malicious flows in the first 20. That single result does not establish a general benefit from dropping those fields.

The evaluation uses historical captures. In capture 44, 143 of 237 rows matched a training feature pattern. A labelled flow does not establish a security incident, and results on a new network may differ.

[View Reference Results](metrics.csv) · [IoT-23 Dataset](https://doi.org/10.5281/zenodo.4743746) · [Verification Report](TEST_REPORT.md)

---

## Dependencies & Setup

From Windows PowerShell with Git and Python 3.14 x64 installed, run the following commands.

```powershell
git clone https://github.com/ahmedfsmaili2009-cmd/AegisMCP.git
cd AegisMCP
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt -r requirements-mcp.txt -r requirements-desktop.txt
.\.venv\Scripts\python.exe -I -B -X utf8 desktop.py
```

Select **Run Offline Demo**, open **Results**, and change the review budget from 20 to 50. The bundled synthetic demo runs without a provider account, API key or IoT-23 download. Its results differ from the public reference study above.

For unlabelled CLI scoring after IoT-23 reference setup, run:

```powershell
.\.venv\Scripts\python.exe -I -B run.py score --input fixtures/unlabelled.csv
```

The input CSV uses UTF-8, dash (`-`) for missing values, the 8 columns shown in `fixtures/unlabelled.csv`, up to 10,000 rows and 2.5 MB. It ranks at most 50 rows without inventing accuracy metrics or training on user data.

### Notes, Attribution & Limitations

- To remove the local environment, close the app, preserve any private outputs, and delete `.venv` (and disposable `data/cache` if desired).
- The reference study uses filtered, scored and aggregated IoT-23 data from S. Garcia, A. Parmisano and M. J. Erquiaga, Stratosphere Laboratory, CTU, 2020, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- This software includes PyQt6 (GPLv3), Qt 6 (LGPLv3), NumPy/SciPy/scikit-learn/pandas (BSD-3), and MCP SDK (MIT); see `packaging/LICENSES/NOTICES.txt`.
- I used Antigravity for AI-assisted development, testing, packaging and documentation. This independent project has no institutional endorsement.

---

## Academic Verification

- **AI for Cybersecurity Specialization — Johns Hopkins University** · [View Official Certificate](https://coursera.org/verify/specialization/STO0C0OA4OMP)
- **Coursework** · [Three-course specialization on Coursera](https://www.coursera.org/specializations/ai-for-cybersecurity) · Completed December 24, 2026
- **Full Portfolio Context** · [https://ahmed-smail.me](https://ahmed-smail.me/)
