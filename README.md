# CaseGuard | MDR Investigation & Threat Hunting

[![Backend Tests](https://github.com/kolkurianushareddy-create/caseguard-mdr/actions/workflows/tests.yml/badge.svg)](https://github.com/kolkurianushareddy-create/caseguard-mdr/actions/workflows/tests.yml)

CaseGuard is a local, educational Managed Detection and Response (MDR) analyst workspace for investigating existing endpoint alerts. It reconstructs security events, correlates evidence, supports human-reviewed triage and escalation, and records investigation and response-planning decisions.

**Independent portfolio project — not a Sophos product or integration.** All included alerts, endpoint events, threat intelligence and software vulnerability references are synthetic. No live monitoring, malware execution, actual response execution or external reputation queries are performed.

## Problem and approach

An alert is not a verdict. Analysts must establish what was observed, what remains uncertain, whether an alert warrants escalation, and what response is appropriate. CaseGuard combines normalized endpoint records and local reference intelligence into an explainable investigation workflow. Unlike SentinelMesh (AI-based network threat detection), CaseGuard emphasizes post-alert investigation, analyst-led hunting, case management and simulated response planning.

## Capabilities

| Area | Implementation |
|---|---|
| Investigation | Case/host/time-scoped log ingestion, timeline, interactive process hierarchy and evidence-linked findings |
| Threat intelligence | Exact IP/domain/SHA-256 correlation, confidence-based scoring, cross-case indicator pivots, MITRE ATT&CK context |
| Exposure | Offline fictional vulnerability catalog and software version matching; exposure is not proof of exploitation |
| Threat hunting | Read-only templates and filters, saved hypotheses, historical result snapshots and JSON exports |
| Incident scope | Explicit process references, observed endpoints/users, shared-indicator leads, hypotheses and evidence gaps |
| Response planning | Evidence-linked playbooks, analyst approval/decline, simulated completion, audit history |
| Evidence management | Validated CSV/JSON imports, evidence requests, SHA-256 import fingerprints and subsequent comparisons |
| Case management | SQLite persistence, notes, human verdicts, escalation, closure safeguards |
| SOC analytics | Mean time to triage/escalate/resolve, backlog, false-positive share and configurable training SLA |
| Reporting | Markdown, JSON and escaped standalone HTML reports |

## Architecture

```mermaid
flowchart TD
    A[Existing alerts and normalized training telemetry] --> B[Ingestion and case isolation]
    B --> C[Investigation engine]
    C --> D[Evidence, process links, IoCs and ATT&CK]
    D --> E[Explainable severity and evidence gaps]
    D --> F[Read-only hunts and incident scope]
    E --> G[Human analyst workspace]
    F --> G
    G --> H[Response planning and evidence requests]
    G --> I[SQLite case and audit history]
    B --> J[SHA-256 import fingerprints]
    J --> I
    H --> I
    I --> K[SOC analytics and incident reports]
```

**Stack:** Python, Streamlit, SQLite, Pandas, Plotly, Pytest; JSON/CSV training data. The investigation modules do not depend on Streamlit.

## Run locally (Windows)

Install Python 3.11–3.13 and open the directory containing `app.py` in VS Code. The backend was tested using Python 3.13.5. Internet access is required for dependency installation, not for the investigation workflow.

```powershell
.\setup_windows.bat
.\test_windows.bat
.\run_windows.bat
```

Open `http://localhost:8501` if the browser does not open automatically. Use Ctrl+C to stop the server. For other platforms:

```bash
python -m venv .venv
# Activate the environment for your platform, then:
python -m pip install -r requirements.txt
python -m pytest -q
python -m streamlit run app.py
```

The SQLite database `caseguard.sqlite3` is created locally. It is excluded from Git. To preserve prior data, stop both versions, back up the v3 database, and copy it into the v4 project root before launching v4. Initialization adds new tables without replacing existing case records. Existing imported events do not have retroactive source-file fingerprints. Keep a clean database for the following demonstration, or adapt the steps to the existing case status.

## Demonstration scenarios

| Case | Initial alert | Example investigation focus | Default recommended severity |
|---|---|---|---|
| CG-001 | Suspicious PowerShell execution | Process chain and synthetic IP match | High |
| CG-002 | Potential ransomware | Unusual file renames and impact verification | Critical |
| CG-003 | Phishing-related endpoint activity | Attachment/process evidence and indicator pivot | High |
| CG-004 | Possible credential compromise | Authentication history and missing MFA evidence | Medium |
| CG-005 | Administrative script alert | Approved maintenance and potential false positive | Low |

These are heuristic recommendations, not ground-truth verdicts or measures of detection accuracy.

### Suggested demo

1. **Threat hunting:** enter a hypothesis, choose Office to PowerShell and run/save the hunt. Inspect matching events and export the JSON snapshot.
2. **Incident investigation:** open CG-001, review evidence, timeline, IoCs and Scope & cause. Use Analyst decisions to move the case to Under Investigation and then Escalated with supporting event IDs and justification.
3. **Response plan:** open CG-002 and propose an evidence-backed action. Approve it with a reason, then record a simulated completion. No command runs against an endpoint.
4. **Evidence integrity:** in CG-004 (open case), download the sample MFA follow-up evidence, import it under Analyst decisions, then compare the same file in Evidence integrity. A byte-modified copy should show a mismatch. If already imported before v4, use a fresh database or another new valid sample; duplicate imports are rejected.
5. **Evidence requests:** create an MFA question for CG-004, document the imported evidence and resolve the request. The sample confirms that the MFA outcome is unavailable; it does not verify user authorization.
6. **Cross-case pivot:** import the supplied sample in CG-003 and search for `review.invalid` in Indicator pivot. A shared domain warrants review but does not prove a common attacker.
7. **SOC analytics:** inspect metrics after making case decisions. Download analytics JSON and review the eligible sample counts. Export an incident HTML report and restart to verify persistence.

## Design principles and limitations

- Scores are transparent heuristics, not calibrated probabilities; original alert severity is retained. See ARCHITECTURE.md for scoring rules.
- Human analysts decide verdicts; the tool never automatically executes remediation.
- Hunts search only available case-scoped telemetry, not a live fleet or arbitrary SQL. Saved results are snapshots, not refreshed automatically.
- Scope describes observed entities and explicitly referenced process relationships. Root cause and causal links require further evidence; shared indicators do not prove compromise.
- File fingerprints compare exact uploaded bytes with a stored hash. The original bytes are not retained; a hash match is not proof of origin, authenticity or a tamper-proof chain of custody.
- SOC durations are measured from synthetic alert time to first recorded triage/escalation/closure. Missing or negative intervals are excluded. The false-positive share denominator is definitive true/false-positive verdicts (not a statistical classifier false-positive rate). SLA is a configurable training resolution target, not an operational commitment.
- The offline vulnerability catalog is fictional; no live CVE intelligence is claimed.
- No enterprise authentication, multi-tenant isolation, production forensic storage, live monitoring, or STIX export is provided.

## Verification

Run `python -m pytest -q`. See TEST_RESULTS.md for actual test evidence and verification gaps. The v4 backend has been tested; the v4 Streamlit browser interface requires local smoke testing.

## Repository structure

```text
app.py              Streamlit analyst workspace
core/               Investigation, hunting, scoring, exposure, reporting
database/          SQLite repository and additive schema
data/              Synthetic scenarios and example imports
tests/             Automated backend regression tests
.streamlit/         Local UI theme and localhost configuration
ARCHITECTURE.md     Design and logic reference
INTERVIEW_GUIDE.md   Technical explanation and interview preparation
TEST_RESULTS.md     Verification record
```

Built with AI-assisted development; the application is an independent educational demonstration. No enterprise performance or detection accuracy claims are made.




## Application Screenshots

### MDR Investigation Dashboard
![Dashboard](screenshots/dashboard.png)

### Investigation Console
![Investigation Console](screenshots/image.png)

### Security Investigation Workspace
![Investigation](screenshots/Screenshot%202026-12-02%20204244.png)

### Advanced Investigation View 1
![Investigation View 1](screenshots/Screenshot%202026-12-03%20073306.png)

### Advanced Investigation View 2
![Investigation View 2](screenshots/Screenshot%202026-12-03%20073315.png)

### Advanced Investigation View 3
![Investigation View 3](screenshots/Screenshot%202026-12-03%20073325.png)

### Advanced Investigation View 4
![Investigation View 4](screenshots/Screenshot%202026-12-03%20073334.png)