# CaseGuard interview guide

## Explain the project in 45 seconds
CaseGuard is a local educational incident investigation console that models the work of an MDR analyst after an endpoint alert is received. It correlates normalized simulated events by case, endpoint and time window, reconstructs process relationships, matches observed indicators against a local synthetic reference list and generates explainable severity recommendations. An analyst reviews the evidence, records a verdict or escalates a case with supporting events. SQLite retains case history and the app exports investigation reports. SentinelMesh focuses on AI-powered network threat detection; CaseGuard focuses on post-alert investigation and human decision-making.

## Architecture
JSON or CSV training events → validated Event objects → SQLite → case-scoped investigation → process forest and IoC correlation → MITRE context and severity → Streamlit analyst workspace → recorded decisions and reports.

## Questions
- What is MDR? Managed Detection and Response: security monitoring, investigation and response delivered as a service. CaseGuard simulates a small part of its analyst workflow.
- Why process instance IDs? Numeric PIDs may be reused; host and instance IDs help distinguish different executions. A tree is evidence of process relationships, not proof of maliciousness.
- What is an IoC? An observable indicator, such as an IP, domain or digest associated with suspicious activity. Exact local matching provides context but no match does not prove safety.
- How is severity calculated? Each evidence category is capped. Synthetic IoC strength contributes 1–3 points, overlapping Office and attachment chains count once, and an approved change can zero only the relevant Office-shell finding. Scores 0–1 Low, 2–3 Medium, 4–6 High, 7+ Critical. These are heuristics, not probabilities.
- Why did phishing change from Critical to High? The Office-shell and attachment execution findings shared a process event. Counting them both as independent evidence inflated the score; v2 avoids this.
- How are false positives handled? The analyst checks authorization and corroborating events, then records a justified classification. The app does not automatically close a case.
- How are inconclusive incidents handled? Request additional evidence, e.g. identity and MFA context for a suspicious login.
- What is MITRE ATT&CK? A knowledge base of adversary techniques. Associations in this project are suspected, not confirmed behavior.
- What is an escalation? An application-local change in case status requiring supporting event IDs and justification. No external ticket or actual remediation occurs.
- How does persistence work? Parameterized SQLite transactions commit status, decisions and audit entries. Imports are validated and atomic; duplicate IDs cause rollback.
- Why no AI? Transparent deterministic rules are explainable and appropriate for a small training workflow; an analyst retains the final decision.
- Limitations? Synthetic data, limited event types, heuristic severity, local reference indicators, no native Windows ingestion, live vulnerability feeds, real endpoint response or enterprise authentication. v2 UI needs local verification.

## Advanced v3 questions

**What is an indicator pivot?** Normalize an observed indicator and find related case timelines containing the exact value. Retain event references, host and timestamps. Shared infrastructure or benign services can produce overlaps, so this is a lead rather than attribution.

**How is vulnerability exposure different from exploitation?** Inventory may match a vulnerable version range, but exploitation requires separate behavioral or forensic evidence. The fictional catalog uses numeric ranges, not live CVEs; unknown versions remain unknown. Exposure never directly changes the incident score.

**How do you handle insufficient evidence?** Create a request for the missing evidence, import normalized events, link a resolution to same-case event IDs and explain residual uncertainty. Definitive closure is blocked while a request is open; inconclusive closure is allowed with justification. Resolving a request does not prove the incident is benign or malicious.

**What makes the migration safe?** An additive `CREATE TABLE IF NOT EXISTS` migration retains the original cases, events, notes and decisions. Tests simulate a v2 database without the new table and confirm that initialization preserves case history. Back up a stopped database before moving versions.

## V4 interview questions

**How is hunting different from detection?** An analyst chooses a hypothesis and queries existing records using bounded filters. A match is a lead, not an automatically generated alert or verdict. CaseGuard stores the query and a result snapshot for reproducibility.

**How do you establish root cause?** Explicit process instance IDs can link recorded execution and subsequent events. Chronology or a shared domain alone cannot establish causality. The application reports hypotheses and observed entities, not confirmed compromise.

**How is response controlled?** Evidence-derived recommendations become Proposed actions. Human approval is required before marking a simulated action complete. SQLite validates transitions and saves audit entries. No endpoint commands are executed.

**What does SHA-256 prove?** A match indicates that the compared file has the same fingerprint as the original import. It does not prove authenticity or prevent an attacker with database access from changing the stored reference. A whitespace-only change changes the hash. The original bytes must be preserved separately if needed.

**How are SOC metrics computed?** The app measures alert-to-first-triage, alert-to-first-escalation and alert-to-closure durations from persisted timestamps. Missing/negative/future intervals are excluded; sample counts are shown. False-positive share is false-positive verdicts divided by definitive true/false-positive verdicts, not classifier FPR. SLA values are training thresholds only.
