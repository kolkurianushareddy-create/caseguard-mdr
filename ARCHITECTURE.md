# Architecture and contracts

## Components
- `core/models.py`: immutable Alert and Event dataclasses; required fields and timezone normalization.
- `core/ingestion.py`: `load_records(path, parser, unique)` validates an array, rejects malformed records and duplicate IDs; `load_demo()` returns `(alerts, events)`; `related_events(alert, events, hours=24)` selects case + host and ±24 hours of the alert.
- `core/process_tree.py`: `process_forest(events)` returns roots and warnings; `flatten(forest)` produces display rows. Process identity is `(host, process_id)`; `pid` is display metadata only. Earliest duplicate instance is retained; missing parents become roots; cycles are broken.
- `core/ioc_analyzer.py`: `load_intel()` loads reference list; `correlate(events, intel)` returns `observed`, `invalid`, `matches`. Exact normalized values, never network requests.
- `core/investigation.py`: `investigate(alert, events, intel)` returns alert, timeline, process_tree, iocs, findings, mitre, assessment, gaps. Findings include ID, type, description, evidence IDs, strength, kind and optional technique association. This function does not set verdicts.
- `core/mitre_mapper.py`: `map_findings(findings)` resolves local technique metadata and links.
- `core/triage.py`: `assess(findings)` returns score, severity, action, contributions, disclaimer. See README for weights.
- `database/db.py`: `Repository` owns SQLite initialization, case reads, notes, decisions, transitions and audit records. `transition(case_id, status, justification, verdict=None, evidence_ids=())` validates lifecycle, justification and evidence membership and commits atomically.
- `core/report_generator.py`: `report(repo, case_id, result)` builds JSON-safe report payload; `to_json`, `to_markdown` and `to_html` serialize it. HTML escapes all text.
- `app.py`: Streamlit presentation and forms; uses core/repository APIs, no independent triage logic.

## Data format
Alert: `case_id`, `alert_id`, `title`, `timestamp`, `host`, `user`, `severity`, `description`.
Event: required `event_id`, `case_id`, `timestamp`, `host`, `user`, `category`, `description`; optional `event_code`, `process`, `process_id`, `parent_id`, `pid`, `ip`, `domain`, `sha256`, `context`. This is a project-specific normalized schema, not raw Windows logs. UTC is normalized at parse time.
Indicator: `type` (ip, domain, sha256), `value`, `description`, `confidence`, `source`, `last_reviewed`. Reference data is synthetic. Exact matching is used; no subnet or suffix wildcard rules.

## SQLite design
`cases` contains the original alert JSON and the current status/verdict. `events` has globally unique event IDs and a case FK. `notes`, `decisions`, and `audit` have case FKs and timestamps. Decisions store justification and selected evidence IDs. Derived analysis is recomputed from stored demo and imported events on demand; it is not stored as a separate table. Schema uses parameterized mutations and foreign keys. Seeding uses INSERT OR IGNORE and does not reset analyst decisions. No schema migration framework is included; future schema changes must be explicit and preserve user data.

## State machine
- New → Under Investigation
- Under Investigation → Awaiting Evidence / Escalated / Closed
- Awaiting Evidence → Under Investigation / Escalated / Closed
- Escalated → Under Investigation / Closed
- Closed → no transitions

Every transition requires a 10–4000 character justification. Escalation requires valid case evidence IDs. Closure requires a human-selected verdict. A verdict is committed only at closure. No containment or escalation notification is executed. Notes and decisions are retained after closure. Audit history is application-level and not tamper-proof.

## Reasoning boundaries
The severity calculation is intentionally simple and explainable. Observed telemetry and conclusions remain distinct. A single rule, an IoC match, or a lack of matches does not establish compromise or safety. All MITRE mappings are suspected associations. The UI should always preserve this wording. A human makes the final decision. No real artifacts, live external lookups, or offensive behavior are involved.

## v2 additions
- `core/imports.py`: parse_upload validates normalized UTF-8 CSV/JSON, at most 1 MiB/1000 rows, exact fields, unique IDs and case/host/time window. `Repository.import_events` validates scope again and inserts atomically with an audit record; duplicate IDs roll back the transaction. Closed cases cannot receive imports. No schema change.
- `core/visualization.py`: process_chart builds a Plotly figure from the validated forest.
- `.streamlit/config.toml`: dark theme and localhost binding.
- Findings carry process-instance subjects for scoped authorization. Confidence weights and overlapping chain suppression are implemented in triage.py.

## v3 advanced modules

- `core/pivot.py`: indexes normalized observed indicators from the existing case-scoped `investigate` results, retaining originating event IDs and timestamps. `pivot(index,kind,value)` validates and normalizes the search; `shared(index)` returns indicators observed in multiple case IDs. No changes to scoring.
- `core/exposure.py`: `load_exposure()` returns fictional inventory and vulnerability reference lists. `evaluate(host,inventory,catalog)` performs case-insensitive host/product matching and four-component numeric version comparison, with explicit unknown/outside/no-reference states. This is not a general package-version or CVE scanner.
- `evidence_requests` table: additive migration, case FK, question, timestamps, Open/Resolved status, resolution and JSON list of evidence IDs. Repository request and resolution methods use immediate transactions and add audit entries; resolve requires same-case evidence; closed cases cannot mutate requests. Closure guard rejects definitive closure with open requests.
- Reports derive exposure at export time and append the persistent evidence request records; these remain mutable application records, not a forensic snapshot or tamper-proof ledger.

## V4 advanced investigation modules

`core/advanced.py` exposes `hunt`, `scope`, `playbook` and `soc_metrics`. Hunts filter validated case timelines using enumerated templates, exact normalized indicators, optional host/user/category and UTC time bounds. Saved hypotheses, filters and result snapshots live in `hunt_history`. Scope links only unique same-host process-instance references with valid temporal ordering; shared indicators remain leads, not attribution or confirmed impact. Playbooks are derived from evidence categories and deduplicated by action title. `response_actions` tracks proposed → approved/declined → simulated complete/declined with justification and case-scoped evidence. No real response is executed.

`Repository.import_events` optionally accepts the original bytes and filename. The bytes are parsed again and checked against the normalized events; insertion and SHA-256 metadata recording are atomic. `evidence_files` stores the digest, basename, byte count, time and event IDs. `evidence_checks` records later hash comparisons. Source bytes are not stored. Verification may append audit history even when a case is closed, without changing the original evidence or verdict. Old imports cannot be fingerprinted retroactively.

`core.advanced.soc_metrics` calculates mean hours from alert time to first recorded Under Investigation, Escalated and Closed decisions. Missing, negative and future intervals are excluded; sample counts are returned. False-positive share excludes pending/inconclusive cases. Resolution SLA uses closure time for closed cases and current age for open ones. All metrics are training-only. The four new tables are created idempotently without altering v3 tables. Report exports include scope, response actions and file integrity records. No STIX export is included.
