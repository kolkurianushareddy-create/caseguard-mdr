CREATE TABLE IF NOT EXISTS cases (
 case_id TEXT PRIMARY KEY, alert_id TEXT UNIQUE NOT NULL, alert_json TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'New' CHECK(status IN ('New','Under Investigation','Awaiting Evidence','Escalated','Closed')),
 verdict TEXT CHECK(verdict IN ('True Positive','False Positive','Inconclusive')),
 justification TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), event_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_case ON events(case_id);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), timestamp TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), timestamp TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), timestamp TEXT NOT NULL, status TEXT NOT NULL, verdict TEXT, justification TEXT NOT NULL, evidence_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence_requests (
 id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id),
 created_at TEXT NOT NULL, question TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open','Resolved')),
 resolved_at TEXT, resolution TEXT, evidence_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS requests_case ON evidence_requests(case_id,status);
CREATE TABLE IF NOT EXISTS hunt_history (
 id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, hypothesis TEXT NOT NULL,
 filters_json TEXT NOT NULL, results_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS response_actions (
 id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), phase TEXT NOT NULL,
 title TEXT NOT NULL, evidence_json TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('Proposed','Approved','Simulated complete','Declined')),
 justification TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(case_id,title)
);
CREATE TABLE IF NOT EXISTS evidence_files (
 id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), filename TEXT NOT NULL,
 sha256 TEXT NOT NULL, byte_count INTEGER NOT NULL, imported_at TEXT NOT NULL, event_ids_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_checks (
 id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL REFERENCES evidence_files(id), timestamp TEXT NOT NULL,
 observed_sha256 TEXT NOT NULL, matches INTEGER NOT NULL CHECK(matches IN (0,1))
);
