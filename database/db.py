"""SQLite repository. One transaction per mutation, with atomic audit entries."""
import sqlite3,json,hashlib
from contextlib import contextmanager
from pathlib import Path
from dataclasses import asdict
from core.models import Alert,Event,VERDICTS,now
from core.ingestion import load_demo
DEFAULT=Path(__file__).resolve().parents[1]/'caseguard.sqlite3'
TRANSITIONS={'New':('Under Investigation',),'Under Investigation':('Awaiting Evidence','Escalated','Closed'),'Awaiting Evidence':('Under Investigation','Escalated','Closed'),'Escalated':('Under Investigation','Closed'),'Closed':()}

class Repository:
    def __init__(self,path=DEFAULT): self.path=Path(path)
    @contextmanager
    def connection(self):
        conn=sqlite3.connect(self.path,timeout=10);conn.row_factory=sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        try:
            with conn: yield conn
        finally: conn.close()
    def initialize(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        alerts,events=load_demo()
        with self.connection() as c:
            c.executescript(Path(__file__).with_name('schema.sql').read_text(encoding='utf-8'))
            for a in alerts:
                c.execute('INSERT OR IGNORE INTO cases(case_id,alert_id,alert_json,updated_at) VALUES(?,?,?,?)',(a.case_id,a.alert_id,json.dumps(asdict(a)),now()))
            for e in events:
                c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?)',(e.event_id,e.case_id,json.dumps(asdict(e))))
    def cases(self):
        with self.connection() as c: return [dict(r) for r in c.execute('SELECT * FROM cases ORDER BY case_id')]
    def case(self,case_id):
        with self.connection() as c:
            r=c.execute('SELECT * FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if r is None: raise ValueError('Unknown case')
            return dict(r)
    def alert(self,case_id): return Alert.parse(json.loads(self.case(case_id)['alert_json']))
    def events(self,case_id):
        with self.connection() as c: return [Event.parse(json.loads(r['event_json'])) for r in c.execute('SELECT event_json FROM events WHERE case_id=?',(case_id,))]
    def import_events(self,case_id,events, *, raw=None, filename=None):
        from core.ingestion import related_events
        events=list(events)
        if raw is not None:
            from core.imports import parse_upload
            parsed=parse_upload(raw,filename,self.alert(case_id))
            if parsed!=events: raise ValueError("Evidence bytes do not match normalized records")
        if not events or len(events)>1000: raise ValueError('Expected 1–1000 events')
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT status,alert_json FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not row or row['status']=='Closed': raise ValueError('Case is missing or closed')
            alert=Alert.parse(json.loads(row['alert_json']))
            if len(related_events(alert,events))!=len(events): raise ValueError('Event outside selected case, endpoint or time window')
            try:
                c.executemany('INSERT INTO events VALUES(?,?,?)',[(e.event_id,e.case_id,json.dumps(asdict(e))) for e in events])
            except sqlite3.IntegrityError as exc: raise ValueError('Duplicate or invalid event; entire import rolled back') from exc
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,now(),'Evidence imported',f'{len(events)} normalized training events'))
            c.execute('UPDATE cases SET updated_at=? WHERE case_id=?',(now(),case_id))
            if raw is not None:
                name=str(filename).replace('\\','/').split('/')[-1][:255]
                c.execute('INSERT INTO evidence_files(case_id,filename,sha256,byte_count,imported_at,event_ids_json) VALUES(?,?,?,?,?,?)',(case_id,name,hashlib.sha256(raw).hexdigest(),len(raw),now(),json.dumps([e.event_id for e in events])))

    def history(self,case_id,table='audit'):
        queries={'audit':'SELECT * FROM audit WHERE case_id=? ORDER BY id','notes':'SELECT * FROM notes WHERE case_id=? ORDER BY id','decisions':'SELECT * FROM decisions WHERE case_id=? ORDER BY id'}
        if table not in queries: raise ValueError('Unknown history type')
        with self.connection() as c: return [dict(r) for r in c.execute(queries[table],(case_id,))]
    def add_note(self,case_id,body):
        body=body.strip()
        if not body or len(body)>4000: raise ValueError('Note must contain 1–4000 characters')
        t=now()
        with self.connection() as c:
            r=c.execute('SELECT status FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not r or r['status']=='Closed': raise ValueError('Case is missing or closed')
            c.execute('INSERT INTO notes(case_id,timestamp,body) VALUES(?,?,?)',(case_id,t,body))
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Note added',body))
    def transition(self,case_id,status,justification,verdict=None,evidence_ids=()):
        justification=justification.strip()
        if len(justification)<10 or len(justification)>4000: raise ValueError('Provide a justification of 10–4000 characters')
        if verdict is not None and verdict not in VERDICTS: raise ValueError('Invalid verdict')
        if status=='Closed' and verdict is None: raise ValueError('Closure requires a final verdict')
        if status!='Closed' and verdict is not None: raise ValueError('Final verdict is committed only on closure')
        if status=='Escalated' and not evidence_ids: raise ValueError('Escalation requires supporting event IDs')
        t=now()
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            r=c.execute('SELECT status FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not r or status not in TRANSITIONS[r['status']]: raise ValueError('Invalid case transition')
            if status=='Closed' and verdict!='Inconclusive' and c.execute("SELECT 1 FROM evidence_requests WHERE case_id=? AND status='Open'",(case_id,)).fetchone(): raise ValueError('Resolve open evidence requests before a definitive closure, or close as Inconclusive with justification')
            known={x['event_id'] for x in c.execute('SELECT event_id FROM events WHERE case_id=?',(case_id,))}
            evidence_ids=sorted(set(evidence_ids))
            if not set(evidence_ids)<=known: raise ValueError('Evidence must belong to the selected case')
            c.execute('UPDATE cases SET status=?,verdict=?,justification=?,updated_at=? WHERE case_id=?',(status,verdict,justification,t,case_id))
            c.execute('INSERT INTO decisions(case_id,timestamp,status,verdict,justification,evidence_json) VALUES(?,?,?,?,?,?)',(case_id,t,status,verdict,justification,json.dumps(evidence_ids)))
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,f'{r["status"]} → {status}',justification))
    def evidence_requests(self,case_id):
        with self.connection() as c:
            return [dict(r) for r in c.execute('SELECT * FROM evidence_requests WHERE case_id=? ORDER BY id',(case_id,))]
    def request_evidence(self,case_id,question):
        question=question.strip()
        if not 10<=len(question)<=4000: raise ValueError('Evidence request must contain 10–4000 characters')
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT status FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not row or row['status']=='Closed': raise ValueError('Case missing or closed')
            t=now()
            rid=c.execute('INSERT INTO evidence_requests(case_id,created_at,question) VALUES(?,?,?)',(case_id,t,question)).lastrowid
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Evidence requested',f'#{rid}: {question}'))
            return rid
    def resolve_request(self,case_id,request_id,resolution,evidence_ids):
        resolution=resolution.strip(); ids=sorted(set(evidence_ids))
        if not 10<=len(resolution)<=4000 or not ids: raise ValueError('Resolution requires a written explanation and supporting evidence')
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT status FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not row or row['status']=='Closed': raise ValueError('Case missing or closed')
            known={r['event_id'] for r in c.execute('SELECT event_id FROM events WHERE case_id=?',(case_id,))}
            if not set(ids)<=known: raise ValueError('Evidence must belong to selected case')
            t=now()
            changed=c.execute("UPDATE evidence_requests SET status='Resolved',resolved_at=?,resolution=?,evidence_json=? WHERE id=? AND case_id=? AND status='Open'",(t,resolution,json.dumps(ids),request_id,case_id)).rowcount
            if changed!=1: raise ValueError('Request is missing or already resolved')
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Evidence request resolved',f'#{request_id}: {resolution}'))

    def save_hunt(self,hypothesis,filters,rows):
        hypothesis=hypothesis.strip()
        if not 5<=len(hypothesis)<=2000: raise ValueError('Enter a 5–2000 character hypothesis')
        with self.connection() as c:
            return c.execute('INSERT INTO hunt_history(timestamp,hypothesis,filters_json,results_json) VALUES(?,?,?,?)',(now(),hypothesis,json.dumps(filters),json.dumps(rows))).lastrowid
    def hunts(self):
        with self.connection() as c: return [dict(r) for r in c.execute('SELECT * FROM hunt_history ORDER BY id DESC')]
    def response_actions(self,case_id):
        with self.connection() as c: return [dict(r) for r in c.execute('SELECT * FROM response_actions WHERE case_id=? ORDER BY id',(case_id,))]
    def propose_action(self,case_id,action):
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT status FROM cases WHERE case_id=?',(case_id,)).fetchone()
            if not row or row['status']=='Closed': raise ValueError('Case missing or closed')
            ids=sorted(set(action['evidence_ids']))
            known={r['event_id'] for r in c.execute('SELECT event_id FROM events WHERE case_id=?',(case_id,))}
            if not ids or not set(ids)<=known: raise ValueError('Action requires evidence from the selected case')
            t=now()
            try: rid=c.execute('INSERT INTO response_actions(case_id,phase,title,evidence_json,status,justification,updated_at) VALUES(?,?,?,?,?,?,?)',(case_id,action['phase'],action['title'],json.dumps(ids),'Proposed','Proposed for human review; simulation only',t)).lastrowid
            except sqlite3.IntegrityError as exc: raise ValueError('Action already proposed') from exc
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Response proposed',action['title']))
            return rid
    def update_action(self,case_id,action_id,status,reason):
        reason=reason.strip()
        if not 10<=len(reason)<=4000: raise ValueError('Provide a 10–4000 character justification')
        transitions={'Proposed':('Approved','Declined'),'Approved':('Simulated complete','Declined')}
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT a.status, c.status AS case_status FROM response_actions a JOIN cases c ON c.case_id=a.case_id WHERE a.case_id=? AND a.id=?',(case_id,action_id)).fetchone()
            if not row or row['case_status']=='Closed' or status not in transitions.get(row['status'],()): raise ValueError('Invalid response action transition')
            t=now();c.execute('UPDATE response_actions SET status=?,justification=?,updated_at=? WHERE id=?',(status,reason,t,action_id))
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Response '+status,f'#{action_id}: {reason}'))
    def evidence_files(self,case_id):
        with self.connection() as c: return [dict(r) for r in c.execute('SELECT * FROM evidence_files WHERE case_id=? ORDER BY id',(case_id,))]
    def evidence_checks(self,case_id):
        with self.connection() as c: return [dict(r) for r in c.execute('SELECT v.* FROM evidence_checks v JOIN evidence_files f ON f.id=v.file_id WHERE f.case_id=? ORDER BY v.id',(case_id,))]
    def verify_file(self,case_id,file_id,raw):
        from core.imports import MAX_BYTES
        if len(raw)>MAX_BYTES: raise ValueError('File exceeds 1 MiB limit')
        digest=hashlib.sha256(raw).hexdigest()
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT sha256 FROM evidence_files WHERE id=? AND case_id=?',(file_id,case_id)).fetchone()
            if not row: raise ValueError('Unknown evidence file in selected case')
            matches=digest==row['sha256'];t=now()
            c.execute('INSERT INTO evidence_checks(file_id,timestamp,observed_sha256,matches) VALUES(?,?,?,?)',(file_id,t,digest,int(matches)))
            c.execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES(?,?,?,?)',(case_id,t,'Evidence fingerprint verified',f'#{file_id}: '+('Match' if matches else 'Mismatch')))
            return matches
