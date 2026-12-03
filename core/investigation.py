"""Correlate evidence only after an existing alert is selected."""
from collections import defaultdict
from datetime import datetime
from .ingestion import related_events
from .process_tree import process_forest
from .ioc_analyzer import correlate
from .mitre_mapper import map_findings
from .triage import assess

def investigate(alert,events,intel):
    ev=related_events(alert,events)
    tree=process_forest(ev); iocs=correlate(ev,intel); findings=[]; gaps=[]
    def add(code,desc,items,technique=None,strength='Moderate',kind='Suspicious',subjects=()):
        ids=sorted(set(x.event_id if hasattr(x,'event_id') else x for x in items))
        if ids: findings.append({'finding_id':f'{alert.case_id}-F{len(findings)+1:02}','type':code,'description':desc,'event_ids':ids,'strength':strength,'kind':kind,'technique':technique,'subjects':list(subjects)})
    starts={}
    for e in ev:
        if e.category=='process_start' and e.process_id: starts.setdefault(e.process_id,e)
    office={'winword.exe','excel.exe','outlook.exe','powerpnt.exe'}
    for e in starts.values():
        p=starts.get(e.parent_id)
        if p and p.timestamp<=e.timestamp and (p.process or '').lower() in office and (e.process or '').lower() in {'powershell.exe','pwsh.exe'}:
            add('office_shell','Office process launched PowerShell; investigate business purpose and corroborating activity.',[p,e],'T1059.001',subjects=[e.process_id])
            gaps.append('Obtain script content, execution purpose and endpoint protection outcome; verify authorization.')
    for match in iocs['matches']:
        if match['reference']['confidence']=='High': strength='Strong'
        elif match['reference']['confidence']=='Medium': strength='Moderate'
        else: strength='Weak'
        add('ioc_match',f"Exact synthetic {match['type']} indicator match: {match['value']}. Not conclusive alone.",match['event_ids'],strength=strength)
    files=defaultdict(list)
    for e in ev:
        if e.category=='file_rename' and e.context=='unusual_extension' and e.process_id: files[e.process_id].append(e)
    for pid,rows in files.items():
        rows.sort(key=lambda e:e.timestamp)
        # Find at least five unusual renames within any 60-second interval.
        for i,e in enumerate(rows):
            window=[x for x in rows[i:] if (datetime.fromisoformat(x.timestamp)-datetime.fromisoformat(e.timestamp)).total_seconds()<=60]
            if len(window)>=5:
                add('file_burst','At least five unusual file renames by one process within 60 seconds; encryption not independently verified.',window,'T1486'); break
    notes=[e for e in ev if e.category=='ransom_note_observed']
    if notes: gaps.append('Verify file contents and actual encryption, affected paths, backups and endpoint response.')
    if notes: add('ransom_note','Simulated alert telemetry records a ransom-note-like artifact; inspect artifact and file impact.',notes)
    for attach in [e for e in ev if e.category=='attachment_open']:
        linked=starts.get(attach.process_id)
        child=[e for e in starts.values() if linked and e.parent_id==linked.process_id and (e.process or '').lower() in {'powershell.exe','pwsh.exe','wscript.exe'} and attach.timestamp<=e.timestamp]
        if child: add('attachment_chain','Attachment-open event associated with a subsequent script interpreter; sender intent is unverified.',[attach,*child],'T1566.001',subjects=[e.process_id for e in child]); gaps.append('Collect message headers, attachment provenance and endpoint execution outcome.')
    failures=defaultdict(list)
    for e in ev:
        if e.category=='auth_failure' and e.ip: failures[(e.user,e.ip)].append(e)
    for e in ev:
        if e.category!='auth_success': continue
        prior=[x for x in failures[(e.user,e.ip)] if 0<=(datetime.fromisoformat(e.timestamp)-datetime.fromisoformat(x.timestamp)).total_seconds()<=300]
        if len(prior)>=5:
            add('auth_pattern','Five or more failures followed by success for the same account and source in five minutes; user identity not verified.',[*prior,e],'T1110')
            gaps.append('Confirm user activity, MFA outcome and source-device ownership; successful login alone does not establish credential compromise.')
    approvals=[e for e in ev if e.category=='maintenance_approval' and e.context=='approved_change' and e.process_id in starts]
    for e in approvals:
        if starts[e.process_id].user==e.user:
            add('authorized','Simulated approved change record linked to the same process and operator; independently verify approval before closing.',[e,starts[e.process_id]],kind='Benign context',subjects=[e.process_id]); gaps.append('Verify change-ticket scope, operator authorization and script integrity independently.')
    if iocs['matches']: gaps.append('Validate indicator provenance and freshness using authorized intelligence; check connection outcome.')
    if not ev: gaps.append('No related endpoint events; request endpoint telemetry.')
    if tree['warnings']: gaps.extend(tree['warnings'])
    if not iocs['observed']: gaps.append('No valid network or file indicators recorded; absence is not evidence of safety.')
    if iocs['invalid']: gaps.append('Some observed indicators could not be validated.')
    gaps.append('Synthetic records only; no live endpoint validation or external reputation lookup.')
    assessment=assess(findings)
    if not ev or not findings or not any(f['kind']=='Suspicious' for f in findings) and not approvals:
        assessment['action']='Request additional evidence; lack of findings does not establish safety'
    return {'alert':alert,'timeline':ev,'process_tree':tree,'iocs':iocs,'findings':findings,'mitre':map_findings(findings),'assessment':assessment,'gaps':gaps}
