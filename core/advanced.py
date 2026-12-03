"""Read-only analyst hunts, incident scope and response planning over training records."""
from collections import defaultdict
from datetime import datetime, timedelta
from .ioc_analyzer import normalize
from .models import utc

HUNTS=('All matching telemetry','Office to PowerShell','Authentication failures','Known indicator observations','Unusual file renames')

def hunt(results, template, host='', user='', category='', start='', end='', kind='', value=''):
    if template not in HUNTS: raise ValueError('Unknown hunt template')
    lo=datetime.fromisoformat(utc(start)) if start else None
    hi=datetime.fromisoformat(utc(end)) if end else None
    if lo and hi and lo>hi: raise ValueError('Start must precede end')
    if bool(kind)!=bool(value): raise ValueError('Choose indicator type and value together')
    target=normalize(kind,value) if kind else None
    if kind and target is None: raise ValueError('Invalid indicator')
    rows=[]
    for cid,r in sorted(results.items()):
        ids=None
        if template=='Office to PowerShell': ids={i for f in r['findings'] if f['type']=='office_shell' for i in f['event_ids']}
        elif template=='Known indicator observations': ids={i for x in r['iocs']['matches'] for i in x['event_ids']}
        for e in r['timeline']:
            if ids is not None and e.event_id not in ids: continue
            if template=='Authentication failures' and e.category!='auth_failure': continue
            if template=='Unusual file renames' and not (e.category=='file_rename' and e.context=='unusual_extension'): continue
            if host and e.host.casefold()!=host.strip().casefold(): continue
            if user and e.user.casefold()!=user.strip().casefold(): continue
            if category and e.category!=category: continue
            ts=datetime.fromisoformat(e.timestamp)
            if (lo and ts<lo) or (hi and ts>hi): continue
            if kind and normalize(kind,getattr(e,kind,None))!=target: continue
            rows.append(e.to_dict())
    return sorted(rows,key=lambda x:(x['timestamp'],x['event_id']))

def scope(case_id,results):
    """Link only explicit process references; shared indicators are investigative leads."""
    r=results[case_id]; events=r['timeline']; starts=defaultdict(list)
    for e in events:
        if e.category=='process_start' and e.process_id: starts[(e.host.casefold(),e.process_id)].append(e)
    links=[]; gaps=list(r['gaps'])
    for e in events:
        ref=e.parent_id if e.category=='process_start' else e.process_id
        if not ref: continue
        candidates=starts[(e.host.casefold(),ref)]
        if len(candidates)==1 and candidates[0].event_id!=e.event_id and candidates[0].timestamp<=e.timestamp:
            links.append({'from':candidates[0].event_id,'to':e.event_id,'relationship':'Recorded parent process' if e.category=='process_start' else 'Recorded process instance reference'})
        elif len(candidates)!=1 or candidates[0].timestamp>e.timestamp:
            gaps.append(f'Unresolved or ambiguous process reference for {e.event_id}.')
    leads=[]
    ours={(i['type'],i['value']):i for i in r['iocs']['observed']}
    for cid,other in sorted(results.items()):
        if cid==case_id: continue
        for item in other['iocs']['observed']:
            key=(item['type'],item['value'])
            if key in ours: leads.append({'case_id':cid,'host':other['alert'].host,'type':key[0],'value':key[1],'local_event_ids':ours[key]['event_ids'],'related_event_ids':item['event_ids'],'interpretation':'Shared observation; compromise and common cause unconfirmed'})
    hypotheses=[]
    for f in r['findings']:
        if f['kind']=='Suspicious': hypotheses.append({'hypothesis':f['description'],'evidence_ids':f['event_ids'],'confidence':f['strength'],'status':'Requires analyst validation'})
    return {'observed_hosts':sorted({e.host for e in events}),'observed_users':sorted({e.user for e in events}),'event_count':len(events),'links':links,'hypotheses':hypotheses,'related_case_leads':leads,'gaps':list(dict.fromkeys(gaps)),'root_cause':'Not established by telemetry alone','disclaimer':'Observed endpoints/users are not necessarily compromised; temporal order alone does not prove causality.'}

PLAYBOOKS={
 'file_burst':[('impact','Verify file impact and backup availability'),('containment','Request authorized containment review'),('recovery','Plan recovery from verified clean backups')],
 'ransom_note':[('impact','Verify file impact and backup availability'),('containment','Request authorized containment review'),('recovery','Plan recovery from verified clean backups')],
 'attachment_chain':[('investigation','Review message headers and attachment provenance'),('containment','Request authorized endpoint and email review')],
 'auth_pattern':[('investigation','Verify identity, MFA records and session ownership'),('remediation','Request authorized account and session remediation review')],
 'office_shell':[('investigation','Verify script purpose, authorization and endpoint outcome')],
 'ioc_match':[('investigation','Validate indicator provenance and connection outcome')],
 'authorized':[('verification','Independently verify change scope and operator approval')],
}
def playbook(result):
    actions={}
    for f in result['findings']:
        for phase,title in PLAYBOOKS.get(f['type'],[]):
            item=actions.setdefault(title,{'phase':phase,'title':title,'evidence_ids':set()});item['evidence_ids'].update(f['event_ids'])
    return [{**a,'evidence_ids':sorted(a['evidence_ids'])} for a in actions.values()]

def soc_metrics(cases, histories, as_of, sla_hours=24):
    """Wall-clock training durations from alert time; exclude negative/missing intervals."""
    if not 0<sla_hours<=8760: raise ValueError('SLA must be within 0–8760 hours')
    end=datetime.fromisoformat(utc(as_of)); rows=[]; samples={k:[] for k in ('triage','escalate','resolve')}; breached=0; eligible=0; unknown=0
    def dt(value):
        try: return datetime.fromisoformat(utc(value))
        except (ValueError,TypeError): return None
    for c in cases:
        start=dt(c.get('alert_time')); hist=histories.get(c['case_id'],[]); row={'case_id':c['case_id'],'status':c['status']}
        for metric,status in [('triage','Under Investigation'),('escalate','Escalated'),('resolve','Closed')]:
            times=[dt(d.get('timestamp')) for d in hist if d.get('status')==status]; times=[t for t in times if t is not None]
            t=min(times) if times else None
            n=(t-start).total_seconds()/3600 if t and start and start<=t<=end else None
            row[metric+'_hours']=n
            if n is not None: samples[metric].append(n)
        age=(end-start).total_seconds()/3600 if start and start<=end else None
        duration=row['resolve_hours'] if c['status']=='Closed' else age
        row['sla']='Unknown' if duration is None else ('Breached' if duration>sla_hours else 'Within target')
        if duration is None: unknown+=1
        else: eligible+=1; breached+=duration>sla_hours
        rows.append(row)
    definitive=[c for c in cases if c.get('verdict') in ('True Positive','False Positive')]
    return {'means_hours':{k:sum(v)/len(v) if v else None for k,v in samples.items()},'sample_counts':{k:len(v) for k,v in samples.items()},'false_positive_rate':sum(c['verdict']=='False Positive' for c in definitive)/len(definitive) if definitive else None,'definitive_count':len(definitive),'backlog':sum(c['status']!='Closed' for c in cases),'sla_breaches':breached,'sla_eligible':eligible,'sla_unknown':unknown,'rows':rows,'as_of':as_of,'sla_hours':sla_hours}
