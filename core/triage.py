"""Conservative evidence prioritization, not a probability or verdict."""
WEIGHTS={'office_shell':2,'ioc_match':3,'file_burst':3,'ransom_note':2,'attachment_chain':2,'auth_pattern':2}
LABELS={'office_shell':'Office application launching PowerShell','ioc_match':'Local threat indicator correlation','file_burst':'Unusual file rename burst','ransom_note':'Ransom-note-like artifact','attachment_chain':'Attachment followed by script execution','auth_pattern':'Repeated authentication failures followed by success','authorized':'Related authorized change'}
CONFIDENCE={'Strong':3,'Moderate':2,'Weak':1}

def assess(findings):
    # Cap each evidence family and avoid treating several indicators in the same
    # activity as independent confirmations. Office/attachment chains overlap.
    approvals={p for f in findings if f['type']=='authorized' for p in f.get('subjects',[]) if p}
    best={}
    for f in findings:
        code=f['type']
        if code not in WEIGHTS: continue
        points=CONFIDENCE.get(f.get('strength'),1) if code=='ioc_match' else WEIGHTS[code]
        subjects=set(f.get('subjects',[]))-{None,''}
        if code=='office_shell' and subjects and subjects<=approvals:
            points=0  # only the explicitly approved script execution, not its network activity
        if code not in best or points>best[code]: best[code]=points
    if best.get('office_shell') and best.get('attachment_chain'):
        office=[f for f in findings if f['type']=='office_shell' and not (set(f.get('subjects',[])) and set(f['subjects'])<=approvals)]
        attach=[f for f in findings if f['type']=='attachment_chain']
        if office and all(any(set(f['event_ids']) & set(a['event_ids']) for a in attach) for f in office):
            best['office_shell']=0
    contributions=[{'type':k,'label':LABELS[k],'points':v} for k,v in sorted(best.items())]
    score=sum(best.values())
    severity='Critical' if score>=7 else 'High' if score>=4 else 'Medium' if score>=2 else 'Low'
    action='Escalate to Tier 2 for review' if severity in ('High','Critical') else 'Request additional evidence' if severity=='Medium' else 'Review context and evidence sufficiency before closure'
    return {'score':score,'severity':severity,'action':action,'contributions':contributions,'disclaimer':'Heuristic only; analyst approval required. Not a probability. Zero-point overlaps or scoped approvals do not prove safety.'}
