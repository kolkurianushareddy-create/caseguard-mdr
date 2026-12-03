import json
from core.investigation import investigate
from core.ioc_analyzer import load_intel
from core.report_generator import report,to_json,to_markdown

def test_pending_report(repo):
    c='CG-001';r=investigate(repo.alert(c),repo.events(c),load_intel());data=report(repo,c,r);md=to_markdown(data)
    assert json.loads(to_json(data))['verdict']=='Pending human decision'
    assert 'synthetic' in md and 'CG-001-E' in md and 'MITRE ATT&CK' in md and 'Evidence gaps' in md

def test_recorded_report(repo):
    c='CG-005';repo.transition(c,'Under Investigation','Review approved maintenance');repo.add_note(c,'Approval requires confirmation');repo.transition(c,'Closed','Reviewed simulated approved maintenance','False Positive');r=investigate(repo.alert(c),repo.events(c),load_intel());data=report(repo,c,r)
    assert data['verdict']=='False Positive' and 'Approval requires confirmation' in to_markdown(data) and len(data['decisions'])==2
