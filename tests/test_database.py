import pytest
from database.db import Repository

CASE='CG-001'

def test_persistence_and_audit(repo):
    repo.transition(CASE,'Under Investigation','Reviewing endpoint events')
    repo.add_note(CASE,'Observed suspicious process chain')
    ids=[repo.events(CASE)[0].event_id]
    repo.transition(CASE,'Escalated','Requires senior analyst review',evidence_ids=ids)
    r=Repository(repo.path);r.initialize()
    assert r.case(CASE)['status']=='Escalated';assert len(r.history(CASE))==3
    assert len(r.history(CASE,'notes'))==1 and len(r.events(CASE))==5
    assert len(r.cases())==5

def test_invalid_transitions_and_no_partial_audit(repo):
    with pytest.raises(ValueError):repo.transition(CASE,'Closed','Cannot skip investigation','False Positive')
    with pytest.raises(ValueError):repo.transition(CASE,'Under Investigation','short')
    assert not repo.history(CASE) and repo.case(CASE)['status']=='New'

def test_evidence_required_and_case_isolation(repo):
    repo.transition(CASE,'Under Investigation','Reviewing case evidence')
    with pytest.raises(ValueError):repo.transition(CASE,'Escalated','Need additional investigation')
    with pytest.raises(ValueError):repo.transition(CASE,'Escalated','Need additional investigation',evidence_ids=['CG-002-E01'])
    assert repo.case(CASE)['status']=='Under Investigation'

def test_closure_verdict_and_read_only(repo):
    repo.transition(CASE,'Under Investigation','Reviewing case evidence')
    with pytest.raises(ValueError):repo.transition(CASE,'Closed','Evidence reviewed and documented')
    repo.transition(CASE,'Closed','Evidence reviewed and documented','Inconclusive')
    assert repo.case(CASE)['verdict']=='Inconclusive'
    with pytest.raises(ValueError):repo.add_note(CASE,'New note')
    with pytest.raises(ValueError):repo.transition(CASE,'Under Investigation','Reopen old case now')

def test_parameterization(repo):
    repo.add_note(CASE,"'); DROP TABLE cases;--")
    assert len(repo.cases())==5 and 'DROP TABLE' in repo.history(CASE,'notes')[0]['body']
