"""CaseGuard local Streamlit analyst workspace."""
import sqlite3,json
import streamlit as st
import pandas as pd
import plotly.express as px
from database.db import Repository,TRANSITIONS
from core.investigation import investigate
from core.ioc_analyzer import load_intel
from core.models import VERDICTS,SEVERITIES,now
from core.advanced import HUNTS,hunt,scope,playbook,soc_metrics
from core.process_tree import flatten
from core.report_generator import report,to_json,to_markdown,to_html
from core.visualization import process_chart
from core.imports import parse_upload
from core.exposure import load_exposure,evaluate
from core.pivot import indicator_index,pivot,shared
from core.ingestion import DATA

st.set_page_config(page_title='CaseGuard | MDR Investigation',page_icon='🛡️',layout='wide')
repo=Repository(); repo.initialize(); intel=load_intel()
st.title('CaseGuard')
st.caption('MDR INVESTIGATION CONSOLE  /  Endpoint security · Evidence-based triage')
with st.sidebar:
    st.header('CaseGuard / MDR')
    page=st.radio('Workspace',['Overview','Incident investigation','Indicator pivot','Vulnerability exposure','Threat hunting','SOC analytics'],index=0)
    st.divider()
    st.caption('LOCAL TRAINING LAB · Synthetic evidence only')
st.info('Training environment: all alerts, events and threat indicators are synthetic. No connection to Sophos or live endpoints.')
cases=repo.cases(); results={c['case_id']:investigate(repo.alert(c['case_id']),repo.events(c['case_id']),intel) for c in cases}
queue=pd.DataFrame([{'Case':c['case_id'],'Alert':results[c['case_id']]['alert'].title,'Endpoint':results[c['case_id']]['alert'].host,'User':results[c['case_id']]['alert'].user,'Initial severity':results[c['case_id']]['alert'].severity,'Recommended':results[c['case_id']]['assessment']['severity'],'Status':c['status'],'Verdict':c['verdict'] or 'Pending','Alert time (UTC)':results[c['case_id']]['alert'].timestamp} for c in cases])
inventory,catalog=load_exposure()
index=indicator_index(results)
colors={'Low':'#22c55e','Medium':'#eab308','High':'#fb923c','Critical':'#ef4444'}
if page=='Threat hunting':
    st.subheader('Hypothesis-driven threat hunting')
    st.caption('Read-only search of available case-scoped training telemetry. Results are leads, not verdicts.')
    with st.form('hunt-form'):
        hypothesis=st.text_input('Investigation hypothesis',value='Review suspicious endpoint process activity',max_chars=2000)
        template=st.selectbox('Hunt template',HUNTS)
        c1,c2,c3=st.columns(3)
        host=c1.selectbox('Endpoint',['',*sorted({e.host for r in results.values() for e in r['timeline']})])
        user=c2.selectbox('User',['',*sorted({e.user for r in results.values() for e in r['timeline']})])
        category=c3.selectbox('Event category',['',*sorted({e.category for r in results.values() for e in r['timeline']})])
        c1,c2=st.columns(2)
        start=c1.text_input('Start UTC (optional ISO 8601)')
        end=c2.text_input('End UTC (optional ISO 8601)')
        kind=c1.selectbox('Indicator type',['','ip','domain','sha256']);value=c2.text_input('Indicator value')
        if st.form_submit_button('Run and save threat hunt'):
            try:
                filters=dict(template=template,host=host,user=user,category=category,start=start.strip(),end=end.strip(),kind=kind,value=value.strip())
                rows=hunt(results,**filters);repo.save_hunt(hypothesis,filters,rows)
            except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
    history=repo.hunts()
    if history:
        chosen=st.selectbox('Saved hunts',[x['id'] for x in history],format_func=lambda i:next(f"#{i} — {x['hypothesis']}" for x in history if x['id']==i))
        h=next(x for x in history if x['id']==chosen); rows=json.loads(h['results_json'])
        st.caption('Saved snapshot: '+h['timestamp']);st.json(json.loads(h['filters_json']))
        c1,c2,c3=st.columns(3);c1.metric('Matching events',len(rows));c2.metric('Endpoints',len({x['host'] for x in rows}));c3.metric('Cases',len({x['case_id'] for x in rows}))
        if rows: st.dataframe(pd.DataFrame(rows),hide_index=True,width='stretch')
        else: st.info('No matches in available telemetry; this is not evidence of safety.')
        st.download_button('Download saved hunt JSON',json.dumps({'hypothesis':h['hypothesis'],'timestamp':h['timestamp'],'filters':json.loads(h['filters_json']),'events':rows},indent=2),file_name=f'hunt-{chosen}.json',mime='application/json')
    st.stop()
if page=='SOC analytics':
    st.subheader('SOC operational analytics')
    st.caption('Training metrics measured from synthetic alert timestamps to recorded human actions. Not real enterprise performance.')
    sla=st.number_input('Training resolution SLA (hours)',min_value=1,max_value=8760,value=24)
    m=soc_metrics([{**c,'alert_time':results[c['case_id']]['alert'].timestamp} for c in cases],{c['case_id']:repo.history(c['case_id'],'decisions') for c in cases},now(),sla)
    cols=st.columns(3)
    for col,key,label in zip(cols,['triage','escalate','resolve'],['Mean time to triage','Mean time to escalate','Mean time to resolve']):
        val=m['means_hours'][key];col.metric(label,'N/A' if val is None else f'{val:.2f} h');col.caption(f"{m['sample_counts'][key]} eligible cases")
    cols=st.columns(3);cols[0].metric('Open backlog',m['backlog']);cols[1].metric('Resolution SLA breaches',f"{m['sla_breaches']}/{m['sla_eligible']}");cols[2].metric('False-positive share','N/A' if m['false_positive_rate'] is None else f"{m['false_positive_rate']:.1%}")
    st.caption(f"False-positive share excludes pending/inconclusive cases; denominator: {m['definitive_count']}. Unknown SLA status: {m['sla_unknown']}. Negative/missing intervals excluded.")
    st.dataframe(pd.DataFrame(m['rows']),hide_index=True,width='stretch')
    st.download_button('Download analytics JSON',json.dumps(m,indent=2),file_name='soc-analytics.json',mime='application/json')
    st.stop()
if page=='Indicator pivot':
    st.subheader('Cross-case indicator pivot')
    st.caption('Search observed indicators across incident timelines. A shared indicator is an investigative lead, not proof of a common attacker or campaign.')
    kind=st.selectbox('Indicator type',['ip','domain','sha256'])
    values=sorted(value for k,value in index if k==kind)
    selected=st.selectbox('Observed indicators', ['Enter manually',*values])
    value=st.text_input('Indicator value') if selected=='Enter manually' else selected
    if value:
        try:
            hits=pivot(index,kind,value)
            st.metric('Matching cases',len(hits))
            if hits: st.dataframe(pd.DataFrame(hits),hide_index=True,width='stretch')
            else: st.info('No observations in the current incident timelines; this does not establish safety.')
        except ValueError as exc: st.error(str(exc))
    st.subheader('Indicators shared across cases')
    overlaps=shared(index)
    if overlaps:
        st.dataframe(pd.DataFrame([{k:v for k,v in x.items() if k!='occurrences'} for x in overlaps]),hide_index=True,width='stretch')
        for row in overlaps:
            with st.expander(f"{row['type']} · {row['value']}"):
                st.dataframe(pd.DataFrame(row['occurrences']),hide_index=True,width='stretch')
    else: st.info('No cross-case overlaps in the current data. Try the supplied synthetic example import in CG-003.')
    st.download_button('Download sample pivot evidence', (DATA/'example_pivot_import.json').read_bytes(),file_name='example_pivot_import.json',mime='application/json')
    st.caption('Import the sample in CG-003 → Analyst decisions, then return here to see review.invalid in two cases. The example is not automatically added.')
    st.stop()
if page=='Vulnerability exposure':
    st.subheader('Offline software exposure assessment')
    st.warning('Fictional training catalog, not live CVE intelligence. Version exposure is not evidence of exploitation.')
    hosts=sorted({r['alert'].host for r in results.values()})
    host=st.selectbox('Endpoint',hosts)
    exposure=evaluate(host,inventory,catalog)
    rows=exposure['rows']; cols=st.columns(3)
    for col,label,val in zip(cols,['Inventory results','Affected version matches','Unknown versions'],[len(rows),sum(x['status']=='Affected version match' for x in rows),sum(x['status']=='Unknown version' for x in rows)]): col.metric(label,val)
    if rows: st.dataframe(pd.DataFrame(rows),hide_index=True,width='stretch')
    else: st.info('No local inventory for this endpoint.')
    st.caption(exposure['disclaimer'])
    st.subheader('Reference catalog');st.dataframe(pd.DataFrame(catalog),hide_index=True,width='stretch')
    st.stop()
if page=='Overview':
    cols=st.columns(5)
    for col,label,value in zip(cols,['Cases','Active','High / critical','Escalated','Closed'],[len(cases),sum(c['status'] not in ('Closed','Escalated') for c in cases),sum(x in ('High','Critical') for x in queue['Recommended']),sum(c['status']=='Escalated' for c in cases),sum(c['status']=='Closed' for c in cases)]): col.metric(label,value)
    left,right=st.columns(2)
    with left:
        counts=queue['Recommended'].value_counts().reindex(SEVERITIES,fill_value=0).rename_axis('Severity').reset_index(name='Cases')
        fig=px.bar(counts,x='Severity',y='Cases',color='Severity',color_discrete_map=colors,category_orders={'Severity':list(SEVERITIES)},title='Recommended severity')
        fig.update_layout(height=290,showlegend=False,yaxis=dict(dtick=1),margin=dict(l=10,r=10,t=40,b=10))
        st.plotly_chart(fig,width='stretch')
    with right:
        verdicts=queue['Verdict'].value_counts().rename_axis('Verdict').reset_index(name='Cases')
        fig=px.bar(verdicts,x='Verdict',y='Cases',color='Verdict',title='Recorded analyst verdicts')
        fig.update_layout(height=290,showlegend=False,yaxis=dict(dtick=1),margin=dict(l=10,r=10,t=40,b=10))
        st.plotly_chart(fig,width='stretch')
    st.subheader('Incident portfolio')
    st.dataframe(queue,hide_index=True,width='stretch')
    st.caption('Choose Incident investigation in the sidebar to open a case.')
    st.stop()
with st.sidebar:
    st.subheader('Incident filters')
    search=st.text_input('Search case, alert, endpoint or user')
    statuses=st.multiselect('Status',list(TRANSITIONS),default=[])
    sevs=st.multiselect('Recommended severity',list(SEVERITIES),default=[])
filtered=queue.copy()
if statuses: filtered=filtered[filtered['Status'].isin(statuses)]
if sevs: filtered=filtered[filtered['Recommended'].isin(sevs)]
if search.strip():
    cols=['Case','Alert','Endpoint','User']
    mask=filtered[cols].apply(lambda col:col.str.contains(search.strip(),case=False,regex=False)).any(axis=1)
    filtered=filtered[mask]
with st.expander(f'Incident queue · {len(filtered)} matching cases',expanded=True):
    st.dataframe(filtered,hide_index=True,width='stretch')
if filtered.empty:
    st.warning('No cases match the filters.'); st.stop()
case_id=st.selectbox('Select incident to investigate',filtered['Case'].tolist(),format_func=lambda x:f'{x} — {results[x]["alert"].title}')
r=results[case_id]; a=r['alert']; current=repo.case(case_id)
st.subheader(a.title)
st.caption(f'{a.case_id}  |  {a.host}  |  {a.user}  |  {current["status"]}')
cols=st.columns(3)
cols[0].metric('Initial severity',a.severity); cols[1].metric('Recommended severity',r['assessment']['severity']); cols[2].metric('Evidence score',r['assessment']['score'])
st.write('**Recommended next action:** '+r['assessment']['action']); st.caption(r['assessment']['disclaimer'])
summary,timeline,process,ioc,exposure_tab,requests_tab,decision,scope_tab,response_tab,integrity_tab,export=st.tabs(['Evidence summary','Timeline','Process relationships','IoCs & ATT&CK','Exposure','Evidence requests','Analyst decisions','Scope & cause','Response plan','Evidence integrity','Reports & audit'])
with summary:
    st.subheader('Evidence and context')
    if not r['findings']: st.info('No findings generated from available evidence; investigate further.')
    for f in r['findings']:
        st.markdown(f"**{f['kind']} · {f['strength']}**")
        st.write(f['description']); st.caption('Evidence IDs: '+', '.join(f['event_ids']))
    st.subheader('Evidence gaps')
    for g in r['gaps']: st.write('• '+g)
    st.subheader('Severity calculation')
    st.dataframe(pd.DataFrame([{'Evidence':x['label'],'Points':x['points']} for x in r['assessment']['contributions']]),hide_index=True,width='stretch')
with timeline:
    rows=[e.to_dict() for e in r['timeline']]; df=pd.DataFrame(rows)
    if rows:
        df['time']=pd.to_datetime(df['timestamp'],utc=True)
        fig=px.scatter(df,x='time',y='category',color='category',hover_data=['event_id','description'],title='Chronological endpoint activity')
        fig.update_traces(marker=dict(size=12)); fig.update_layout(height=340,showlegend=False)
        st.plotly_chart(fig,width='stretch')
        st.dataframe(df.drop(columns='time'),hide_index=True,width='stretch')
    else: st.info('No events available.')
with process:
    st.caption('Process instance IDs preserve identity when numeric PIDs are reused.')
    def show(nodes,depth=0):
        for n in nodes:
            st.text('    '*depth+('└─ ' if depth else '')+f"{n['process']} (PID {n['pid']}) | {n['event_id']}")
            show(n['children'],depth+1)
    if r['process_tree']['roots']: st.plotly_chart(process_chart(r['process_tree']),width='stretch')
    else: st.info('No process creation records available.')
    with st.expander('Text representation'):
        show(r['process_tree']['roots'])
    st.dataframe(pd.DataFrame(flatten(r['process_tree'])),hide_index=True,width='stretch')
    for warning in r['process_tree']['warnings']: st.warning(warning)
with ioc:
    st.caption('Local synthetic indicator reference only. No match does not establish safety.')
    if not r['iocs']['observed']: st.info('No valid indicators in related events.')
    for item in r['iocs']['observed']:
        st.write(f"**{item['status']}** — {item['type']}: {item['value']}")
        st.caption('Evidence: '+', '.join(item['event_ids']))
        if item['reference']: st.json(item['reference'])
    for item in r['iocs']['invalid']: st.warning(f"Invalid indicator in {item['event_id']}: {item['type']}")
    st.subheader('MITRE ATT&CK context')
    for m in r['mitre']:
        st.markdown(f"[{m['id']} – {m['name']}]({m['url']}) · {m['status']}")
        st.write(m['rationale']);st.caption('Evidence: '+', '.join(m['event_ids']))
    if not r['mitre']: st.info('No supported technique associations.')
with exposure_tab:
    exposure=evaluate(a.host,inventory,catalog)
    st.caption(exposure['disclaimer'])
    if exposure['rows']: st.dataframe(pd.DataFrame(exposure['rows']),hide_index=True,width='stretch')
    else: st.info('No inventory available for selected endpoint.')
with requests_tab:
    requests=repo.evidence_requests(case_id)
    st.caption('Record outstanding questions and link newly collected evidence. These are local tasks, not messages to a real customer.')
    st.metric('Open requests',sum(x['status']=='Open' for x in requests))
    if case_id=='CG-004':
        st.download_button('Download sample MFA follow-up evidence',(DATA/'example_mfa_import.json').read_bytes(),file_name='example_mfa_import.json',mime='application/json')
        st.caption('Import in Analyst decisions; the sample documents missing MFA outcome, not a verified successful challenge.')
    if requests: st.dataframe(pd.DataFrame(requests),hide_index=True,width='stretch')
    if current['status']!='Closed':
        with st.form(f'request-{case_id}',clear_on_submit=True):
            question=st.text_area('Evidence to collect',max_chars=4000)
            if st.form_submit_button('Create evidence request'):
                try: repo.request_evidence(case_id,question);st.rerun()
                except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
        open_requests=[x for x in requests if x['status']=='Open']
        if open_requests:
            selected_request=st.selectbox('Open request',[x['id'] for x in open_requests],format_func=lambda x:next(f"#{x} — {q['question']}" for q in open_requests if q['id']==x),key=f'req-select-{case_id}')
            with st.form(f'resolve-{case_id}-{selected_request}'):
                resolution=st.text_area('Resolution and remaining uncertainty',max_chars=4000)
                evidence=st.multiselect('Supporting event IDs',[e.event_id for e in r['timeline']])
                if st.form_submit_button('Resolve request'):
                    try: repo.resolve_request(case_id,selected_request,resolution,evidence);st.rerun()
                    except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
    else: st.info('Closed cases are read-only.')
with decision:
    st.write('Current verdict: '+(current['verdict'] or 'Pending human decision'))
    if current['status']!='Closed':
        with st.form(f'note-{case_id}',clear_on_submit=True):
            note=st.text_area('Investigation note',max_chars=4000)
            if st.form_submit_button('Save note'):
                try: repo.add_note(case_id,note);st.rerun()
                except (ValueError, OSError, sqlite3.Error) as exc: st.error(str(exc))
        options=TRANSITIONS[current['status']]
        target=st.selectbox('Next case status',options,key=f'target-{case_id}-{current["status"]}')
        with st.form(f'decision-{case_id}-{current["status"]}-{target}'):
            verdict=st.radio('Final classification',VERDICTS) if target=='Closed' else None
            ids=st.multiselect('Supporting evidence', [e.event_id for e in r['timeline']],format_func=lambda x:next(e.event_id+' — '+e.description for e in r['timeline'] if e.event_id==x))
            why=st.text_area('Decision justification (required)',max_chars=4000)
            if st.form_submit_button('Commit decision'):
                try: repo.transition(case_id,target,why,verdict,ids);st.rerun()
                except (ValueError,OSError,sqlite3.Error) as exc: st.error(str(exc))
    else: st.info('Closed cases are read-only in this training application.')
    if current['status']!='Closed':
        with st.expander('Import additional training evidence'):
            st.caption('Normalized UTF-8 CSV/JSON only; maximum 1 MiB, 1000 rows, selected endpoint and ±24h alert window. No real customer data.')
            upload=st.file_uploader('Training event file',type=['csv','json'],key=f'upload-{case_id}')
            if upload is not None:
                try:
                    records=parse_upload(upload.getvalue(),upload.name,a,[e.event_id for e in repo.events(case_id)])
                    st.dataframe(pd.DataFrame([e.to_dict() for e in records]),hide_index=True,width='stretch')
                    if st.button('Commit imported evidence',key=f'import-{case_id}'):
                        repo.import_events(case_id,records,raw=upload.getvalue(),filename=upload.name);st.rerun()
                except (ValueError,OSError,sqlite3.Error) as exc: st.error(str(exc))
    st.subheader('Investigation notes'); st.dataframe(pd.DataFrame(repo.history(case_id,'notes')),hide_index=True)
with scope_tab:
    sc=scope(case_id,results)
    st.caption(sc['disclaimer']);st.write('**Root cause:** '+sc['root_cause'])
    c1,c2,c3=st.columns(3);c1.metric('Observed endpoints',len(sc['observed_hosts']));c2.metric('Observed users',len(sc['observed_users']));c3.metric('Related indicator leads',len(sc['related_case_leads']))
    st.write('Observed endpoints: '+', '.join(sc['observed_hosts']));st.write('Observed users: '+', '.join(sc['observed_users']))
    for label,key in [('Recorded process links','links'),('Investigation hypotheses','hypotheses'),('Related case leads','related_case_leads')]:
        st.subheader(label)
        if sc[key]: st.dataframe(pd.DataFrame(sc[key]),hide_index=True,width='stretch')
        else: st.info('None in available evidence.')
    st.subheader('Unresolved evidence');st.write(sc['gaps'])
with response_tab:
    st.warning('Training response planning only. No action is sent to a real endpoint.')
    actions=repo.response_actions(case_id);proposed={x['title'] for x in actions}
    for i,action in enumerate(playbook(r)):
        st.write(f"**{action['phase'].title()}** — {action['title']}");st.caption('Evidence: '+', '.join(action['evidence_ids']))
        if action['title'] not in proposed and current['status']!='Closed':
            if st.button('Propose action',key=f'propose-{case_id}-{i}'):
                try: repo.propose_action(case_id,action);st.rerun()
                except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
    if actions: st.dataframe(pd.DataFrame(actions),hide_index=True,width='stretch')
    active=[x for x in actions if x['status'] in ('Proposed','Approved')]
    if active and current['status']!='Closed':
        aid=st.selectbox('Response action',[x['id'] for x in active],format_func=lambda i:next(x['title'] for x in active if x['id']==i))
        item=next(x for x in active if x['id']==aid)
        with st.form(f'response-{case_id}-{aid}-{item["status"]}'):
            target_action=st.selectbox('Action decision',['Approved','Declined'] if item['status']=='Proposed' else ['Simulated complete','Declined'])
            reason=st.text_area('Response decision justification',max_chars=4000)
            if st.form_submit_button('Record response decision'):
                try: repo.update_action(case_id,aid,target_action,reason);st.rerun()
                except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
with integrity_tab:
    st.caption('SHA-256 fingerprints of original uploaded bytes. The source bytes are not retained; compare by uploading a copy. This is not a tamper-proof chain of custody. Earlier imports have no retroactive fingerprint.')
    files=repo.evidence_files(case_id)
    if files:
        st.dataframe(pd.DataFrame(files),hide_index=True,width='stretch')
        fid=st.selectbox('Recorded evidence file',[f['id'] for f in files],format_func=lambda i:next(f"#{i} — {f['filename']}" for f in files if f['id']==i))
        comparison=st.file_uploader('File to compare',type=['json','csv'],key=f'compare-{case_id}-{fid}')
        if comparison is not None and st.button('Verify SHA-256 fingerprint',key=f'verify-{case_id}-{fid}'):
            try:
                matched=repo.verify_file(case_id,fid,comparison.getvalue())
                if matched: st.success('Fingerprint matches recorded import bytes.')
                else: st.error('Fingerprint differs from recorded import bytes.')
            except (ValueError,sqlite3.Error) as exc: st.error(str(exc))
        checks=repo.evidence_checks(case_id)
        if checks: st.dataframe(pd.DataFrame(checks),hide_index=True,width='stretch')
    else: st.info('Import additional training evidence in Analyst decisions to record a fingerprint.')
with export:
    payload=report(repo,case_id,r,results)
    st.download_button('Download Markdown report',to_markdown(payload),file_name=f'{case_id}.md',mime='text/markdown')
    st.download_button('Download JSON evidence report',to_json(payload),file_name=f'{case_id}.json',mime='application/json')
    st.download_button('Download HTML report',to_html(payload),file_name=f'{case_id}.html',mime='text/html')
    st.subheader('Analyst decision history');st.dataframe(pd.DataFrame(repo.history(case_id,'decisions')),hide_index=True)
    st.subheader('Application audit history');st.dataframe(pd.DataFrame(repo.history(case_id)),hide_index=True)
