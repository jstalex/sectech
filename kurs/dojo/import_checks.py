#!/usr/bin/env python3
"""Import actual course reports into the local-only Dojo and test reimport."""
import datetime
import json
import pathlib
import time
import requests

ROOT=pathlib.Path(__file__).resolve().parents[1]
DEST=ROOT/'evidence/20261206-stage10-imports/dojo'

def main():
    DEST.mkdir(parents=True,exist_ok=False)
    session=requests.Session()
    session.headers['Authorization']='Token '+(ROOT/'.private/dojo-api-token').read_text().strip()
    base='http://127.0.0.1:18090'
    records=[]
    def api(label,method,path,expected=200,**kwargs):
        started=time.monotonic()
        q=session.request(method,base+'/api/v2/'+path,timeout=180,**kwargs)
        (DEST/(label+'.response.json')).write_text(q.text+'\n')
        records.append({'label':label,'method':method,'path':path,'status':q.status_code,
                        'expected':expected,'seconds':round(time.monotonic()-started,3)})
        (DEST/'requests.json').write_text(json.dumps(records,indent=2)+'\n')
        if q.status_code!=expected:raise RuntimeError(label+': HTTP '+str(q.status_code)+' '+q.text[:500])
        return q.json()
    def findings(label,engagement):
        return api(label,'GET','findings/',params={'test__engagement':engagement,'limit':100})
    date=datetime.date.today().isoformat()
    ptype=api('create-product-type','POST','product_types/',201,json={'name':'Course DevSecOps','description':'Isolated local course exercise'})
    product=api('create-product','POST','products/',201,json={'name':'Kurs Go Gateway','description':'Go gateway with local Minikube security controls','prod_type':ptype['id']})
    engagement=api('create-engagement','POST','engagements/',201,json={'name':'Baseline and remediation',
        'product':product['id'],'target_start':date,'target_end':date,'status':'In Progress','engagement_type':'CI/CD'})
    eid=engagement['id']
    specs=[('semgrep','Semgrep JSON Report','20261206-stage05-sast/sast/before-report.json','20261206-stage05-sast/sast/after-report.json'),
           ('checkov','Checkov Scan','20261206-stage05-iac/iac/docker-before-command.stdout.log','20261206-stage05-iac/iac/docker-application-command.stdout.log'),
           ('trivy','Trivy Scan','20261206-stage05-sca/sca/before-report.json','20261206-stage05-sca/sca/application-report.json')]
    tests={}
    for label,parser,before,after in specs:
        with (ROOT/'evidence'/before).open('rb') as f:
            data=api('import-'+label,'POST','import-scan/',201,
                data={'engagement':eid,'scan_type':parser,'minimum_severity':'Info','active':'true',
                      'verified':'true','test_title':'Course '+label+' before and after'},
                files={'file':(label+'.json',f,'application/json')})
        tests[label]=data['test']
        print(label+': imported, test='+str(data['test']),flush=True)
    before_findings=findings('baseline-findings',eid)
    count_before=before_findings['count']
    if count_before!=7:raise RuntimeError('Expected 7 baseline findings, got '+str(count_before))
    active_before=sum(x['active'] for x in before_findings['results'])
    # Repeat the same Trivy scan into the same Test; it must not create duplicates.
    with (ROOT/'evidence'/specs[2][2]).open('rb') as f:
        api('dedup-reimport','POST','reimport-scan/',201,
            data={'test':tests['trivy'],'scan_type':'Trivy Scan','minimum_severity':'Info',
                  'close_old_findings':'false','active':'true','verified':'true'},
            files={'file':('trivy.json',f,'application/json')})
    duplicate_findings=findings('after-repeat-findings',eid)
    if duplicate_findings['count']!=count_before:raise RuntimeError('Repeat scan created duplicates')
    high=[x for x in before_findings['results'] if x['severity']=='High' and x['test']==tests['trivy']]
    if not high:raise RuntimeError('Expected HIGH dependency finding for triage')
    finding=high[0]
    api('triage-high-priority','PATCH','findings/'+str(finding['id'])+'/',200,
        json={'verified':True,'tags':['course','triaged','dependency-upgrade-required']})
    # Preserve the baseline IDs and counts for the real UI snapshots before remediation.
    state={'product':product['id'],'engagement':eid,'tests':tests,'baseline_findings':count_before,
           'baseline_active':active_before,'after_repeat_findings':duplicate_findings['count'],
           'triaged_high_finding':finding['id'],'ui_url':base+'/engagement/'+str(eid)}
    (DEST/'baseline-state.json').write_text(json.dumps(state,indent=2)+'\n')
    print(json.dumps(state),flush=True)

if __name__=='__main__':main()
