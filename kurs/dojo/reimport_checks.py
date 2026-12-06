#!/usr/bin/env python3
"""Transfer downloaded CI reports to local Dojo, then close fixed findings."""
import argparse
import json
import pathlib
import requests
import time

ROOT=pathlib.Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser();p.add_argument('phase',choices=['baseline-ci','fixed']);a=p.parse_args()
    dest=ROOT/'evidence'/('20261206-stage10-'+a.phase)/'dojo';dest.mkdir(parents=True,exist_ok=False)
    state=json.loads((ROOT/'evidence/20261206-stage10-imports/dojo/baseline-state.json').read_text())
    reports=ROOT/'evidence/20261206-stage09-release/extracted/kurs-security-47653401508-1'
    session=requests.Session();session.headers['Authorization']='Token '+(ROOT/'.private/dojo-api-token').read_text().strip()
    base='http://127.0.0.1:18090/api/v2/'
    def api(label,method,path,expected=200,**kwargs):
        q=session.request(method,base+path,timeout=180,**kwargs)
        (dest/(label+'.response.json')).write_text(q.text+'\n')
        (dest/(label+'.request.json')).write_text(json.dumps({'method':method,'path':path,'status':q.status_code,'expected':expected},indent=2)+'\n')
        if q.status_code!=expected:raise RuntimeError(label+': HTTP '+str(q.status_code)+' '+q.text[:500])
        return q.json()
    api('link-ci-source','PATCH','engagements/'+str(state['engagement'])+'/',json={
        'description':'Real CI reports transferred locally; baseline, deduplication and remediation checks.',
        'build_id':'47653401508','commit_hash':'b746c3a1670adc917319cda10d5f98e11d8e8582',
        'branch_tag':'kurs/go-minikube-devsecops','source_code_management_uri':'https://github.com/jstalex/sectech'})
    for label,parser,before,after,title in [
        ('semgrep','Semgrep JSON Report','sast-before.json','sast-after.json','Semgrep CE'),
        ('checkov','Checkov Scan','iac-docker-before.json','iac-docker-application.json','Checkov IaC'),
        ('trivy','Trivy Scan','sca-before.json','sca-application.json','Trivy SCA')]:
        api('title-'+label,'PATCH','tests/'+str(state['tests'][label])+'/',json={'title':title})
        filename=after if a.phase=='fixed' else before
        with (reports/filename).open('rb') as f:
            data=api('reimport-'+label,'POST','reimport-scan/',201,
                data={'test':state['tests'][label],'scan_type':parser,'minimum_severity':'Info',
                      'close_old_findings':'true' if a.phase=='fixed' else 'false',
                      'active':'true','verified':'true'},files={'file':(filename,f,'application/json')})
        print(label+': '+a.phase+' HTTP 201',flush=True)
    for attempt in range(10):
        result=api('findings-'+str(attempt),'GET','findings/',params={'test__engagement':state['engagement'],'limit':100})
        active=sum(x['active'] for x in result['results'])
        if active==(0 if a.phase=='fixed' else 7):break
        time.sleep(1)
    if result['count']!=7 or active!=(0 if a.phase=='fixed' else 7):raise RuntimeError('Unexpected findings after reimport')
    mitigated=sum(bool(x['mitigated']) for x in result['results'])
    if a.phase=='fixed' and mitigated!=7:raise RuntimeError('Not all seven findings mitigated')
    summary={'phase':a.phase,'source_ci_run':47653401508,'total_historical':result['count'],
             'active':active,'mitigated':mitigated,'duplicates':sum(x['duplicate'] for x in result['results']),
             'tests':state['tests'],'passed':True}
    (dest/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)

if __name__=='__main__':main()
