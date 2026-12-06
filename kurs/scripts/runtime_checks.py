#!/usr/bin/env python3
"""Generate bounded real runtime events and retain actual Falco JSON alerts."""
import datetime
import json
import os
import pathlib
import pty
import select
import ssl
import subprocess
import time
import urllib.request

ROOT=pathlib.Path(__file__).resolve().parents[1]
ENV=dict(os.environ, MINIKUBE_HOME=str(ROOT/'.private/minikube'),
         KUBECONFIG=str(ROOT/'.private/kubeconfig-course'))
K=['kubectl','--context=kurs-go']

def now():return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')

def main():
    dest=ROOT/'evidence/20261206-stage08-checks/runtime'
    dest.mkdir(parents=True,exist_ok=False)
    checks=[]
    def run(label,cmd,data=None):
        q=subprocess.run(cmd,input=data,env=ENV,capture_output=True,text=True,timeout=120)
        (dest/(label+'.stdout.log')).write_text(q.stdout)
        (dest/(label+'.stderr.log')).write_text(q.stderr)
        (dest/(label+'.command.json')).write_text(json.dumps({'argv':cmd,'returncode':q.returncode},indent=2)+'\n')
        if q.returncode:raise RuntimeError(label+': '+q.stderr[:500])
        return q.stdout
    def check(label,v):
        checks.append({'name':label,'passed':bool(v)});print(label,bool(v),flush=True)
        if not v:raise RuntimeError(label)
    def alerts(since,label):
        raw=run(label,K+['-n','kurs-runtime','logs','-l','app.kubernetes.io/name=falco','-c','falco','--since-time='+since,'--tail=-1'])
        result=[]
        for line in raw.splitlines():
            try:obj=json.loads(line)
            except ValueError:continue
            if obj.get('rule'):result.append(obj)
        return result

    run('falco-ready',K+['-n','kurs-runtime','rollout','status','daemonset/kurs-falco','--timeout=120s'])
    run('falco-startup',K+['-n','kurs-runtime','logs','-l','app.kubernetes.io/name=falco','-c','falco','--tail=100'])
    run('falco-driver-details',K+['-n','kurs-runtime','get','daemonset','kurs-falco','-o','json'])
    pods=json.loads(run('application-containers',K+['-n','kurs','get','pods','-o','json']))
    appids=[c['containerID'].split('://')[-1] for p in pods['items'] for c in p.get('status',{}).get('containerStatuses',[])]
    normal_start=now()
    pf=subprocess.Popen(K+['-n','kurs','port-forward','deployment/gateway','18446:8443','--address=127.0.0.1'],env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    creds=ROOT/'.private/stage04-credentials'
    context=ssl.create_default_context(cafile=str(creds/'ca.crt'))
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen('https://127.0.0.1:18446/readyz',context=context,timeout=1).close();break
            except OSError:time.sleep(.25)
        login=urllib.request.Request('https://127.0.0.1:18446/auth/login',
            data=json.dumps({'username':'student','password':(creds/'password').read_text().strip()}).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(login,context=context,timeout=5) as z:token=json.load(z)['access_token']
        statuses=[]
        for _ in range(30):
            req=urllib.request.Request('https://127.0.0.1:18446/api/echo',headers={'Authorization':'Bearer '+token})
            with urllib.request.urlopen(req,context=context,timeout=3) as z:statuses.append(z.status)
        check('30 normal authenticated requests successful',statuses==[200]*30)
        time.sleep(3)
    finally:
        pf.terminate();pf.communicate(timeout=10)
    normal_end=now()
    normal_alerts=alerts(normal_start,'normal-falco-log')
    relevant=[v for v in normal_alerts if any(i.startswith(v.get('output_fields',{}).get('container.id','!')) for i in appids)]
    (dest/'normal-sample.json').write_text(json.dumps({'start':normal_start,'end':normal_end,'http_requests':30,'application_alerts':len(relevant),'alerts':relevant,'scope':'alerts correlated to the five application containers, not all host events'},indent=2)+'\n')

    namespace={'apiVersion':'v1','kind':'Namespace','metadata':{'name':'kurs-scenarios','labels':{'pod-security.kubernetes.io/enforce':'restricted','pod-security.kubernetes.io/enforce-version':'v1.37'}}}
    pod={'apiVersion':'v1','kind':'Pod','metadata':{'name':'runtime-probe','namespace':'kurs-scenarios','labels':{'app':'runtime-probe'}},
        'spec':{'automountServiceAccountToken':False,'restartPolicy':'Never',
        'securityContext':{'runAsNonRoot':True,'runAsUser':65532,'runAsGroup':65532,'fsGroup':65532,'seccompProfile':{'type':'RuntimeDefault'}},
        'containers':[{'name':'probe','image':'alpine:3.22','imagePullPolicy':'Never','command':['/bin/sh','-c','sleep 600'],
            'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
            'resources':{'requests':{'cpu':'5m','memory':'8Mi'},'limits':{'cpu':'100m','memory':'24Mi'}},
            'volumeMounts':[{'name':'scratch','mountPath':'/tmp'}]}], 'volumes':[{'name':'scratch','emptyDir':{'sizeLimit':'8Mi'}}]}}
    deny={'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'default-deny','namespace':'kurs-scenarios'},'spec':{'podSelector':{},'policyTypes':['Ingress','Egress']}}
    run('create-namespace',K+['apply','-f','-'],json.dumps(namespace))
    run('create-policy-and-probe',K+['apply','-f','-'],json.dumps({'apiVersion':'v1','kind':'List','items':[deny,pod]}))
    try:
        run('probe-ready',K+['-n','kurs-scenarios','wait','pod/runtime-probe','--for=condition=Ready','--timeout=90s'])
        probe=json.loads(run('probe-identity',K+['-n','kurs-scenarios','get','pod','runtime-probe','-o','json']))
        cid=probe['status']['containerStatuses'][0]['containerID'].split('://')[-1]
        time.sleep(3)
        event_start=now()
        run('controlled-marker-write',K+['-n','kurs-scenarios','exec','runtime-probe','--','sh','-c','printf "controlled-event\\n" > /tmp/kurs-forbidden'])
        # A real PTY is required for the built-in terminal-shell rule.
        cmd=K+['-n','kurs-scenarios','exec','-it','runtime-probe','--','sh','-c','id; sleep 1']
        master,slave=pty.openpty()
        process=subprocess.Popen(cmd,stdin=slave,stdout=slave,stderr=slave,env=ENV,start_new_session=True)
        os.close(slave);out=bytearray();deadline=time.monotonic()+20
        try:
            while time.monotonic()<deadline:
                ready,_,_=select.select([master],[],[],.5)
                if ready:
                    try:chunk=os.read(master,65536)
                    except OSError:break
                    if not chunk:break
                    out.extend(chunk)
                if process.poll() is not None and not ready:break
            if process.poll() is None:process.kill()
            rc=process.wait(timeout=5)
        finally:os.close(master)
        (dest/'terminal-shell.stdout.log').write_bytes(out)
        (dest/'terminal-shell.command.json').write_text(json.dumps({'argv':cmd,'returncode':rc,'real_pty':True},indent=2)+'\n')
        check('terminal command executed',rc==0)
        time.sleep(4)
        events=alerts(event_start,'scenario-falco-log')
        matched=[e for e in events if cid.startswith(e.get('output_fields',{}).get('container.id','!'))]
        custom=[e for e in matched if e['rule']=='Kurs Write protected marker']
        builtin=[e for e in matched if e['rule']=='Terminal shell in container']
        check('custom rule produced correlated real alert',bool(custom))
        check('built-in terminal rule produced correlated real alert',bool(builtin))
        (dest/'selected-alerts.json').write_text(json.dumps(custom+builtin,indent=2)+'\n')
        (dest/'summary.json').write_text(json.dumps({'checks':checks,'passed':all(c['passed'] for c in checks),
            'normal_requests':30,'normal_application_alerts':len(relevant),'custom_alerts':len(custom),'builtin_alerts':len(builtin),
            'limitations':['bounded normal-traffic sample, not a population-wide false-positive rate','ARM64 kernel lacks legacy open/creat tracepoints for optional TOCTOU mitigation; real openat/execve alerts verified']},indent=2)+'\n')
    finally:
        run('delete-probe',K+['-n','kurs-scenarios','delete','pod','runtime-probe','--ignore-not-found=true'])

if __name__=='__main__':main()
