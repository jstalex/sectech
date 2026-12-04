import collections,html,json,pathlib,shlex,subprocess,sys,time
import yaml
R=pathlib.Path(__file__).resolve().parent
E=R/'evidence';E.mkdir(exist_ok=True)
KB='sudo /usr/local/bin/kube-bench --config-dir /etc/kube-bench/cfg --config /etc/kube-bench/cfg/config.yaml run --benchmark cis-1.10'
def run(*a,show=True,check=True):
 p=subprocess.run(a,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 out=p.stdout.replace('\r','')
 if show: print('$ '+shlex.join(a),flush=True);print(out.strip(),flush=True)
 if p.returncode and check:raise RuntimeError(p.stderr+'\n'+out)
 return out
def ssh(s,**kw):return run('minikube','ssh','--',s,**kw)
def passed(s,good=True):
 print(('PASS: ' if good else 'FAIL: ')+s,flush=True)
 with (E/'checks.jsonl').open('a') as f:f.write(json.dumps({'check':s,'passed':good})+'\n')
 assert good,s
def controls(j):return j['Controls'] if isinstance(j,dict) else j
def results(j):return [r for c in controls(j) for t in c['tests'] for r in t['results']]
def totals(j):return dict(collections.Counter(r['status'] for r in results(j)))
def scan(name,targets='master,node,etcd,controlplane,policies',ids=None):
 cmd=KB+' --targets '+targets+(' --check '+ids if ids else '')+' --json'
 print('$ minikube ssh -- '+shlex.quote(cmd)+' > '+name+'.json',flush=True)
 raw=ssh(cmd,show=False);j=json.loads(raw);(E/(name+'.json')).write_text(json.dumps(j,indent=2))
 print(name+': '+json.dumps(totals(j)),flush=True)
 return j
def selected(j,ids):
 rows={r['test_number']:r for r in results(j)}
 for i in ids:
  r=rows[i];print('['+r['status']+'] '+i+' '+r['test_desc'],flush=True)
 return rows
def backup(path):
 ssh('sudo mkdir -p /var/tmp/lab9-backup && sudo cp '+shlex.quote(path)+' /var/tmp/lab9-backup/'+pathlib.Path(path).name,show=False)
def write_node(path,obj,backup_first=True):
 if backup_first:backup(path)
 p=E/('patched-'+pathlib.Path(path).name);p.write_text(yaml.safe_dump(obj,sort_keys=False))
 run('minikube','cp',str(p),'/tmp/lab9-'+p.name,show=False)
 ssh('sudo install -o root -g root -m 600 /tmp/lab9-'+p.name+' /etc/kubernetes/.lab9-new && sudo mv /etc/kubernetes/.lab9-new '+shlex.quote(path))
def read_node(path):return yaml.safe_load(ssh('sudo cat '+shlex.quote(path),show=False))
def patch_flags(component,flags,probes=False):
 path='/etc/kubernetes/manifests/'+component+'.yaml';j=read_node(path);c=j['spec']['containers'][0]
 keys={v.split('=')[0] for v in flags};c['command']=[a for a in c['command'] if a.split('=')[0] not in keys]+flags
 if probes:
  port=next((int(a.split('=')[1]) for a in c['command'] if a.startswith('--secure-port=')),6443)
  for k in ('livenessProbe','readinessProbe','startupProbe'):
   if k in c:
    c[k].pop('httpGet',None);c[k]['tcpSocket']={'port':port}
 write_node(path,j)
 print(component+': '+', '.join(flags),flush=True)
def healthy():
 for _ in range(90):
  out=run('kubectl','get','--raw=/readyz','--request-timeout=5s',show=False,check=False)
  if out.strip()=='ok':break
  time.sleep(2)
 passed('API readyz authenticated request succeeds',out.strip()=='ok')
 run('kubectl','wait','node/minikube','--for=condition=Ready','--timeout=180s')
 run('kubectl','wait','pod','-l','tier=control-plane','-n','kube-system','--for=condition=Ready','--timeout=240s')
 run('kubectl','get','pods','-n','kube-system')
def setup():
 run('minikube','version');healthy();run('kubectl','get','nodes','-o','wide')
 ssh('sudo /usr/local/bin/kube-bench version');ssh('ls /etc/kube-bench/cfg/cis-1.10')
 passed('kube-bench installed on cluster node')
def baseline():
 j=scan('baseline');rows=selected(j,['1.2.1','1.2.15','1.3.2','1.4.1','1.2.16','1.2.17','1.2.18','1.2.19','4.2.2'])
 fails=[r for r in results(j) if r['status']=='FAIL'];passed('baseline contains at least three FAIL checks',len(fails)>=3)
 for r in fails[:3]:print('FAIL '+r['test_number']+': '+r['test_desc']+'\nRemediation: '+r['remediation'].strip(),flush=True)
def anonymous():
 patch_flags('kube-apiserver',['--anonymous-auth=false'],probes=True)
 time.sleep(30);healthy();j=scan('anonymous','master','1.2.1');selected(j,['1.2.1'])
 current=ssh("sudo ps -ef | grep '[k]ube-apiserver'",show=False)
 passed('API process has anonymous-auth=false','--anonymous-auth=false' in current)
 ip=run('minikube','ip',show=False).strip();status=run('curl','-k','-s','-o','/dev/null','-w','%{http_code}',f'https://{ip}:8443/api')
 passed('unauthenticated API request rejected with 401',status.strip()=='401')
 print('1.2.1 result: '+results(j)[0]['status']+'; runtime flag and HTTP 401 independently verified.',flush=True)
def profiling():
 for c in ['kube-apiserver','kube-controller-manager','kube-scheduler']:patch_flags(c,['--profiling=false'])
 time.sleep(45);healthy();j=scan('profiling','master','1.2.15,1.3.2,1.4.1');rows=selected(j,['1.2.15','1.3.2','1.4.1'])
 passed('all three profiling controls PASS',all(rows[i]['status']=='PASS' for i in ['1.2.15','1.3.2','1.4.1']))
def audit():
 ssh('sudo mkdir -p /var/log/apiserver && sudo chmod 700 /var/log/apiserver')
 write_node('/etc/kubernetes/audit-policy.yaml',{'apiVersion':'audit.k8s.io/v1','kind':'Policy','omitStages':['RequestReceived'],'rules':[{'level':'Metadata'}]},False)
 path='/etc/kubernetes/manifests/kube-apiserver.yaml';j=read_node(path);backup(path);c=j['spec']['containers'][0]
 flags=['--audit-policy-file=/etc/kubernetes/audit-policy.yaml','--audit-log-path=/var/log/apiserver/audit.log','--audit-log-maxage=30','--audit-log-maxbackup=10','--audit-log-maxsize=100']
 keys={a.split('=')[0] for a in flags};c['command']=[a for a in c['command'] if a.split('=')[0] not in keys]+flags
 for name,pathv,typev in [('audit-policy','/etc/kubernetes/audit-policy.yaml','File'),('audit-logs','/var/log/apiserver','Directory')]:
  c['volumeMounts'].append({'name':name,'mountPath':pathv,**({'readOnly':True} if typev=='File' else {})});j['spec']['volumes'].append({'name':name,'hostPath':{'path':pathv,'type':typev}})
 write_node(path,j,False);print('\n'.join(flags),flush=True);time.sleep(30);healthy()
 r=scan('audit','master','1.2.16,1.2.17,1.2.18,1.2.19');rows=selected(r,['1.2.16','1.2.17','1.2.18','1.2.19']);passed('all four audit controls PASS',all(x['status']=='PASS' for x in rows.values()))
 run('kubectl','get','configmaps','-n','default');raw=ssh('sudo tail -n 40 /var/log/apiserver/audit.log',show=False)
 events=[json.loads(l) for l in raw.splitlines() if l.startswith('{')];event=next((e for e in events if 'configmaps' in e.get('requestURI','')),events[-1]);(E/'audit-event.json').write_text(json.dumps(event,indent=2))
 print('$ sudo tail /var/log/apiserver/audit.log (selected event fields)',flush=True)
 print(json.dumps({k:event.get(k) for k in ['kind','stage','verb','requestURI','responseStatus']},indent=2),flush=True);passed('audit log contains real API Event',event.get('kind')=='Event')
def kubelet():
 path='/var/lib/kubelet/config.yaml';j=read_node(path)
 print('Before: '+json.dumps({'authentication':j.get('authentication'),'authorization':j.get('authorization')}),flush=True)
 j.setdefault('authentication',{}).setdefault('webhook',{})['enabled']=True;j['authentication'].setdefault('anonymous',{})['enabled']=False;j['authorization']={'mode':'Webhook'}
 write_node(path,j);ssh('sudo systemctl restart kubelet');time.sleep(15);healthy()
 ssh("sudo grep -A 14 '^authentication:' /var/lib/kubelet/config.yaml")
 r=scan('kubelet','node','4.2.1,4.2.2');rows=selected(r,['4.2.1','4.2.2']);passed('kubelet authentication and Webhook controls PASS',all(x['status']=='PASS' for x in rows.values()))
def final():
 j=scan('final');before=json.loads((E/'baseline.json').read_text());print('BEFORE '+json.dumps(totals(before))+'\nAFTER  '+json.dumps(totals(j)),flush=True)
 ids=['1.2.15','1.3.2','1.4.1','1.2.16','1.2.17','1.2.18','1.2.19','4.2.1','4.2.2'];rows=selected(j,ids);passed('required automated controls all PASS',all(rows[i]['status']=='PASS' for i in ids))
 a={r['test_number']:r for r in results(before)};reg=[r['test_number'] for r in results(j) if r['status']=='FAIL' and a.get(r['test_number'],{}).get('status')!='FAIL'];passed('no new FAIL results',not reg)
 (E/'summary.json').write_text(json.dumps({'before':totals(before),'after':totals(j),'required_ids':ids,'regressions':reg},indent=2))
if __name__=='__main__':globals()[sys.argv[1]]()
