import argparse,re,os,pathlib,subprocess,json,time,ssl,urllib.request,urllib.error,urllib.parse,yaml
args=argparse.ArgumentParser();args.add_argument('--run',required=True);args=args.parse_args()
if not re.fullmatch(r'[A-Za-z0-9_.-]+',args.run):raise SystemExit('invalid run')
r=pathlib.Path(__file__).resolve().parents[1];env=dict(os.environ,MINIKUBE_HOME=str(r/'.private/minikube'),KUBECONFIG=str(r/'.private/kubeconfig-course'));e=r/'evidence'/args.run;e.mkdir(parents=True,exist_ok=False);k=['kubectl','--context=kurs-go'];checks=[]
def run(label,cmd,expected=0):
 q=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=120)
 (e/(label+'.stdout.log')).write_text(q.stdout);(e/(label+'.stderr.log')).write_text(q.stderr)
 (e/(label+'.command.json')).write_text(json.dumps({'argv':cmd,'returncode':q.returncode,'expected_returncode':expected},indent=2)+'\n')
 check(label,q.returncode==expected)
 return q.stdout
def check(label,v):
 checks.append({'name':label,'passed':bool(v)});print(label,v,flush=True)
 if not v:raise RuntimeError(label)
config=yaml.safe_load((r/'.private/kubeconfig-course').read_text());cluster=next(x['cluster'] for x in config['clusters'] if x['name']=='kurs-go');ctx=ssl.create_default_context(cafile=cluster['certificate-authority'])
for path,expected in [('/api',401),('/readyz',200),('/livez',200)]:
 try:
  with urllib.request.urlopen(cluster['server']+path,context=ctx,timeout=5) as z:status=z.status
 except urllib.error.HTTPError as z:status=z.code
 check('anonymous '+path+' returns '+str(expected),status==expected)
run('default-sa-cannot-read-secrets',k+['auth','can-i','get','secrets','-n','kurs','--as=system:serviceaccount:kurs:default'],1)
run('default-sa-cannot-create-deployments',k+['auth','can-i','create','deployments','-n','kurs','--as=system:serviceaccount:kurs:default'],1)
run('cert-expiration',['minikube','-p','kurs-go','ssh','--','sudo /var/lib/minikube/binaries/v1.37.3/kubeadm certs check-expiration --cert-dir /var/lib/minikube/certs'])
run('etcd-needs-client-certificate',k+['-n','kube-system','exec','etcd-kurs-go','--','etcdctl','--endpoints=https://127.0.0.1:2379','--cacert=/var/lib/minikube/certs/etcd/ca.crt','--dial-timeout=2s','--command-timeout=3s','endpoint','health'],1)
dashboard=run('dashboard-inventory',k+['get','deployments','-A','-o','jsonpath={range .items[?(@.metadata.namespace=="kubernetes-dashboard")]}{.metadata.name}{end}'])
check('dashboard not deployed', dashboard.strip()=='')
run('application-ready',k+['-n','kurs','wait','pod','--all','--for=condition=Ready','--timeout=90s'])
pf=subprocess.Popen(k+['-n','kurs-monitoring','port-forward','deployment/prometheus','19091:9090','--address=127.0.0.1'],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
 for _ in range(40):
  try:
   with urllib.request.urlopen('http://127.0.0.1:19091/api/v1/query?'+urllib.parse.urlencode({'query':'up{job="kurs-gateway"}'}),timeout=2) as z:d=json.load(z)
   if d.get('data',{}).get('result'):break
  except (OSError,ValueError):pass
  time.sleep(1)
 (e/'prometheus-up.json').write_text(json.dumps(d,indent=2)+'\n')
 check('Prometheus actual scrape target UP',d['status']=='success' and len(d['data']['result'])==1 and d['data']['result'][0]['value'][1]=='1')
 with urllib.request.urlopen('http://127.0.0.1:19091/api/v1/targets',timeout=3) as z:targets=json.load(z)
 (e/'prometheus-targets.json').write_text(json.dumps(targets,indent=2)+'\n')
finally:
 pf.terminate();pf.communicate(timeout=10)
(e/'checks.json').write_text(json.dumps({'passed':all(c['passed'] for c in checks),'checks':checks},indent=2)+'\n')

run('audited-configmap-request',k+['get','configmap','gateway-routing','-n','kurs','-o','name'])
raw=run('real-audit-log',['minikube','-p','kurs-go','ssh','--','sudo tail -n 500 /var/log/kurs-apiserver/audit.log'])
events=[json.loads(line) for line in raw.splitlines() if line.startswith('{')]
event=next(v for v in reversed(events) if '/namespaces/kurs/configmaps/gateway-routing' in v.get('requestURI','') and v.get('stage')=='ResponseComplete')
check('real Metadata audit Event for course ConfigMap',event['responseStatus']['code']==200 and 'requestObject' not in event)
(e/'audit-event.json').write_text(json.dumps(event,indent=2)+'\n')
(e/'checks.json').write_text(json.dumps({'passed':all(c['passed'] for c in checks),'checks':checks},indent=2)+'\n')
