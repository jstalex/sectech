import json,pathlib,shlex,subprocess,sys,time,urllib.parse
R=pathlib.Path(__file__).resolve().parent;E=R/'evidence';E.mkdir(exist_ok=True)
def run(*args,show=True,ok=True):
 p=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 if show:print('$ '+shlex.join(args),flush=True);print(p.stdout.strip(),flush=True)
 if ok and p.returncode:raise RuntimeError(p.stdout)
 return p.stdout

def k(*a,**kw):return run('kubectl',*a,**kw)
def passed(name,good=True):
 print(('PASS: ' if good else 'FAIL: ')+name,flush=True)
 with (E/'checks.jsonl').open('a') as f:f.write(json.dumps({'check':name,'passed':good})+'\n')
 assert good,name

def cfg():return json.loads((E/'endpoints.json').read_text())
def request(label,path='/get',host='httpbin.local',method='GET',headers=(),data=None,expect=200,istio=False,internal=False):
 c=cfg();url=(f"http://{c['ip']}:{c['istio_port'] if istio else c['nginx_port']}"+path)
 cmd=['curl','--noproxy','*','--path-as-is','-sS','--connect-timeout','2','--max-time','5','-o','/dev/null','-w','HTTP %{http_code}\\n','-H','Host: '+host,'-X',method]
 for h in headers:cmd+=['-H',h]
 if data is not None:cmd+=['--data-raw',data]
 if internal:
  url='http://ingress-nginx-controller.ingress-nginx.svc.cluster.local'+path
  cmd=['kubectl','exec','internal-client','--']+cmd
 cmd+=[url]
 for _ in range(25):
  out=run(*cmd,show=False,ok=False)
  if f'HTTP {expect}' in out:break
  time.sleep(1)
 print('$ '+shlex.join(cmd),flush=True);print(out.strip(),flush=True);passed(label,f'HTTP {expect}' in out)
 return out

def audit_raw():return k('exec','-n','ingress-nginx','deploy/ingress-nginx-controller','-c','controller','--','cat','/var/log/audit/modsec_audit.log',show=False)
def audit_objects(raw):
 out=[];decoder=json.JSONDecoder();s=raw.strip()
 while s:
  obj,end=decoder.raw_decode(s);out.append(obj);s=s[end:].lstrip()
 return out

def rule_ids(obj):
 ids=[]
 def walk(x):
  if isinstance(x,dict):
   for key,v in x.items():
    if key.lower()=='ruleid':ids.append(str(v))
    else:walk(v)
  elif isinstance(x,list):
   for v in x:walk(v)
 walk(obj);return sorted(set(ids))

def find_audit(marker,required=None):
 for _ in range(20):
  raw=audit_raw();items=[j for j in audit_objects(raw) if marker in str(j.get('transaction',{}).get('request',{}).get('uri',''))]
  if items and (required is None or any(x.startswith(required) for x in rule_ids(items[-1]))):break
  time.sleep(1)
 good=bool(items) and (required is None or any(x.startswith(required) for x in rule_ids(items[-1])))
 if not good:print(raw[-3000:]);passed('audit event '+marker,False)
 j=items[-1];tx=j['transaction'];ids=rule_ids(j)
 print('Audit: uri='+tx['request']['uri'],flush=True)
 print('client='+str(tx.get('client_ip'))+' status='+str(tx.get('response',{}).get('http_code'))+' ruleIds='+','.join(ids),flush=True)
 (E/(marker+'.json')).write_text(json.dumps(j,indent=2));passed('audit event '+marker,True)
 return j

def install():
 k('rollout','status','deployment/ingress-nginx-controller','-n','ingress-nginx','--timeout=300s')
 k('get','pods','-n','ingress-nginx');k('get','svc','ingress-nginx-controller','-n','ingress-nginx')
 k('exec','-n','ingress-nginx','deploy/ingress-nginx-controller','--','ls','/etc/nginx/owasp-modsecurity-crs/')
 k('exec','-n','ingress-nginx','deploy/ingress-nginx-controller','--','/nginx-ingress-controller','--version')
 ip=run('minikube','ip',show=False).strip()
 port=k('get','svc','ingress-nginx-controller','-n','ingress-nginx','-o','jsonpath={.spec.ports[?(@.name=="http")].nodePort}',show=False).strip()
 (E/'endpoints.json').write_text(json.dumps({'ip':ip,'nginx_port':port}))
 k('apply','-f',str(R/'apps.yaml'));k('rollout','status','deploy/httpbin','--timeout=240s');k('wait','pod/internal-client','--for=condition=Ready','--timeout=240s')
 for n in ['httpbin','httpbin-discovery','httpbin-allow']:k('apply','-f',str(R/(n+'-ingress.yaml')))
 k('get','ingress');k('get','pods','-o','wide');passed('Ingress and applications ready')
 request('clean GET is allowed',path='/get?lab8=persist-marker')

def crs():
 request('Path Traversal blocked',path='/get?file=../../../../etc/passwd&lab8=traversal',expect=403)
 find_audit('traversal','930')
 request('SQL injection blocked',path='/get?id='+urllib.parse.quote("1' OR '1'='1",safe='')+'&lab8=sqli',expect=403)
 find_audit('sqli','942')
 request('XSS blocked',path='/get?q='+urllib.parse.quote('<script>alert(1)</script>',safe='')+'&lab8=xss',expect=403)
 find_audit('xss','941')
 request('clean GET still allowed')

def debug():
 request('debug=true blocked',path='/get?debug=true&lab8=debug',expect=403);find_audit('lab8=debug','100008')
 request('debug=false allowed',path='/get?debug=false')

def detection():
 request('separate Discovery Ingress permits attack',host='discovery.local',path='/get?debug=true&lab8=discovery')
 find_audit('discovery','100008')
 request('main Ingress still blocks same request',path='/get?debug=true&lab8=still-blocking',expect=403)
 k('get','ingress','httpbin','httpbin-discovery')

def api():
 request('POST without Content-Type blocked',path='/post?lab8=missing-type',method='POST',headers=['Content-Type:'],data='{}',expect=403);find_audit('missing-type','100020')
 request('POST form blocked',path='/post?lab8=form-type',method='POST',headers=['Content-Type: application/x-www-form-urlencoded'],data='a=1',expect=403);find_audit('form-type','100021')
 request('POST application/json allowed',path='/post',method='POST',headers=['Content-Type: application/json'],data='{"ok":true}')
 request('JSON with charset allowed',path='/post',method='POST',headers=['Content-Type: application/json; charset=utf-8'],data='{"ok":true}')
 request('GET unaffected by POST rule')

def allowlist():
 k('get','pod','internal-client','-o','wide')
 request('client outside allowlist remains blocked',host='allow.local',path='/get?debug=true&lab8=outside-allowlist',expect=403)
 request('forged X-Forwarded-For does not bypass WAF',host='allow.local',path='/get?debug=true',headers=['X-Forwarded-For: 10.244.0.99'],expect=403)
 request('internal client in 10.244.0.0/16 is allowlisted',host='allow.local',path='/get?debug=true&lab8=inside-allowlist',internal=True)
 j=find_audit('lab8=inside-allowlist','100008');passed('allowlist uses actual internal source IP',str(j['transaction'].get('client_ip','')).startswith('10.244.'))
 request('internal client cannot bypass main Ingress',path='/get?debug=true',expect=403,internal=True)

def volume():
 k('get','pvc','waf-audit','-n','ingress-nginx')
 old=k('get','pod','-l','app.kubernetes.io/component=controller','-n','ingress-nginx','-o','jsonpath={.items[0].metadata.uid}',show=False).strip()
 before=audit_raw();(E/'audit-before.jsonl').write_text(before)
 k('rollout','restart','deployment/ingress-nginx-controller','-n','ingress-nginx');k('rollout','status','deployment/ingress-nginx-controller','-n','ingress-nginx','--timeout=300s')
 new=k('get','pod','-l','app.kubernetes.io/component=controller','-n','ingress-nginx','-o','jsonpath={.items[0].metadata.uid}',show=False).strip()
 passed('controller Pod recreated',old!=new)
 after=audit_raw();passed('audit records survived Pod recreation','persist-marker' in after)
 print('Audit PVC: waf-audit mounted at /var/log/audit\nOld Pod UID: '+old+'\nNew Pod UID: '+new,flush=True)
 print('Audit bytes before='+str(len(before.encode()))+' after='+str(len(after.encode())),flush=True)
 request('WAF available after restart')

def istio():
 run('istioctl','version','--remote=false')
 run('istioctl','install','--set','profile=default','--set','values.gateways.istio-ingressgateway.type=NodePort','-y')
 k('rollout','status','deploy/istiod','-n','istio-system','--timeout=300s');k('rollout','status','deploy/istio-ingressgateway','-n','istio-system','--timeout=300s')
 k('get','pods','-n','istio-system');k('apply','-f',str(R/'istio-gateway.yaml'))
 c=cfg();c['istio_port']=k('get','svc','istio-ingressgateway','-n','istio-system','-o','jsonpath={.spec.ports[?(@.name=="http2")].nodePort}',show=False).strip();(E/'endpoints.json').write_text(json.dumps(c))
 request('Istio routes clean request before WAF',istio=True)
 request('Istio has no debug protection before Wasm',istio=True,path='/get?debug=true')

def coraza():
 k('apply','-f',str(R/'coraza-plugin.yaml'));k('get','wasmplugin','-n','istio-system')
 request('Coraza blocks banned header',istio=True,headers=['x-user-type: baned'],expect=403)
 request('Coraza blocks debug=true',istio=True,path='/get?debug=true',expect=403)
 request('Coraza permits clean request',istio=True)
 request('Coraza permits regular user',istio=True,headers=['x-user-type: regular'])
 out=k('logs','-n','istio-system','deploy/istio-ingressgateway','--tail=100',show=False)
 print('$ kubectl logs -n istio-system deploy/istio-ingressgateway | grep -i coraza',flush=True)
 lines=[l for l in out.splitlines() if 'coraza' in l.lower() or 'denied by header' in l or 'Debug Parameter' in l]
 print('\n'.join(lines[-6:]),flush=True);(E/'coraza.log').write_text(out)


def collect():
 try:(E/'audit-final.jsonl').write_text(audit_raw())
 except Exception:pass
 checks=[json.loads(l) for l in (E/'checks.jsonl').read_text().splitlines()] if (E/'checks.jsonl').exists() else []
 print('TOTAL CHECKS: '+str(len(checks))+'; PASSED: '+str(sum(j['passed'] for j in checks)),flush=True)
 assert checks and all(j['passed'] for j in checks)
if __name__=='__main__':globals()[sys.argv[1]]()
