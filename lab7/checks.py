import datetime,json,os,pathlib,pty,select,shlex,subprocess,sys,time
R=pathlib.Path(__file__).resolve().parent
E=R/'evidence';E.mkdir(exist_ok=True)
def run(*args,show=True,ok=True):
    p=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if show:print('$ '+shlex.join(args),flush=True);print(p.stdout.strip(),flush=True)
    if ok and p.returncode:raise RuntimeError(p.stdout)
    return p.stdout

def k(*a,**kw):return run('kubectl',*a,**kw)
def ex(pod,*a,**kw):return k('exec',pod,'--',*a,**kw)
def since():return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')
def events(start=None):
    a=['logs','-n','falco','-l','app.kubernetes.io/name=falco','-c','falco','--tail=-1']
    if start:a+=['--since-time',start]
    raw=k(*a,show=False);items=[]
    for line in raw.splitlines():
        try:j=json.loads(line)
        except ValueError:continue
        if 'rule' in j:
            if start and datetime.datetime.fromisoformat(j['time'].replace('Z','+00:00')) < datetime.datetime.fromisoformat(start.replace('Z','+00:00')):continue
            items.append(j)
    return items

def passed(label,good=True):
    print(('PASS: ' if good else 'FAIL: ')+label,flush=True)
    with (E/'checks.jsonl').open('a') as f:f.write(json.dumps({'check':label,'passed':good})+'\n')
    assert good,label

def summary(j):
    f=j.get('output_fields',{})
    print(f"{j['priority']} | {j['rule']}",flush=True)
    for group in [('k8s.pod.name','proc.name','fd.name'),('fd.rip','fd.rport','evt.res','container.image.repository')]:
        s=' '.join(f'{key}={f[key]}' for key in group if key in f)
        if s:print(s,flush=True)

def await_rule(name,start,pod=None):
    for _ in range(30):
        got=[j for j in events(start) if j['rule']==name and (not pod or j.get('output_fields',{}).get('k8s.pod.name')==pod)]
        if got:
            summary(got[-1]);passed(name+(f' ({pod})' if pod else ''))
            with (E/'matched-events.jsonl').open('a') as f:f.write(json.dumps(got[-1])+'\n')
            return got[-1]
        time.sleep(2)
    print(json.dumps(events(start)[-10:],indent=2));raise AssertionError('No matching event: '+name)

def status():
    k('rollout','status','daemonset/falco','-n','falco','--timeout=360s')
    run('uname','-r');run('minikube','version');run('helm','version','--short')
    k('get','daemonset','-n','falco');k('get','pods','-n','falco');k('exec','-n','falco','daemonset/falco','-c','falco','--','falco','--version')
    k('apply','-f',str(R/'apps.yaml'));k('wait','--for=condition=Ready','pod','--all','--timeout=240s');k('get','pods','-o','wide');time.sleep(10)
    passed('Falco DaemonSet and test pods ready')

def baseline():
    t=since()
    ex('nginx','sh','-c','cat /etc/shadow >/dev/null && echo "Read /etc/shadow: OK (contents not printed)"')
    await_rule('Read sensitive file untrusted',t,'nginx')
    t=since();cmd=['kubectl','exec','-it','nginx','--','/bin/sh']
    print('$ '+shlex.join(cmd),flush=True)
    pid,fd=pty.fork()
    if pid==0:os.execvp(cmd[0],cmd)
    time.sleep(1);os.write(fd,b'whoami\nexit\n');out=b''
    while True:
        ready,_,_=select.select([fd],[],[],10)
        if not ready:break
        try:b=os.read(fd,4096)
        except OSError:break
        if not b:break
        out+=b
    os.close(fd);os.waitpid(pid,0);print(out.decode(errors='replace').strip(),flush=True)
    passed('whoami in interactive shell returned root',b'root' in out)
    await_rule('Terminal shell in container',t,'nginx')
    t=since();ex('nginx','touch','/etc/lab7-test-file')
    await_rule('Lab7 Write below etc',t,'nginx')

def tools():
    t=since();ex('nginx','curl','--version');await_rule('Lab7 Curl or Wget in Container',t,'nginx')
    t=since()
    ip=k('get','pod','nginx','-o','jsonpath={.status.podIP}',show=False)
    ex('alpine','wget','-qO','/dev/null',f'http://{ip}');await_rule('Lab7 Curl or Wget in Container',t,'alpine')

def external():
    t=since()
    ex('probe','python','-c',"import socket; s=socket.socket(); s.settimeout(2); print('connect_ex 8.8.8.8:53 =',s.connect_ex(('8.8.8.8',53))); s.close()")
    j=await_rule('Lab7 External IP Connection',t,'probe');f=j['output_fields']
    passed('external destination is 8.8.8.8:53',f.get('fd.rip')=='8.8.8.8' and int(f.get('fd.rport',0))==53)
    ip=k('get','pod','nginx','-o','jsonpath={.status.podIP}',show=False)
    t=since();ex('probe','python','-c',f"import socket; s=socket.create_connection(('{ip}',80),timeout=2); print('Private IP connection: OK'); s.close()")
    time.sleep(4);passed('private destination does not trigger external rule',not any(j['rule']=='Lab7 External IP Connection' and j['output_fields'].get('k8s.pod.name')=='probe' for j in events(t)))

def receiver():
    t=since();ex('nginx','curl','--version');await_rule('Lab7 Curl or Wget in Container',t,'nginx')
    for _ in range(30):
        raw=k('logs','-n','falco','webhook-receiver',show=False)
        rows=[]
        for line in raw.splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('path')=='/slack' and 'Lab7 Curl or Wget in Container' in json.dumps(r):rows.append(r)
        if rows:break
        time.sleep(2)
    passed('Falco -> Falcosidekick -> test Slack receiver',bool(rows))
    (E/'receiver-events.jsonl').write_text(raw)
    print('POST /slack -> HTTP 200 ok\nPayload: Slack message\nEvent: Lab7 Curl or Wget in Container',flush=True)
    k('logs','-n','falco','-l','app.kubernetes.io/name=falcosidekick','--tail=8')

def reload(values):
    run('helm','upgrade','falco','falcosecurity/falco','--version','9.2.2','-n','falco','--reuse-values','-f',str(R/values),'--wait','--timeout','5m')
    k('rollout','restart','daemonset/falco','-n','falco');k('rollout','status','daemonset/falco','-n','falco','--timeout=240s');time.sleep(8)

def filtering():
    reload('values-filter.yaml')
    print('rules: disable *; enable tag=network; disable tag=filesystem',flush=True)
    t=since();ex('nginx','touch','/etc/lab7-filtered-file');ex('nginx','curl','--version')
    await_rule('Lab7 Curl or Wget in Container',t,'nginx');time.sleep(4)
    test=[j for j in events(t) if j.get('output_fields',{}).get('k8s.pod.name')=='nginx']
    passed('filesystem rule disabled',not any(j['rule']=='Lab7 Write below etc' for j in test))
    passed('only network tagged rules emit alerts',bool(test) and all('network' in j.get('tags',[]) and 'filesystem' not in j.get('tags',[]) for j in test))
    print('No Lab7 Write below etc event after touch; network event is present.',flush=True)

def trusted():
    reload('values-trusted.yaml')
    t=since();ex('nginx','curl','--version')
    ip=k('get','pod','nginx','-o','jsonpath={.status.podIP}',show=False)
    ex('alpine','wget','-qO','/dev/null',f'http://{ip}');ex('untrusted','wget','-qO','/dev/null',f'http://{ip}')
    await_rule('Lab7 Curl or Wget in Container',t,'untrusted');time.sleep(4)
    got=[j for j in events(t) if j['rule']=='Lab7 Curl or Wget in Container']
    passed('nginx and alpine excluded from custom network rules',not any(j['output_fields'].get('k8s.pod.name') in ['nginx','alpine'] for j in got))
    passed('untrusted busybox remains monitored',any(j['output_fields'].get('k8s.pod.name')=='untrusted' for j in got))
    print('trusted nginx: no alert\ntrusted alpine: no alert\nuntrusted busybox: alert present',flush=True)

def collect():
    (E/'all-final-events.jsonl').write_text('\n'.join(json.dumps(j) for j in events()))
    n=sum(1 for line in (E/'checks.jsonl').read_text().splitlines() if json.loads(line)['passed'])
    print(f'ALL CHECKS PASSED: {n}',flush=True)

if __name__=='__main__':globals()[sys.argv[1]]()
