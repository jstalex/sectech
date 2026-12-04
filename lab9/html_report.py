import html,json,pathlib,subprocess
from checks import KB,controls,results,totals
p=pathlib.Path('lab9/evidence')
cmd=['minikube','ssh','--',KB+' --targets master,node,etcd,controlplane,policies --json']
print('$ '+' '.join(cmd)+' > lab9/evidence/html-scan.json',flush=True)
r=subprocess.run(cmd,text=True,capture_output=True,check=True)
j=json.loads(r.stdout);(p/'html-scan.json').write_text(json.dumps(j,indent=2))
rows=''.join('<tr><td>'+html.escape(str(x['test_number']))+'</td><td>'+html.escape(x['status'])+'</td><td>'+html.escape(x['test_desc'])+'</td><td>'+html.escape(x['remediation'])+'</td></tr>' for x in results(j))
doc='<html lang="ru"><meta charset="utf-8"><title>Аудит Kubernetes</title><style>body{font:14px sans-serif;margin:32px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:6px;text-align:left}th{background:#eee}</style><h1>Аудит Kubernetes</h1><p>kube-bench 0.10.7, CIS 1.10</p><p>'+html.escape(str(totals(j)))+'</p><table><tr><th>ID</th><th>Статус</th><th>Проверка</th><th>Рекомендация</th></tr>'+rows+'</table></html>'
(p/'report.html').write_text(doc)
assert '<table>' in doc and len(results(j))>100
print('HTML report: lab9/evidence/report.html')
print('Rows: '+str(len(results(j)))+'; bytes: '+str(len(doc.encode())))
print('PASS: HTML includes every check and remediation')
