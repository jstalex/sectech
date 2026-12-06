#!/usr/bin/env python3
"""Course-profile-only configuration audit and reversible hardening."""
import argparse
import collections
import json
import os
import pathlib
import shlex
import subprocess
import time
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENV = dict(os.environ, MINIKUBE_HOME=str(ROOT / '.private/minikube'),
           KUBECONFIG=str(ROOT / '.private/kubeconfig-course'))
MK = ['minikube', '-p', 'kurs-go']
K = ['kubectl', '--context=kurs-go']

def main():
    p = argparse.ArgumentParser()
    p.add_argument('operation', choices=['baseline', 'harden', 'final'])
    p.add_argument('--run', required=True)
    a = p.parse_args()
    dest = ROOT / 'evidence' / a.run / 'kubernetes'
    dest.mkdir(parents=True, exist_ok=True)

    def run(label, cmd, timeout=180):
        out = subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=timeout)
        (dest / (label + '.stdout.log')).write_text(out.stdout)
        (dest / (label + '.stderr.log')).write_text(out.stderr)
        (dest / (label + '.command.json')).write_text(json.dumps({
            'argv': cmd, 'returncode': out.returncode}, indent=2) + '\n')
        if out.returncode:
            raise RuntimeError(label + ': ' + out.stderr[:600])
        return out.stdout

    def ssh(label, command):
        return run(label, MK + ['ssh', '--', command]).replace('\r', '')

    def health(label):
        for i in range(60):
            q = subprocess.run(K + ['get', '--raw=/readyz', '--request-timeout=3s'],
                               env=ENV, capture_output=True, text=True, timeout=10)
            if q.returncode == 0 and q.stdout.strip() == 'ok':
                break
            time.sleep(2)
        else:
            raise RuntimeError('API did not recover; node backups retained')
        run(label, K + ['wait', 'node/kurs-go', '--for=condition=Ready', '--timeout=120s'])
        run(label + '-control-plane', K + ['wait', '-n', 'kube-system', 'pod',
            '-l', 'tier=control-plane', '--for=condition=Ready', '--timeout=180s'])

    def write_node(label, path, value):
        local = ROOT / '.private' / (label + '.yaml')
        local.write_text(yaml.safe_dump(value, sort_keys=False))
        local.chmod(0o600)
        run(label + '-copy', MK + ['cp', str(local), '/tmp/kurs-' + label + '.yaml'])
        # Backups live outside the static-pod manifest directory.
        ssh(label + '-install', 'sudo mkdir -p /var/tmp/kurs-config-backup && '
            f'if [ -f {shlex.quote(path)} ] && [ ! -f /var/tmp/kurs-config-backup/{label}.yaml ]; then '
            f'sudo cp {shlex.quote(path)} /var/tmp/kurs-config-backup/{label}.yaml; fi; '
            f'sudo install -o root -g root -m 600 /tmp/kurs-{label}.yaml {shlex.quote(path)}')

    def scan(name):
        raw = ssh(name, 'sudo /usr/local/bin/kube-bench --config-dir /opt/kurs-kube-bench/cfg '
                  '--config /opt/kurs-kube-bench/cfg/config.yaml run --benchmark cis-2.0 '
                  '--targets master,node,etcd,controlplane,policies --json')
        obj = json.loads(raw)
        controls = obj.get('Controls', []) if isinstance(obj, dict) else obj
        results = [r for c in controls for t in c['tests'] for r in t['results']]
        (dest / (name + '-report.json')).write_text(json.dumps(obj, indent=2) + '\n')
        summary = {'benchmark': 'cis-2.0', 'kubernetes': '1.37.3',
                   'mapping_limitation': 'kube-bench 0.17.0 maps CIS 2.0 to Kubernetes 1.34/1.35, not 1.37; manual review required',
                   'totals': dict(collections.Counter(r['status'] for r in results)),
                   'results': [{'id':r['test_number'],'status':r['status'],'description':r['test_desc']} for r in results]}
        (dest / (name + '-summary.json')).write_text(json.dumps(summary, indent=2) + '\n')
        print(name + ': ' + json.dumps(summary['totals']), flush=True)

    health(a.operation + '-ready')
    if a.operation in ('baseline', 'final'):
        scan(a.operation)
        return

    # Keep real HTTPS /livez and /readyz probes. Anonymous auth is scoped to
    # health endpoints instead of weakening these probes to TCP connects.
    write_node('authentication', '/etc/kubernetes/kurs-authentication.yaml', {
        'apiVersion':'apiserver.config.k8s.io/v1','kind':'AuthenticationConfiguration',
        'anonymous': {'enabled': True, 'conditions': [{'path':p} for p in ['/livez','/readyz','/healthz']]}})
    write_node('audit-policy', '/etc/kubernetes/kurs-audit-policy.yaml', {
        'apiVersion':'audit.k8s.io/v1','kind':'Policy','omitStages':['RequestReceived'],
        'rules':[{'level':'Metadata'}]})
    ssh('audit-directory', 'sudo mkdir -p /var/log/kurs-apiserver && sudo chmod 700 /var/log/kurs-apiserver')
    for component in ['kube-apiserver', 'kube-controller-manager', 'kube-scheduler']:
        path = '/etc/kubernetes/manifests/' + component + '.yaml'
        pod = yaml.safe_load(ssh(component + '-before', 'sudo cat ' + path))
        c = pod['spec']['containers'][0]
        flags = ['--profiling=false']
        if component == 'kube-apiserver':
            flags += ['--authentication-config=/etc/kubernetes/kurs-authentication.yaml',
                      '--audit-policy-file=/etc/kubernetes/kurs-audit-policy.yaml',
                      '--audit-log-path=/var/log/kurs-apiserver/audit.log',
                      '--audit-log-maxage=30', '--audit-log-maxbackup=10', '--audit-log-maxsize=100',
                      '--service-account-extend-token-expiration=false']
            for name, pathv, kind in [('kurs-authentication','/etc/kubernetes/kurs-authentication.yaml','File'),
                                      ('kurs-audit-policy','/etc/kubernetes/kurs-audit-policy.yaml','File'),
                                      ('kurs-audit-logs','/var/log/kurs-apiserver','Directory')]:
                c['volumeMounts'] = [v for v in c['volumeMounts'] if v['name'] != name]
                c['volumeMounts'].append({'name':name,'mountPath':pathv,'readOnly':kind=='File'})
                pod['spec']['volumes'] = [v for v in pod['spec']['volumes'] if v['name'] != name]
                pod['spec']['volumes'].append({'name':name,'hostPath':{'path':pathv,'type':kind}})
        keys = {v.split('=')[0] for v in flags} | {'--anonymous-auth'}
        c['command'] = [v for v in c['command'] if v.split('=')[0] not in keys] + flags
        write_node(component, path, pod)
        # Wait for the static pod to be reconciled, then verify real readiness.
        time.sleep(8)
        health(component + '-after')
        print(component + ': hardened; real readiness probes retained', flush=True)
    ssh('kubelet-file-permissions', 'sudo chmod 600 /var/lib/kubelet/config.yaml '
        '/lib/systemd/system/kubelet.service /etc/systemd/system/kubelet.service.d/10-kubeadm.conf')
    scan('hardened')

if __name__ == '__main__':
    main()
