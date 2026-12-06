#!/usr/bin/env python3
"""Back up the course etcd and verify restore in a network-isolated container.

Snapshot/restore data contains cluster credentials and remains private.
Only command status, integrity and existence of a non-secret marker are logged.
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENV = dict(os.environ, MINIKUBE_HOME=str(ROOT/'.private/minikube'),
           KUBECONFIG=str(ROOT/'.private/kubeconfig-course'))
K = ['kubectl','--context=kurs-go']
IMAGE = 'registry.k8s.io/etcd:3.7.0-0@sha256:6ecefbe2510c4a30573a62a4d6dd175acf881ca67003fcd91849a16df7a724d5'

def main():
    p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
    if not a.run.replace('-','').isalnum():p.error('invalid run id')
    private=ROOT/'.private'/a.run
    private.mkdir(mode=0o700,parents=True,exist_ok=False)
    restore=private/'restored';restore.mkdir(mode=0o700)
    evidence=ROOT/'evidence'/a.run/'etcd';evidence.mkdir(parents=True,exist_ok=False)
    results=[]
    def run(label,cmd,expected=0,input_data=None,retain=True):
        q=subprocess.run(cmd,env=ENV,input=input_data,capture_output=True,text=True,timeout=180)
        if retain:
            (evidence/(label+'.stdout.log')).write_text(q.stdout)
            (evidence/(label+'.stderr.log')).write_text(q.stderr)
        results.append({'label':label,'command':cmd,'returncode':q.returncode,'expected_returncode':expected,'passed':q.returncode==expected})
        if q.returncode!=expected:raise RuntimeError(label+': '+q.stderr[:500])
        return q.stdout
    live=K+['-n','kube-system','exec','etcd-kurs-go','--','etcdctl',
        '--endpoints=https://127.0.0.1:2379','--cacert=/var/lib/minikube/certs/etcd/ca.crt',
        '--cert=/var/lib/minikube/certs/etcd/healthcheck-client.crt',
        '--key=/var/lib/minikube/certs/etcd/healthcheck-client.key']
    marker={'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':'kurs-restore-proof','namespace':'kurs'},
            'data':{'proof':'course-snapshot-integrity-marker'}}
    run('create-marker',K+['apply','-f','-'],input_data=json.dumps(marker))
    run('live-etcd-health',live+['endpoint','health'])
    node_snapshot='/var/lib/minikube/etcd/kurs-snapshot-'+a.run+'.db'
    run('snapshot-save',live+['snapshot','save',node_snapshot])
    snapshot=private/'etcd-snapshot.db'
    run('snapshot-private-copy',['docker','cp','kurs-go:'+node_snapshot,str(snapshot)])
    snapshot.chmod(0o600)
    run('snapshot-node-permissions',['minikube','-p','kurs-go','ssh','--','sudo chmod 600 '+node_snapshot])
    run('snapshot-status',['docker','run','--rm','--network=none','--user=0:0',
        '-v',str(private)+':/backup:ro','--entrypoint=/usr/local/bin/etcdutl',IMAGE,
        'snapshot','status','/backup/etcd-snapshot.db','--write-out=json'])
    run('snapshot-restore',['docker','run','--rm','--network=none','--user=0:0',
        '-v',str(private)+':/backup:ro','-v',str(restore)+':/restore',
        '--entrypoint=/usr/local/bin/etcdutl',IMAGE,'snapshot','restore','/backup/etcd-snapshot.db',
        '--data-dir=/restore/data','--name=kurs-restore',
        '--initial-cluster=kurs-restore=http://127.0.0.1:12380',
        '--initial-advertise-peer-urls=http://127.0.0.1:12380'])
    name='kurs-etcd-restore-'+a.run
    started=False
    try:
        run('start-isolated-etcd',['docker','run','-d','--name',name,'--network=none','--user=0:0',
            '--memory=160m','--cpus=0.3','-v',str(restore)+':/restore',
            '--entrypoint=/usr/local/bin/etcd',IMAGE,'--data-dir=/restore/data','--name=kurs-restore',
            '--listen-client-urls=http://127.0.0.1:12379','--advertise-client-urls=http://127.0.0.1:12379',
            '--listen-peer-urls=http://127.0.0.1:12380','--initial-advertise-peer-urls=http://127.0.0.1:12380',
            '--initial-cluster=kurs-restore=http://127.0.0.1:12380'])
        started=True
        for _ in range(30):
            q=subprocess.run(['docker','exec',name,'etcdctl','--endpoints=http://127.0.0.1:12379','endpoint','health'],capture_output=True,env=ENV)
            if q.returncode==0:break
            time.sleep(1)
        else:raise RuntimeError('restored etcd did not become healthy')
        run('restored-etcd-health',['docker','exec',name,'etcdctl','--endpoints=http://127.0.0.1:12379','endpoint','health'])
        key='/registry/configmaps/kurs/kurs-restore-proof'
        restored_key=run('restored-marker-key',['docker','exec',name,'etcdctl','--endpoints=http://127.0.0.1:12379','get',key,'--keys-only'])
        if restored_key.strip()!=key:raise RuntimeError('marker missing after restore')
        # Compare the exact marker bytes; do not dump arbitrary registry values.
        live_value=json.loads(run('live-marker-value',live+['get',key,'--write-out=json'],retain=False))['kvs'][0]['value']
        restored_value=json.loads(run('restored-marker-value',['docker','exec',name,'etcdctl','--endpoints=http://127.0.0.1:12379','get',key,'--write-out=json'],retain=False))['kvs'][0]['value']
        if live_value!=restored_value:raise RuntimeError('marker content differs after restore')
        summary={'passed':True,'snapshot_sha256':hashlib.sha256(snapshot.read_bytes()).hexdigest(),
            'snapshot_bytes':snapshot.stat().st_size,'marker_exists':True,'marker_bytes_identical':True,
            'network':'none','ports_published':False,'live_cluster_restored_over':False,
            'private_snapshot_in_git':False}
        (evidence/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        print(json.dumps(summary),flush=True)
    finally:
        if started:run('stop-isolated-etcd',['docker','rm','-f',name])
        (evidence/'commands.json').write_text(json.dumps(results,indent=2)+'\n')

if __name__=='__main__':main()
