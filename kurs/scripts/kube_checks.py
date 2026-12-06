#!/usr/bin/env python3
"""Verify only the kurs namespace/profile. Credentials are never logged."""
import argparse
import json
import os
import pathlib
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--run', required=True)
    args = p.parse_args()
    target = ROOT / 'evidence' / args.run / 'kubernetes'
    if target.exists():
        raise SystemExit('Choose a new run ID')
    target.mkdir(parents=True)
    check_results = []
    credentials = ROOT / '.private' / 'stage04-credentials'
    prefix = ['kubectl', '--context=kurs-go', '-n', 'kurs']

    def command(label, words, expected=0, input_data=None):
        result = subprocess.run(prefix + words, input=input_data, capture_output=True,
                                text=True, timeout=100)
        (target / (label + '.stdout.log')).write_text(result.stdout)
        (target / (label + '.stderr.log')).write_text(result.stderr)
        (target / (label + '.command.json')).write_text(json.dumps({
            'argv': prefix + words, 'returncode': result.returncode,
            'expected_returncode': expected}, indent=2))
        if expected is not None and result.returncode != expected:
            raise RuntimeError(label + ': ' + result.stderr[:1000])
        return result

    def check(name, passed):
        check_results.append({'name': name, 'passed': bool(passed)})
        print(('PASS: ' if passed else 'FAIL: ') + name, flush=True)
        if not passed:
            raise AssertionError(name)

    def request(url, data=None, token=None):
        headers = {}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        if token:
            headers['Authorization'] = 'Bearer ' + token
        req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                     headers=headers)
        context = ssl.create_default_context(cafile=str(credentials / 'ca.crt'))
        try:
            with urllib.request.urlopen(req, context=context, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    probe = {'apiVersion': 'v1', 'kind': 'Pod',
        'metadata': {'name': 'kurs-network-probe', 'namespace': 'kurs', 'labels': {'app': 'probe'}},
        'spec': {'automountServiceAccountToken': False, 'restartPolicy': 'Never',
            'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532,
                                'seccompProfile': {'type': 'RuntimeDefault'}},
            'containers': [{'name': 'probe', 'image': 'alpine:3.22', 'imagePullPolicy': 'Never',
                            'command': ['sleep', '600'],
                            'resources': {'requests': {'cpu': '5m', 'memory': '8Mi'},
                                          'limits': {'cpu': '100m', 'memory': '32Mi'}},
                            'securityContext': {'allowPrivilegeEscalation': False,
                                'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}}}]}}
    policy = {'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
        'metadata': {'name': 'temporary-probe-to-gateway', 'namespace': 'kurs'},
        'spec': {'podSelector': {'matchLabels': {'app': 'gateway'}}, 'policyTypes': ['Ingress'],
                 'ingress': [{'from': [{'podSelector': {'matchLabels': {'app': 'probe'}}}],
                              'ports': [{'protocol': 'TCP', 'port': 8080}]}]}}
    # Egress must also be explicitly opened for the test client.
    egress = {'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
        'metadata': {'name': 'temporary-probe-egress', 'namespace': 'kurs'},
        'spec': {'podSelector': {'matchLabels': {'app': 'probe'}}, 'policyTypes': ['Egress'],
                 'egress': [{'to': [{'podSelector': {'matchLabels': {'app': 'gateway'}}}],
                             'ports': [{'protocol': 'TCP', 'port': 8080}]}]}}
    test_policies = {'apiVersion': 'v1', 'kind': 'List', 'items': [policy, egress]}
    (target / 'probe.json').write_text(json.dumps(probe, indent=2))
    (target / 'temporary-test-policies.json').write_text(json.dumps(test_policies, indent=2))
    portlog = (target / 'port-forward.log').open('w')
    forward = None
    try:
        command('pods', ['get', 'pods', '-o', 'json'])
        command('services', ['get', 'services', '-o', 'json'])
        command('networkpolicies', ['get', 'networkpolicies', '-o', 'json'])
        # Secret payloads must not be included in any inventory.
        metadata = command('secret-metadata', ['get', 'secret', 'kurs-credentials',
            '-o', 'jsonpath={.metadata.name} {.type}']).stdout
        check('private credentials exist without exposing payload', 'kurs-credentials' in metadata)
        forward = subprocess.Popen(prefix + ['port-forward', 'deployment/gateway', '18444:8443'],
                                   stdout=portlog, stderr=subprocess.STDOUT)
        ready = False
        for _ in range(50):
            if forward.poll() is not None:
                raise RuntimeError('port-forward exited')
            try:
                ready = request('https://localhost:18444/readyz')[0] == 200
                if ready:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        check('gateway Ready over verified TLS in Minikube', ready)
        check('anonymous request returns 401', request('https://localhost:18444/api/echo')[0] == 401)
        status, raw = request('https://localhost:18444/auth/login', {
            'username': 'student', 'password': (credentials / 'password').read_text()})
        check('Minikube login succeeds', status == 200)
        token = json.loads(raw)['access_token']
        replicas = set()
        responses = []
        for _ in range(6):
            status, body = request('https://localhost:18444/api/echo', token=token)
            result = json.loads(body)
            check('authenticated proxy response contains no bearer', status == 200 and result['authorization'] == '')
            responses.append(result)
            replicas.add(result['replica'])
        (target / 'backend-responses.json').write_text(json.dumps(responses, indent=2))
        check('gateway balances backend-0 and backend-1', replicas == {'backend-0', 'backend-1'})
        command('probe-create', ['apply', '-f', '-'], input_data=json.dumps(probe))
        command('probe-ready', ['wait', 'pod/kurs-network-probe', '--for=condition=Ready', '--timeout=60s'])
        blocked = command('default-deny', ['exec', 'kurs-network-probe', '--', 'wget', '-T', '2', '-q', '-O-',
                                          'http://gateway:8080/healthz'], expected=None)
        check('default-deny blocks probe to gateway', blocked.returncode != 0 and 'timed out' in blocked.stderr)
        command('allow-probe', ['apply', '-f', '-'], input_data=json.dumps(test_policies))
        time.sleep(1)
        allowed = command('allow-gateway', ['exec', 'kurs-network-probe', '--', 'wget', '-T', '3', '-q', '-O-',
                                          'http://gateway:8080/healthz'])
        check('explicit ingress and egress permit gateway', json.loads(allowed.stdout)['ok'])
        for role in ('auth', 'limiter', 'backend-0.backend'):
            denied = command('deny-' + role.replace('.', '-'), ['exec', 'kurs-network-probe', '--', 'wget',
                              '-T', '2', '-q', '-O-', f'http://{role}:8080/healthz'], expected=None)
            check('probe cannot bypass gateway to ' + role,
                  denied.returncode != 0 and 'timed out' in denied.stderr)
        bad = {'apiVersion': 'v1', 'kind': 'Pod',
               'metadata': {'name': 'kurs-rejected-privileged', 'namespace': 'kurs'},
               'spec': {'containers': [{'name': 'bad', 'image': 'alpine:3.22',
                                        'securityContext': {'privileged': True}}]}}
        denied = command('restricted-admission', ['apply', '--dry-run=server', '-f', '-'],
                         input_data=json.dumps(bad), expected=None)
        check('restricted admission rejects privileged Pod', denied.returncode != 0 and 'violates PodSecurity' in denied.stderr)
    finally:
        if forward is not None:
            forward.terminate()
            try:
                forward.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait()
        portlog.close()
        command('cleanup-test-policies', ['delete', 'networkpolicy', 'temporary-probe-to-gateway',
                                         'temporary-probe-egress', '--ignore-not-found'], expected=None)
        command('cleanup-probe', ['delete', 'pod', 'kurs-network-probe', '--ignore-not-found',
                                  '--wait=false'], expected=None)
        (target / 'checks.json').write_text(json.dumps(check_results, indent=2))

if __name__ == '__main__':
    main()
