#!/usr/bin/env python3
"""Run only course-owned local processes; retain results, never credentials."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import signal
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--run', required=True)
    p.add_argument('--duration', default='3s')
    p.add_argument('--concurrency', type=int, default=8)
    args = p.parse_args()
    target = ROOT / 'evidence' / args.run / 'tests'
    if target.exists():
        raise SystemExit('Choose a new run ID: existing evidence is not overwritten')
    target.mkdir(parents=True)
    private = ROOT / '.private' / args.run
    private.mkdir(parents=True, mode=0o700)
    binaries = ROOT / '.private' / 'bin'
    binaries.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    processes = []
    streams = []
    checks = []

    def command(cmd, label, cwd=ROOT / 'app'):
        start = datetime.datetime.now(datetime.timezone.utc).isoformat()
        result = subprocess.run([str(x) for x in cmd], cwd=cwd, env=env,
                                capture_output=True, text=True, timeout=180)
        (target / (label + '.stdout.log')).write_text(result.stdout)
        (target / (label + '.stderr.log')).write_text(result.stderr)
        (target / (label + '.command.json')).write_text(json.dumps({
            'argv': [str(x) for x in cmd], 'cwd': 'kurs/app', 'started_at': start,
            'ended_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'returncode': result.returncode}, indent=2))
        if result.returncode:
            raise RuntimeError(label + ': ' + result.stderr[:1000])
        return result.stdout

    def request(url, data=None, token=None, context=None):
        headers = {}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        if token:
            headers['Authorization'] = 'Bearer ' + token
        req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=4, context=context) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def check(name, passed):
        checks.append({'name': name, 'passed': bool(passed)})
        print(('PASS: ' if passed else 'FAIL: ') + name, flush=True)
        if not passed:
            raise AssertionError(name)

    def start(role, values):
        log = (target / (role + '-' + str(len(processes)) + '.log')).open('w')
        streams.append(log)
        process = subprocess.Popen([str(binaries / role)], cwd=ROOT / 'app',
                                   env={**env, **values}, stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)

    try:
        command(['go', 'build', '-o', binaries, './cmd/...'], 'build')
        command([binaries / 'devsetup', '-out', private / 'credentials'], 'credentials-created')
        credentials = private / 'credentials'
        common = {'SERVICE_TOKEN_FILE': str(credentials / 'service-token')}
        start('auth', {**common, 'HTTP_ADDR': '127.0.0.1:18081',
                       'PASSWORD_HASH_FILE': str(credentials / 'password-hash'),
                       'JWT_KEY_FILE': str(credentials / 'jwt-key')})
        start('limiter', {**common, 'HTTP_ADDR': '127.0.0.1:18082',
                          'RATE_RPS': '100000', 'RATE_BURST': '100000'})
        for i in range(2):
            start('backend', {'HTTP_ADDR': f'127.0.0.1:{18083+i}',
                              'GRPC_ADDR': f'127.0.0.1:{19093+i}', 'REPLICA_ID': f'replica-{i+1}'})
        start('gateway', {**common, 'HTTP_ADDR': '127.0.0.1:18080',
                           'HTTPS_ADDR': '127.0.0.1:18443', 'GRPC_ADDR': '127.0.0.1:19090',
                           'AUTH_URL': 'http://127.0.0.1:18081',
                           'LIMITER_URL': 'http://127.0.0.1:18082',
                           'BACKENDS': 'http://127.0.0.1:18083,http://127.0.0.1:18084',
                           'GRPC_BACKENDS': '127.0.0.1:19093,127.0.0.1:19094',
                           'TLS_CERT_FILE': str(credentials / 'tls.crt'),
                           'TLS_KEY_FILE': str(credentials / 'tls.key')})
        ready = False
        for _ in range(50):
            if any(process.poll() is not None for process in processes):
                raise RuntimeError('A course service exited; inspect role logs')
            try:
                ready = request('http://127.0.0.1:18080/readyz')[0] == 200
                if ready:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        check('all five local service processes ready', ready)
        status, _ = request('http://127.0.0.1:18080/api/echo')
        check('anonymous HTTP request rejected with 401', status == 401)
        status, raw = request('http://127.0.0.1:18080/auth/login', {
            'username': 'student', 'password': (credentials / 'password').read_text()})
        check('login with generated private credentials succeeds', status == 200)
        token = json.loads(raw)['access_token']
        token_path = private / 'token'
        token_path.write_text(token)
        token_path.chmod(0o600)
        context = ssl.create_default_context(cafile=str(credentials / 'ca.crt'))
        replicas = set()
        for _ in range(4):
            status, raw = request('https://localhost:18443/api/echo', token=token, context=context)
            result = json.loads(raw)
            check('authenticated request uses verified HTTPS and strips bearer', status == 200 and result['authorization'] == '')
            replicas.add(result['replica'])
        check('round-robin reaches both replicas', len(replicas) == 2)
        (target / 'replicas.json').write_text(json.dumps(sorted(replicas)))
        status, metrics = request('http://127.0.0.1:18080/metrics')
        check('Prometheus exposition available', status == 200 and b'gateway_requests_total' in metrics)
        (target / 'metrics-before-load.txt').write_bytes(metrics)
        measurements = []
        for label, url, extra in [
            ('backend', 'http://127.0.0.1:18083/echo', []),
            ('gateway', 'https://localhost:18443/api/echo',
             ['-token-file', token_path, '-ca-file', credentials / 'ca.crt']),
        ]:
            output = command([binaries / 'loadtest', '-url', url, '-duration', args.duration,
                              '-concurrency', str(args.concurrency), *extra], 'load-' + label)
            result = json.loads(output)
            (target / ('load-' + label + '.json')).write_text(json.dumps(result, indent=2))
            check(label + ' load completes without HTTP errors', result['errors'] == 0 and result['success'] > 0)
            measurements.append({'scenario': label, **result})
            print(f'{label}: success={result["success"]}; RPS={result["rps"]:.1f}; p95={result["p95_ms"]:.2f} ms', flush=True)
        (target / 'experiment.json').write_text(json.dumps({
            'environment': 'macOS ARM64, native processes, not Minikube',
            'limiter_rps': 100000, 'limiter_burst': 100000,
            'measurements': measurements, 'limitations': [
                'Short local closed-loop measurement; not a production capacity claim',
                'Backend baseline and authenticated TLS gateway are different scenarios',
                'Prometheus scrape server and Kubernetes checks belong to later stages']}, indent=2))
    finally:
        for process in processes:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
        for process in processes:
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for stream in streams:
            stream.close()
        (target / 'checks.json').write_text(json.dumps(checks, indent=2))
        (target / 'process-cleanup.json').write_text(json.dumps({
            'course_processes_stopped': all(process.poll() is not None for process in processes),
            'other_workloads_modified': False}, indent=2))

if __name__ == '__main__':
    main()
