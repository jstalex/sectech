#!/usr/bin/env python3
"""Run real scanners and validate both negative controls and application gates."""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    output = pathlib.Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    os.chdir(ROOT)
    tools = {name: os.environ.get(name.upper()) or shutil.which(name)
             for name in ('semgrep', 'trivy', 'checkov')}
    if not all(tools.values()):
        parser.error('semgrep, trivy and checkov must be available')
    results = []

    def run(label, command, expected, report_stdout=False):
        started = time.time()
        result = subprocess.run(command, capture_output=True, text=True, timeout=300)
        (output / (label + '.stdout.log')).write_text(result.stdout)
        (output / (label + '.stderr.log')).write_text(result.stderr)
        if report_stdout:
            (output / (label + '.json')).write_text(result.stdout)
        report = output / (label + '.json')
        parsed = None
        try:
            parsed = json.loads(report.read_text())
        except (ValueError, OSError):
            pass
        valid = isinstance(parsed, dict)
        if valid and label.startswith('sast-'):
            valid = not parsed.get('errors') and bool(parsed.get('paths', {}).get('scanned'))
            valid = valid and (len(parsed.get('results', [])) > 0) == (expected == 1)
        if valid and label.startswith('sca-'):
            vulns = [v for item in parsed.get('Results', []) for v in item.get('Vulnerabilities', [])]
            valid = bool(parsed.get('Results')) and bool(vulns) == (expected == 1)
        if valid and label.startswith('iac-'):
            summary = parsed.get('summary', {})
            valid = summary.get('resource_count', 0) > 0 and summary.get('parsing_errors', 1) == 0
            valid = valid and (summary.get('failed', 0) > 0) == (expected == 1)
        entry = {'label': label, 'command': command, 'returncode': result.returncode,
                 'expected_returncode': expected, 'report_valid': valid,
                 'elapsed_seconds': round(time.time()-started, 3),
                 'passed': result.returncode == expected and valid}
        results.append(entry)
        (output / (label + '.command.json')).write_text(json.dumps(entry, indent=2) + '\n')
        print(f'{label}: exit={result.returncode} expected={expected} valid={valid} passed={entry["passed"]}', flush=True)

    configs = ['--config', 'kurs/security/semgrep/custom.yaml', '--config',
               'kurs/security/semgrep/vendor/reverseproxy-director.yaml']
    for label, target, expected in (
            ('sast-before', 'kurs/security/fixtures/before', 1),
            ('sast-after', 'kurs/security/fixtures/after', 0),
            ('sast-application', 'kurs/app', 0)):
        run(label, [tools['semgrep'], 'scan', *configs, '--metrics=off', '--disable-version-check',
                    '--error', '--json-output', str(output / (label + '.json')), target], expected)
    trivy_args = [tools['trivy']]
    if os.environ.get('TRIVY_CACHE_DIR'):
        trivy_args += ['--cache-dir', os.environ['TRIVY_CACHE_DIR']]
    for label, target, expected in (
            ('sca-before', 'kurs/security/fixtures/sca-before', 1),
            ('sca-application', 'kurs/app', 0)):
        run(label, [*trivy_args, 'fs', '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL',
                    '--exit-code', '1', '--format', 'json', '--output',
                    str(output / (label + '.json')), target], expected)
    common = ['--skip-download', '--output', 'json']
    run('iac-docker-before', [tools['checkov'], '-f', 'kurs/security/fixtures/iac-before/Dockerfile',
                             '--framework', 'dockerfile', *common], 1, True)
    run('iac-docker-application', [tools['checkov'], '-f', 'kurs/app/Dockerfile',
                                  '--framework', 'dockerfile', *common], 0, True)
    run('iac-kubernetes-local', [tools['checkov'], '-d', 'kurs/deploy', '--framework', 'kubernetes',
                                 '--skip-check', 'CKV_K8S_15,CKV_K8S_43', *common], 0, True)
    summary = {'checks': results, 'passed': all(r['passed'] for r in results),
               'scope': '5 Semgrep rules; Trivy HIGH/CRITICAL; local K8s image-policy exceptions documented'}
    (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return 0 if summary['passed'] else 1

if __name__ == '__main__':
    sys.exit(main())
