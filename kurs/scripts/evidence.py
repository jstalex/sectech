#!/usr/bin/env python3
"""Record non-secret commands and create a SHA-256 evidence inventory.

Never pass credentials in argv. This helper is not a general secret detector.
Use only commands whose output is intended to be retained as evidence.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import shlex
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def redact(text):
    text = re.sub(r'(?i)(Authorization\s*[:=]\s*(?:Bearer|Token)\s+)\S+', r'\1[REDACTED]', text)
    text = re.sub(r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b', '[JWT REDACTED]', text)
    return text

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--run', required=True)
    sub = p.add_subparsers(dest='operation', required=True)
    run = sub.add_parser('record')
    run.add_argument('--category', default='logs')
    run.add_argument('--label', required=True)
    run.add_argument('--expect-exit', type=int, default=0)
    run.add_argument('--timeout', type=int, default=120)
    run.add_argument('--quiet', action='store_true', help='retain full logs but print only status')
    run.add_argument('command', nargs=argparse.REMAINDER)
    sub.add_parser('manifest')
    args = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', args.run):
        p.error('run must be a single safe directory name')
    target = ROOT / 'evidence' / args.run
    target.mkdir(parents=True, exist_ok=True)
    if args.operation == 'manifest':
        files = [{'path': str(f.relative_to(target)), 'bytes': f.stat().st_size,
                  'sha256': hashlib.sha256(f.read_bytes()).hexdigest()}
                 for f in sorted(target.rglob('*'))
                 if f.is_file() and f.name != 'manifest.json']
        (target / 'manifest.json').write_text(json.dumps({
            'generated_at': now(), 'files': files}, indent=2) + '\n')
        print(f'{len(files)} files indexed')
        return
    for value in (args.category, args.label):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', value):
            p.error('category and label must be safe names')
    cmd = args.command
    if cmd[:1] == ['--']:
        cmd = cmd[1:]
    if not cmd:
        p.error('missing command')
    dest = target / args.category
    dest.mkdir(exist_ok=True)
    meta = dest / (args.label + '.json')
    if meta.exists():
        p.error('evidence exists: choose a new run or label')
    started = now()
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout)
        rc, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as e:
        rc = 124
        stdout = e.stdout or ''
        stderr = e.stderr or ''
        if isinstance(stdout, bytes): stdout = stdout.decode(errors='replace')
        if isinstance(stderr, bytes): stderr = stderr.decode(errors='replace')
    except OSError as e:
        rc, stdout, stderr = 127, '', str(e)
    stdout, stderr = redact(stdout), redact(stderr)
    (dest / (args.label + '.stdout.log')).write_text(stdout)
    (dest / (args.label + '.stderr.log')).write_text(stderr)
    meta.write_text(json.dumps({'started_at': started, 'ended_at': now(),
        'cwd': str(pathlib.Path.cwd()), 'command': shlex.join(cmd),
        'returncode': rc, 'expected_returncode': args.expect_exit,
        'passed': rc == args.expect_exit}, indent=2) + '\n')
    if args.quiet:
        print(f'{args.label}: exit={rc}, expected={args.expect_exit}, passed={rc == args.expect_exit}')
    else:
        print(stdout, end='')
        print(stderr, file=sys.stderr, end='')
    sys.exit(0 if rc == args.expect_exit else 1)

if __name__ == '__main__':
    main()
