#!/usr/bin/env python3
"""Verify cryptographic provenance, pinned builder, SBOM, and negative controls."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess

ROOT=pathlib.Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser();p.add_argument('--artifacts',type=pathlib.Path,required=True)
    p.add_argument('--source',required=True);p.add_argument('--run',required=True)
    p.add_argument('--gh',default=shutil.which('gh'));a=p.parse_args()
    if not a.gh or not re.fullmatch('[0-9a-f]{40}',a.source):p.error('gh and exact source SHA required')
    policy=json.loads((ROOT/'security/release-policy.json').read_text())
    out=ROOT/'evidence'/a.run/'supply-chain';out.mkdir(parents=True,exist_ok=False)
    checks=[];releases=[]
    def run(label,cmd,expected=0):
        q=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        (out/(label+'.stdout.log')).write_text(q.stdout);(out/(label+'.stderr.log')).write_text(q.stderr)
        (out/(label+'.command.json')).write_text(json.dumps({'argv':cmd,'returncode':q.returncode,'expected_returncode':expected},indent=2)+'\n')
        if q.returncode!=expected:raise RuntimeError(label+': '+q.stderr[:400])
        checks.append({'name':label,'passed':True})
        print(label+': PASS',flush=True)
        return q.stdout,q.stderr
    folders=sorted(a.artifacts.glob('kurs-release-*'))
    for folder in folders:
        release=json.loads((folder/'release.json').read_text());role=release['service']
        if role not in policy['required_services'] or release['source_commit']!=a.source:
            raise RuntimeError('Unapproved service or source')
        common=[a.gh,'attestation','verify','oci://'+release['image']+'@'+release['digest'],
            '--repo',policy['repository'],'--signer-workflow',policy['signer_workflow'],
            '--signer-digest',policy['signer_digest'],'--source-digest',a.source,
            '--source-ref',policy['source_ref'],'--deny-self-hosted-runners',
            '--cert-oidc-issuer',policy['oidc_issuer'],'--format','json']
        stdout,_=run(role+'-provenance',common+['--bundle',str(folder/'provenance.bundle.json')])
        verified=json.loads(stdout)[0]['verificationResult'];cert=verified['signature']['certificate']
        if cert['buildSignerDigest']!=policy['signer_digest'] or cert['sourceRepositoryDigest']!=a.source:
            raise RuntimeError('Verified certificate did not bind expected inputs')
        index=json.loads((folder/'image-index.json').read_text())
        arm=(folder/'arm64.digest').read_text().strip()
        if not any(x['digest']==arm and x['platform']['architecture']=='arm64' for x in index['manifests']):
            raise RuntimeError('ARM64 manifest is not a member of the signed index')
        if 'sha256:'+hashlib.sha256((folder/'image-index.json').read_bytes().rstrip(b'\n')).hexdigest()!=release['digest']:
            raise RuntimeError('Downloaded index bytes do not match signed index digest')
        sbom=json.loads((folder/'sbom-arm64.cdx.json').read_text())
        if sbom.get('bomFormat')!='CycloneDX' or not sbom.get('components'):raise RuntimeError('Invalid SBOM')
        sbomcmd=common.copy();sbomcmd[3]='oci://'+release['image']+'@'+arm
        sbom_result,_=run(role+'-sbom',sbomcmd+['--bundle',str(folder/'sbom.bundle.json'),'--predicate-type','https://cyclonedx.org/bom'])
        if json.loads(sbom_result)[0]['verificationResult']['statement']['predicate'] != sbom:
            raise RuntimeError('Local SBOM differs from its verified attestation')
        release.update({'arm64_digest':arm,'trusted_builder':policy['signer_digest'],
            'sbom_sha256':hashlib.sha256((folder/'sbom-arm64.cdx.json').read_bytes()).hexdigest(),
            'sbom_components':len(sbom['components'])})
        releases.append(release)
        if role=='gateway':
            wrong=common.copy();wrong[wrong.index('--signer-digest')+1]='0'*40
            _,err=run('reject-other-builder',wrong+['--bundle',str(folder/'provenance.bundle.json')],1)
            if not re.search('signer|digest',err,re.I):raise RuntimeError('Negative control failed for another reason')
    if sorted(x['service'] for x in releases)!=policy['required_services']:raise RuntimeError('Four service proofs required')
    (out/'release-ledger.json').write_text(json.dumps({'source':a.source,'policy':policy,'releases':releases,'checks':checks,'passed':True},indent=2)+'\n')

if __name__=='__main__':main()
