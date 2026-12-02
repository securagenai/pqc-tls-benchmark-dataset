#!/usr/bin/env python3
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]

def main():
    leaf=ROOT/'lab/batch2-certs/leaf.pem'
    dest=leaf.parent
    if dest.exists(): raise FileExistsError('Preserve existing PKI')
    dest.mkdir()
    for source in (ROOT/'lab/certs/ca.pem',ROOT/'lab/certs/ca.key'):
        shutil.copyfile(source,dest/source.name)
    hosts=[]
    for file in ('endpoints.json','endpoints_batch2.json'):
        hosts.extend(e['host'] for e in json.loads((ROOT/'manifests'/file).read_text())['endpoints'])
    (dest/'leaf.ext').write_text('basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join('DNS:'+h for h in hosts)+'\n')
    commands=[['openssl','req','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=lab.test'],
              ['openssl','x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','3650','-out','leaf.pem','-extfile','leaf.ext'],
              ['openssl','verify','-CAfile','ca.pem','leaf.pem']]
    for cmd in commands:
        result=subprocess.run(cmd,cwd=dest,capture_output=True,text=True,check=True)
        print(json.dumps({'command':cmd,'stdout':result.stdout,'stderr':result.stderr}))
    for key in dest.glob('*.key'):key.chmod(0o600)

if __name__=='__main__': main()
