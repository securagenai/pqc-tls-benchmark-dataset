#!/usr/bin/env python3
from pathlib import Path
import json
import subprocess

root=Path(__file__).resolve().parents[1]
leaf=root/'lab/cal02-certs/leaf.pem'
out=leaf.parent
out.mkdir(exist_ok=False)
(out/'leaf.ext').write_text('basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:cal02.lab.test\n')
commands=[['openssl','req','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=cal02.lab.test'],
          ['openssl','x509','-req','-in','leaf.csr','-CA',str(root/'lab/certs/ca.pem'),'-CAkey',str(root/'lab/certs/ca.key'),'-set_serial','2026110802','-days','3650','-out','leaf.pem','-extfile','leaf.ext'],
          ['openssl','verify','-CAfile',str(root/'lab/certs/ca.pem'),'leaf.pem']]
for cmd in commands:
    p=subprocess.run(cmd,cwd=out,capture_output=True,text=True,check=True)
    print(json.dumps({'command':cmd,'stdout':p.stdout,'stderr':p.stderr}))
(out/'leaf.key').chmod(0o600)
