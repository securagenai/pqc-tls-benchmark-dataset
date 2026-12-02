#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PARENTS = {
    'sslscan': ('2.2.3', 'sha256:b911f3565559eddb311200460596e210fe1899c10682e07bef5dbafb20810260'),
    'sslyze': ('6.1.0', 'sha256:a262dfe94c3e8054c81b6f8eba9edf6ba4c17688dc828d5c757255c7fafe3c9d'),
    'testssl.sh': ('3.2.5', 'sha256:52ca2067a0fb9db657537ea15a019e6b27f84a0116e69f3fa7fe73760fe261d9'),
    'pqaudit': ('0.2.0', 'sha256:7bc6add8e0a614017f7700120a9ae3d0c84db1376fe9930bd73f2c31916143a0'),
}

SYSTEM_ROOTS = {
    'sslyze': 'lab/downloads/scanners/sslyze-system-roots.pem',
    'pqaudit': 'lab/downloads/scanners/pqaudit-system-roots.pem',
}
TRUST_CERTIFICATES = {
    'sslscan': 'lab/downloads/scanners/sslscan-trust-v2/trust/etc/ssl/certs/pqclab.pem',
    'sslyze': 'lab/downloads/scanners/sslyze-trust-v2/trust/etc/ssl/certs/pqclab.pem',
    'testssl.sh': 'lab/downloads/scanners/testssl.sh-trust-v2/trust/etc/ssl/certs/pqclab.pem',
    'pqaudit': 'lab/downloads/scanners/pqaudit-trust-v2/trust/etc/ssl/certs/pqclab.pem',
}


def overlay(directory, ca, subject_hash, original=b''):
    certs = directory / 'etc/ssl/certs'
    certs.mkdir(parents=True, exist_ok=False)
    local = directory / 'usr/local/share/ca-certificates'
    local.mkdir(parents=True)
    (local / 'pqclab.crt').write_bytes(ca)
    (certs / 'pqclab.pem').write_bytes(ca)
    (certs / f'{subject_hash}.0').symlink_to('pqclab.pem')
    bundle = original.rstrip() + b'\n' + ca if original else ca
    (certs / 'ca-certificates.crt').write_bytes(bundle)
    (directory / 'etc/ssl/cert.pem').symlink_to('certs/ca-certificates.crt')
    (directory / 'etc/ssl/ca-bundle.pem').symlink_to('certs/ca-certificates.crt')
    return {'ca_sha256': hashlib.sha256(ca).hexdigest(),
            'original_bundle_sha256': hashlib.sha256(original).hexdigest(),
            'bundle_sha256': hashlib.sha256(bundle).hexdigest(), 'subject_hash': subject_hash}

def main():
    ca_path = ROOT / 'scanners/environment-v2/lab-ca.crt'
    ca = ca_path.read_bytes()
    subject_hash = subprocess.check_output(['openssl', 'x509', '-in', str(ca_path), '-subject_hash', '-noout'], text=True).strip()
    for name, (version, parent) in PARENTS.items():
        context = (ROOT / TRUST_CERTIFICATES[name]).parents[4]
        original = (ROOT / SYSTEM_ROOTS[name]).read_bytes() if name in SYSTEM_ROOTS else b''
        meta = overlay(context / 'trust', ca, subject_hash, original)
        tag = f'pqclab/{name.replace(".sh", "")}:{version}'
        recipe = f'FROM {tag}\nCOPY trust/ /\n'
        (context / 'Dockerfile').write_text(recipe)
        record = ROOT / 'scanners' / f'{name}@{version}' / 'build-v2'
        record.mkdir(parents=True, exist_ok=True)
        (record / 'Dockerfile').write_text(recipe)
        meta.update(parent_image=parent, scanner=name, version=version)
        (record / 'trust.json').write_text(json.dumps(meta, indent=2) + '\n')

if __name__ == '__main__':
    main()
