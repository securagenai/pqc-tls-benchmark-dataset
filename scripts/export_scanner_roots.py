"""Export original public CA roots from pinned, never-started scanner images."""
import hashlib
import json
from pathlib import Path
import subprocess
import uuid
try:
    from .prepare_scanner_trust import PARENTS, ROOT, SYSTEM_ROOTS
except ImportError:
    from prepare_scanner_trust import PARENTS, ROOT, SYSTEM_ROOTS


def export_roots(root=ROOT):
    for tool,relative in SYSTEM_ROOTS.items():
        version,image=PARENTS[tool]
        expected=json.loads((root/'scanners'/f'{tool}@{version}'/'build-v2'/'trust.json').read_text())['original_bundle_sha256']
        target=root/relative
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest()!=expected:raise ValueError('Existing roots differ: '+tool)
            continue
        name='pqclab-roots-'+uuid.uuid4().hex
        subprocess.run(['docker','create','--network','none','--name',name,image],check=True,capture_output=True)
        try:
            import tempfile
            with tempfile.TemporaryDirectory() as d:
                exported=Path(d)/'roots.pem'
                subprocess.run(['docker','cp',name+':/etc/ssl/certs/ca-certificates.crt',str(exported)],check=True,capture_output=True)
                data=exported.read_bytes()
                if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('Exported roots differ: '+tool)
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as f:f.write(data)
        finally:
            subprocess.run(['docker','rm','--force',name],check=True,capture_output=True)


if __name__=='__main__':export_roots()
