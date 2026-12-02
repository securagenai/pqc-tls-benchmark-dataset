"""Read hash-pinned historical blobs without requiring a Git repository."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def blob(commit, name, root=ROOT):
    manifest=root/'frozen/index.json'
    if manifest.exists():
        index=json.loads(manifest.read_text())
        entry=index['commits'].get(commit,{}).get(name)
        if entry is not None:
            data=(root/'frozen'/commit/name).read_bytes()
            if hashlib.sha256(data).hexdigest()!=entry['sha256']:
                raise RuntimeError('Frozen snapshot hash differs: '+name)
            return data
    if shutil.which('git'):
        return subprocess.check_output(['git','show',commit+':'+name],cwd=root)
    raise RuntimeError('Missing frozen snapshot: '+commit+':'+name)


def materialize(commit,destination,root=ROOT):
    index=json.loads((root/'frozen/index.json').read_text())
    files=index['commits'][commit]
    destination.mkdir(parents=True,exist_ok=False)
    for name in files:
        target=destination/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(blob(commit,name,root))
    return destination
