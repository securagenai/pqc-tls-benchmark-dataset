"""[X] Execute an explicitly named, hash-authenticated shipped Python snapshot."""
import hashlib
import json
from pathlib import Path


def execute_snapshot(source, namespace):
    root=Path(namespace['__file__']).resolve().parents[1]
    path=Path(source)
    if path.is_absolute() or '..' in path.parts or len(path.parts)<4 or path.parts[0]!='frozen' or path.suffix!='.py':
        raise ValueError('Expected an explicit Python snapshot path')
    key=path.parts[1];name=Path(*path.parts[2:]).as_posix()
    index=json.loads((root/'frozen/index.json').read_text())['commits']
    entry=index.get(key,{}).get(name)
    if entry is None:raise ValueError('Snapshot member is not indexed')
    target=root/path
    if target.is_symlink() or not target.resolve().is_relative_to(root/'frozen'):
        raise ValueError('Snapshot member escapes its directory')
    data=target.read_bytes()
    if hashlib.sha256(data).hexdigest()!=entry['sha256']:
        raise ValueError('Snapshot member hash differs')
    # The entry point's file context preserves the original package-root calculation.
    exec(compile(data,str(target),'exec'),namespace)
