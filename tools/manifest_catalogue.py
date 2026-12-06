"""Render checksum contexts for the files and fetched evidence in a package."""
import hashlib,json
from pathlib import Path

CONTEXTS='eval/analyses/checksum_contexts.json'
CALIBRATION_LIST='docs/CANDIDATE_CALIBRATION_SHA256SUMS'

def catalogue(root):
    root=Path(root)
    data=json.loads((root/CONTEXTS).read_text())
    if data['format_version']!=1:raise ValueError('Unsupported checksum context format')
    archives={}
    for name in ('eval/evidence_archives.json','eval/supplementary_archives.json'):
        archives.update(json.loads((root/name).read_text())['archives'])
    rows=list(data['lists'])
    for filename, record in archives.items():
        if 'manifest_sha256' in record:
            rows.append(dict(path=record['manifest'], list_sha256=record['manifest_sha256'],
                             scope='archive', base='.', view='original', purpose='Checksums of decoded supplement members',
                             archive=filename, archive_sha256=record['sha256'], archive_root=record['root']))
    seen=set()
    for row in rows:
        for key in ('path','base','scope','purpose','view'):
            if not row.get(key):raise ValueError('Missing checksum context: '+key)
        name=row['path']
        if row['scope']=='archive':
            archive=archives.get(row['archive'])
            if not archive or archive['sha256']!=row['archive_sha256'] or archive['root']!=row['archive_root']:
                raise ValueError('Archive context does not match catalogue: '+name)
        if name in seen:raise ValueError('Duplicate checksum context: '+name)
        seen.add(name)
        if name.startswith('runs/'):
            if row['scope']!='archive':raise ValueError('External list requires archive context')
            continue
        path=root/name
        if not path.exists():
            if name=='PUBLIC_SHA256SUMS':continue
            raise ValueError('Missing checksum list: '+name)
        if row['list_sha256'] and hashlib.sha256(path.read_bytes()).hexdigest()!=row['list_sha256']:
            raise ValueError('Changed original checksum list: '+name)
    actual={p.relative_to(root).as_posix() for p in root.rglob('*SHA256SUMS*')
            if p.is_file() and p.relative_to(root).parts[0] not in ('runs','.git')}
    unknown=actual-seen
    if unknown:raise ValueError('Uncatalogued checksum lists: '+', '.join(sorted(unknown)))
    return rows

def write(root):
    root=Path(root)
    files=sorted((root/'scanners/sslyze@6.3.1/calibration').glob('CAL-*/rep*/invocation.json'))
    if len(files)!=6:raise ValueError('Expected six calibration invocation views')
    (root/CALIBRATION_LIST).write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(root).as_posix()+'\n' for p in files))
    rows=catalogue(root)
    text="""# Checksum contexts

[X] Generated from `eval/analyses/checksum_contexts.json`. Package bases are relative to the package root. Archive bases refer to the named snapshot before overlays; the archive digest fixes that snapshot. Fetched references identify exact archive members. Frozen-source lists describe the original inputs authenticated by the named pin record, not necessarily the current mutable tree.

[X] Original calibration lists describe original records. The candidate calibration list and package seal authenticate transformed invocation views. Original checksum lists are unchanged. The package seal excludes itself; generated seals are not recursively hashed here.

| Checksum list | Purpose | Scope | Base | Snapshot or input record | List SHA-256 |
|---|---|---|---|---|---|
"""
    for r in rows:
        context=r.get('pin_record','')
        if r['scope']=='archive':context=r['archive']+'; root '+r['archive_root']+'; SHA-256 '+r['archive_sha256']
        text+='| `'+r['path']+'` | '+r['purpose']+' | '+r['scope']+' | `'+r['base']+'` | '+context+' | '+(r['list_sha256'] or 'generated view')+' |\n'
    (root/'docs/MANIFESTS.md').write_text(text)
    return len(rows)

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('root',nargs='?',default='.')
    print(write(Path(parser.parse_args().root)))
