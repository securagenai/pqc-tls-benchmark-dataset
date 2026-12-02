#!/usr/bin/env python3
"""Fetch pinned archives and safely install additive offline evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def catalogue(root=ROOT):
    return json.loads((root/'eval/evidence_archives.json').read_text())


def verify_files(base, manifest):
    for line in manifest.read_text().splitlines():
        sha, name = line.split('  ', 1)
        path = base/name
        if not path.resolve().is_relative_to(base.resolve()):
            raise ValueError('Unsafe manifest path')
        if digest(path) != sha:
            raise ValueError('Evidence checksum mismatch: '+str(path))


def unpack(archive, destination, prefix):
    with tarfile.open(archive) as t:
        members = t.getmembers()
        names = set()
        for m in members:
            p = PurePosixPath(m.name)
            if (p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0] != prefix
                    or not (m.isfile() or m.isdir()) or m.name in names):
                raise ValueError('Unsafe or duplicate archive member: '+m.name)
            names.add(m.name)
        for m in members:
            target = destination/m.name
            if m.isdir(): target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with t.extractfile(m) as src, target.open('xb') as dst:
                    shutil.copyfileobj(src, dst)


def acquire(source, filename, dest):
    url = urllib.parse.urlparse(source)
    if url.scheme in ('http', 'https'):
        address = source if url.path.endswith('.tar.gz') else source.rstrip('/')+'/'+filename
        if url.path.endswith('.tar.gz') and Path(url.path).name != filename:
            raise ValueError('Single URL must name the selected pinned archive')
        with urllib.request.urlopen(address, timeout=60) as src, dest.open('xb') as out:
            shutil.copyfileobj(src, out)
    elif url.scheme:
        raise ValueError('Use a local path or HTTP(S) source')
    else:
        p = Path(source)
        shutil.copyfile(p/filename if p.is_dir() else p, dest)


def fetch(source, selected=None, root=ROOT):
    cat = catalogue(root)['archives']
    if selected and selected not in cat: raise ValueError('Unknown pinned archive')
    runs = root/'runs'; runs.mkdir(exist_ok=True)
    for filename, info in cat.items():
        if selected and selected != filename: continue
        archive = runs / filename
        if not archive.exists():
            with tempfile.TemporaryDirectory(dir=runs, prefix='.fetch-') as td:
                incoming = Path(td)/filename
                acquire(source, filename, incoming)
                if digest(incoming) != info['sha256']: raise ValueError('Archive checksum mismatch: '+filename)
                # Hard link fails on an existing destination; never overwrite evidence.
                os.link(incoming, archive)
        if digest(archive) != info['sha256']: raise ValueError('Existing archive checksum mismatch: '+filename)
        versioned = runs/'evidence'/filename.removesuffix('.tar.gz')
        base = versioned/info['root']
        if not versioned.exists():
            versioned.parent.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(dir=versioned.parent, prefix='.extract-') as td:
                stage = Path(td)/'content'; stage.mkdir()
                unpack(archive, stage, info['root'])
                verify_files(stage/info['root'], root/info['manifest'])
                stage.rename(versioned)
        verify_files(base, root/info['manifest'])
        if info['install']:
            expected = runs / info['root']
            if expected.exists(): verify_files(expected, root/info['manifest'])
            else: expected.symlink_to(base.relative_to(runs), target_is_directory=True)
        print('PASS fetch', filename, info['sha256'], flush=True)


def verified_run(root, archive_name):
    """[X] Authenticate an installed snapshot before returning its working location."""
    root=Path(root)
    record=catalogue(root)['archives'][archive_name]
    if Path(archive_name).name!=archive_name or not record['install'] or Path(record['root']).name!=record['root']:
        raise ValueError('Not an installed archive snapshot')
    if digest(root/'runs'/archive_name)!=record['sha256']:
        raise ValueError('Archive checksum mismatch')
    base=root/'runs'/record['root']
    verify_files(base,root/record['manifest'])
    return base


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', required=True, help='Directory/base URL containing pinned archive names, or one file with --archive')
    p.add_argument('--archive', help='Fetch just one name from eval/evidence_archives.json')
    args=p.parse_args()
    fetch(args.source, args.archive)

if __name__ == '__main__': main()
