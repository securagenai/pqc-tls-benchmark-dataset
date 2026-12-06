"""Reproduce the December release supplement from the sealed public archive."""
import argparse
import json
from pathlib import Path
import tempfile

from tools.evidence import digest, unpack, verify_files
from tools.replay_release_decoded import PRODUCTS, replay

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = 'release-versions-202612.tar.gz'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    archive = args.source / ARCHIVE if args.source.is_dir() else args.source
    record = json.loads((ROOT / 'eval/supplementary_archives.json').read_bytes())['archives'][ARCHIVE]
    if archive.name != ARCHIVE or archive.stat().st_size != record['size'] or digest(archive) != record['sha256']:
        raise ValueError('Supplement archive identity differs')
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        unpack(archive, stage, record['root'])
        data = stage / record['root']
        verify_files(data, ROOT / record['manifest'])
        replay(data, args.out)
    for name in PRODUCTS:
        if digest(args.out / name) != digest(ROOT / 'eval/release_versions_202612' / name):
            raise ValueError(f'Published result differs: {name}')


if __name__ == '__main__':
    main()
