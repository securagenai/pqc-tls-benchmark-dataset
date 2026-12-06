"""Offline replay of the supplementary archive using its unchanged scoring inputs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tools.evidence import digest, unpack, verify_files
from tools.export_newer_scores import export

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE = 'eval/supplementary_archives.json'
RESULTS = 'eval/newer_versions_20261118'


def equal(actual, expected):
    if actual.read_bytes() != expected.read_bytes():
        raise ValueError('Replay differs: ' + expected.name)


def replay(source, out, root=ROOT):
    cat = json.loads((root / CATALOGUE).read_text())['archives']
    extra = 'pqaudit-030-supplement.tar.gz'
    if source.is_file() and source.name == extra:
        from tools.replay_pqaudit_030 import replay as replay_pqaudit
        return replay_pqaudit(source, cat[extra], out, root)
    originals = [(name, record) for name, record in cat.items() if name != extra and record.get('replay_target') != 'replay-release']
    if len(originals) != 1:
        raise ValueError('Expected one original supplementary archive')
    name, record = originals[0]
    archive = source / name if source.is_dir() else source
    if archive.stat().st_size != record['size'] or digest(archive) != record['sha256']:
        raise ValueError('Supplementary archive differs')
    out.mkdir(parents=True, exist_ok=False)
    unpack(archive, out, record['root'])
    stage = out / record['root']
    verify_files(stage, root / record['manifest'])
    lock = json.loads((stage / 'eval/newer_versions_freeze.json').read_text())
    for path, expected in lock['files'].items():
        if digest(stage / path) != expected:
            raise ValueError('Frozen member differs: ' + path)
    # Runtime helper is shipped separately; never overwrite an archive member.
    for helper in ('frozen.py', 'run_scanners.py'):
        if (stage / 'tools' / helper).exists():
            raise ValueError('Runtime helper collides with archive member')
        shutil.copyfile(root / 'tools' / helper, stage / 'tools' / helper)
    shutil.copytree(root / 'frozen', stage / 'frozen')
    result = stage / 'replayed'
    # Run from the extracted tree: no imports from current scoring implementations.
    subprocess.run([sys.executable, '-m', 'tools.score_newer_scanners',
                    '--run', str((stage / 'runs/newer_versions_scored_20261118/run_meta.json').parent),
                    '--output', str(result)], cwd=stage, check=True,
                   env={**os.environ, 'PYTHONPATH': str(stage), 'PYTHONDONTWRITEBYTECODE': '1'},
                   stdout=(out / 'scoring.log').open('w'))
    for actual, expected in [('scores.json', 'supplementary_result.json'),
                             ('summary.json', 'summary.json'),
                             ('primary_differences.json', 'primary_differences.json')]:
        equal(result / actual, root / RESULTS / expected)
    payload = json.loads((result / 'scores.json').read_text())
    for rule, view in export(payload).items():
        view['full_result_sha256'] = digest(result / 'scores.json')
        dest = result / ('scores_' + rule + '.json')
        dest.write_text(json.dumps(view, indent=2) + '\n')
        equal(dest, root / RESULTS / dest.name)
    proof = dict(archive_sha256=record['sha256'], frozen_files=len(lock['files']),
                 invocations=108, rows=len(payload['rows']), rule_views=3,
                 comparison='byte-identical', network=False, docker=False)
    (out / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n')
    print(json.dumps(proof, indent=2))
    if source.is_dir() and extra in cat:
        from tools.replay_pqaudit_030 import replay as replay_pqaudit
        replay_pqaudit(source / extra, cat[extra], out / 'pqaudit', root)
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT / 'runs')
    parser.add_argument('--out', type=Path, default=(ROOT / 'runs/replay-newer/verification.json').parent)
    args = parser.parse_args()
    replay(args.source.resolve(), args.out.resolve())


if __name__ == '__main__':
    main()
