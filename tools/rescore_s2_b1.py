#!/usr/bin/env python3
"""Replay archived S2 observations with the disclosed B-1 semantics amendment."""
import argparse
from collections import defaultdict
import copy
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.evaluate_s2_versions import NORMALIZERS, aggregate, report_status
from tools.score_scanners_s2 import assess

ROOT = Path(__file__).resolve().parents[1]
REASON = ('Raw TLS 1.2 offer response only: ServerHello is not handshake completion; '
          'transport errors may also produce Rejected.')


def amended_assess(question, answer, truth, tool, policy, raw, capture):
    result = assess(question, answer, truth, tool, policy, raw, capture)
    if (tool == 'pqaudit' and question == 'tls12_handshake_succeeds'
            and answer.get('kind') == 'explicit' and answer['value'] in ('yes', 'no')):
        result.update(score='descriptive_only', reason=REASON)
        result['attribution'] = {'cause': 'unattributed', 'scored_by': None,
                                 'supporting_evidence': []}
    return result


def rescore(original, run_dir):
    payload = copy.deepcopy(original)
    normalize = NORMALIZERS[original['adapter_version']]
    runs = {(r['scanner'], r['endpoint'], r['rep']): r for r in original['runs']}
    verified = {}
    for key, r in runs.items():
        path = run_dir / 'raw' / Path(r['evidence']).relative_to('runs/s2b/raw')
        meta = json.loads(path.read_text())
        for name, sha in meta['sha256'].items():
            if hashlib.sha256((path.parent/name).read_bytes()).hexdigest() != sha:
                raise ValueError('Raw checksum mismatch: '+str(path.parent/name))
        raw = (path.parent/'stdout.txt').read_text()
        normalized = normalize(key[0], raw, meta['status'])
        if normalized != r['normalized']:
            raise ValueError('Frozen adapter output differs')
        capture = json.loads((path.parent/'connections.json').read_text())
        if hashlib.sha256((path.parent/'traffic.pcap').read_bytes()).hexdigest() != capture['pcap_sha256']:
            raise ValueError('Capture checksum mismatch')
        verified[key] = (raw, normalized, capture)
    for row, old in zip(payload['rows'], original['rows']):
        observations = []
        for prior in old['repetitions']:
            raw, normalized, capture = verified[row['scanner'], row['endpoint'], prior['rep']]
            answer = normalized['interpretations'][row['policy']][row['question']]
            baseline = assess(row['question'], answer, row['truth'], row['scanner'], row['policy'], raw, capture)
            baseline.update(rep=prior['rep'], status=report_status(baseline), evidence=prior['evidence'])
            if baseline != prior:
                raise ValueError('Historical score replay differs: '+str((row['scanner'], row['endpoint'], row['question'])))
            result = amended_assess(row['question'], answer, row['truth'], row['scanner'], row['policy'], raw, capture)
            result.update(rep=prior['rep'], status=report_status(result), evidence=prior['evidence'])
            observations.append(result)
        row.update(aggregate(observations))
        if not (row['scanner'] == 'pqaudit' and row['question'] == 'tls12_handshake_succeeds'):
            if json.dumps(row, separators=(',', ':')) != json.dumps(old, separators=(',', ':')):
                raise AssertionError('Unrelated score changed')
    payload['scoring_amendment'] = 'S2-b.5 / B-1: pqaudit downgrade descriptive only'
    return payload


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir', type=Path, default=ROOT/'runs/s2b')
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for version in ('31', '32'):
        source = args.run_dir/f'scores_v{version}_attribution_fixed.json'
        result = rescore(json.loads(source.read_text()), args.run_dir)
        dest = args.out_dir/f'scores_v{version}_B1.json'
        with dest.open('x') as f:
            f.write(json.dumps(result, indent=2)+'\n')
        print(version, 'PASS: raw outputs replayed; unrelated scores identical;', dest)

if __name__ == '__main__':
    main()
