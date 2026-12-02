#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

CONFIRMED = {'confirmed', 'confirmed_single_client'}
PROFILES = ('P0', 'P1', 'P2', 'P3', 'P5')
CLASSICAL = {23, 29}


def derive(rows):
    endpoints = {}
    for row in rows:
        ep = endpoints.setdefault(row['endpoint_id'], {})
        profile = row['profile']
        if profile in ep:
            raise ValueError('duplicate endpoint/profile')
        obs = row.get('observed')
        if row['status'] in CONFIRMED:
            if not isinstance(obs, list) or len(obs) != 4 or obs[0] not in ('ok', 'failed'):
                raise ValueError('invalid confirmed observation')
            if obs[0] == 'ok' and (obs[1] not in ('TLSv1.2', 'TLSv1.3') or type(obs[2]) is not int or type(obs[3]) is not bool):
                raise ValueError('incomplete successful observation')
            ep[profile] = obs
        else:
            ep[profile] = None
    result = {}
    for name, rows_by_profile in sorted(endpoints.items()):
        obs = {p: rows_by_profile.get(p) for p in PROFILES}
        def supported(profiles, predicate):
            if any(obs[p] is not None and predicate(obs[p]) for p in profiles):
                return 'yes'
            return 'no' if all(obs[p] is not None for p in profiles) else 'unknown'
        hybrid = supported(PROFILES, lambda o: o[0] == 'ok' and o[2] == 4588)
        pair = [obs[p] for p in ('P1', 'P3')]
        if any(o is not None and o[0] == 'ok' and o[2] in CLASSICAL for o in pair):
            accepts = 'yes'
        elif any(o is None for o in pair):
            accepts = 'unknown'
        elif all(o[0] == 'failed' for o in pair):
            accepts = 'n.a.'
        elif all(o[0] == 'failed' or o[2] == 4588 for o in pair):
            accepts = 'no'
        else:
            accepts = 'unknown'
        p3 = obs['P3']
        retry = 'unknown'
        if p3 is not None:
            if p3[0] == 'failed':
                retry = 'not_applicable'
            elif p3[2] == 4588 and p3[3] is True:
                retry = 'retries_to_hybrid'
            elif p3[2] in CLASSICAL and p3[3] is False:
                retry = 'accepts_classical_share'
        if hybrid == 'no':
            accepts = retry = 'not_applicable'
        elif hybrid == 'unknown':
            accepts = retry = 'unknown'
        result[name] = {
            'hybrid_supported': hybrid,
            'accepts_classical_from_hybrid_capable_client': accepts,
            'retry_behaviour': retry,
            'tls13_supported': supported(PROFILES[:4], lambda o: o[0] == 'ok' and o[1] == 'TLSv1.3'),
            'tls12_supported': supported(('P5',), lambda o: o[0] == 'ok' and o[1] == 'TLSv1.2'),
            'confirmed_profiles': [p for p in PROFILES if obs[p] is not None],
        }
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', type=Path, default=Path('runs/m7/labels.jsonl'))
    ap.add_argument('--archive', type=Path, default=Path('runs/m7.tar.gz'))
    ap.add_argument('--out', type=Path, default=Path('eval/ground_truth_batch1.json'))
    args = ap.parse_args()
    raw = args.labels.read_bytes()
    with tarfile.open(args.archive, 'r:gz') as archive:
        if archive.extractfile('m7/labels.jsonl').read() != raw:
            raise ValueError('labels differ from archived M7 evidence')
    result = {
        'schema_version': 'S1-a.2',
        'scope': 'Batch-1 profile catalogue; no is catalogue-bounded, not universal absence',
        'source': {'labels': str(args.labels), 'labels_sha256': hashlib.sha256(raw).hexdigest(),
                   'archive': str(args.archive), 'archive_sha256': hashlib.sha256(args.archive.read_bytes()).hexdigest()},
        'not_observable': {'software_provenance': {'example': 'CVE-2026-2673', 'scored': False,
                            'reason': 'Software defect provenance is not derived from handshake observations.'}},
        'endpoints': derive([json.loads(line) for line in raw.splitlines() if line.strip()]),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    main()
