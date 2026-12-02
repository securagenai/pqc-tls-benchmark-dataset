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


S2_PROFILES = ('P0', 'P1', 'P2', 'P3', 'P4', 'P5')


def select_s2_rows(batch1, batch2):
    derive(batch1); derive(batch2)
    old_ids = {r['endpoint_id'] for r in batch1}
    return ([r for r in batch1 if r['profile'] in PROFILES] +
            [r for r in batch2 if r['endpoint_id'] not in old_ids or r['profile'] == 'P4'])


def derive_s2(rows):
    legacy = derive(rows)
    indexed = {}
    for row in rows:
        indexed.setdefault(row['endpoint_id'], {})[row['profile']] = row['observed'] if row['status'] in CONFIRMED else None
    result = {}
    for ep, entries in sorted(indexed.items()):
        obs = {p: entries.get(p) for p in S2_PROFILES}
        def supported(profiles, predicate):
            if any(obs[p] is not None and predicate(obs[p]) for p in profiles): return 'yes'
            return 'no' if all(obs[p] is not None for p in profiles) else 'unknown'
        p1 = obs['P1']
        browser = 'unknown'; classical_hrr = 'unknown'
        if p1 is not None:
            browser = 'fail' if p1[0] == 'failed' else 'hybrid' if p1[2] == 4588 else 'classical' if p1[2] in CLASSICAL else 'unknown'
            classical_hrr = 'not_applicable' if p1[0] == 'failed' else 'yes' if p1[0] == 'ok' and p1[2] in CLASSICAL and p1[3] else 'no'
        result[ep] = {
            'hybrid_supported': supported(S2_PROFILES, lambda o: o[0] == 'ok' and o[2] == 4588),
            'pq_pure_supported': supported(S2_PROFILES, lambda o: o[0] == 'ok' and o[2] in (512, 513, 514)),
            'browser_like_outcome': browser,
            'classical_forced_by_hrr': classical_hrr,
            'retry_behaviour': legacy[ep]['retry_behaviour'],
            'tls12_handshake_succeeds': supported(('P5',), lambda o: o[0] == 'ok' and o[1] == 'TLSv1.2'),
            'tls13_handshake_succeeds': supported(S2_PROFILES[:5], lambda o: o[0] == 'ok' and o[1] == 'TLSv1.3'),
            'confirmed_profiles': [p for p in S2_PROFILES if obs[p] is not None],
        }
    return result


def archive_rows(run_id):
    labels = Path('runs') / run_id / 'labels.jsonl'
    archive_path = Path('runs') / (run_id + '.tar.gz')
    raw = labels.read_bytes()
    with tarfile.open(archive_path, 'r:gz') as archive:
        if archive.extractfile(run_id + '/labels.jsonl').read() != raw:
            raise ValueError('Labels differ from archived evidence: ' + run_id)
    return [json.loads(line) for line in raw.splitlines() if line.strip()], {
        'labels': str(labels), 'labels_sha256': hashlib.sha256(raw).hexdigest(),
        'archive': str(archive_path), 'archive_sha256': hashlib.sha256(archive_path.read_bytes()).hexdigest()}


def main_s2(out):
    first, source1 = archive_rows('m7'); second, source2 = archive_rows('m8b-2')
    selected = select_s2_rows(first, second)
    payload = {'schema_version': 'S2-a.2', 'scope': 'Twelve endpoints; catalogue-bounded absence, not universal absence.',
               'sources': {'m7': source1, 'm8b-2': source2},
               'selection': 'M7 for Batch-1 P0/P1/P2/P3/P5; m8b-2 for all P4 and all Batch-2 rows.',
               'row_sources': {r['endpoint_id'] + '/' + r['profile']: 'm7' if r in first else 'm8b-2' for r in selected},
               'not_observable': {'software_defect': {'scored': False}, 'configured_protocols': {'scored': False}},
               'endpoints': derive_s2(selected)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', type=Path, default=Path('runs/m7/labels.jsonl'))
    ap.add_argument('--archive', type=Path, default=Path('runs/m7.tar.gz'))
    ap.add_argument('--out', type=Path, default=Path('eval/ground_truth_batch1.json'))
    ap.add_argument('--s2', action='store_true')
    args = ap.parse_args()
    if args.s2:
        main_s2(Path('eval/ground_truth_s2.json') if args.out == Path('eval/ground_truth_batch1.json') else args.out)
        return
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
