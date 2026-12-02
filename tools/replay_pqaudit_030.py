"""Reproduce both pqaudit configurations from authenticated captures and terminal output."""
from collections import Counter
import json
from pathlib import Path

from tools.evidence import digest, unpack, verify_files
from tools.evaluate_s2_versions import aggregate, report_status
from tools.pqaudit_030_adapter import normalize
from tools.rescore_s2_b1 import amended_assess
from tools.scanner_connections import parse_capture
from tools.score_newer_scanners import ACCURACY

RESULT = 'eval/pqaudit_030/results.json'
FREEZE = 'eval/pqaudit_030_freeze.json'


def evaluate(stage, root):
    lock = json.loads((root / FREEZE).read_text())
    for path, expected in lock['files'].items():
        if digest(root / path) != expected:
            raise ValueError('Frozen input differs: ' + path)
    truth = json.loads((root / 'eval/ground_truth_s2.json').read_text())['endpoints']
    previous = json.loads((root / 'eval/scores_B1/scores_v31_B1.json').read_text())
    sensitivity = json.loads((root / 'eval/analyses/exit_sensitivity.json').read_text())
    baseline = {(r.get('rule', 'primary'), r['endpoint'], r['policy'], r['question']): r
                for r in previous['rows'] + sensitivity['rows'] if r['scanner'] == 'pqaudit'}
    rows = []
    summary = []
    for config in lock['configurations']:
        groups = {}
        for endpoint in sorted(truth):
            for rep in (1, 2, 3):
                directory = stage / 'scored' / config / endpoint / f'rep{rep}'
                meta = json.loads((directory / 'invocation.json').read_text())
                if (meta['endpoint'], meta['configuration'], meta['rep'], meta['image_id']) != (
                        endpoint, config, rep, lock['image_id']):
                    raise ValueError('Invocation identity differs')
                raw = (directory / 'stdout.txt').read_text()
                cap = parse_capture(directory / 'traffic.pcap')
                if not cap['connections']:
                    raise ValueError('Empty capture')
                for rule in ('primary', 'discard_nonzero', 'retain_completed'):
                    result = normalize(raw, meta['status'], meta['exit_code'], rule)
                    for policy, answers in result['interpretations'].items():
                        for q, answer in answers.items():
                            obs = amended_assess(q, answer, truth[endpoint][q], 'pqaudit', policy, raw, cap)
                            obs.update(rep=rep, status=report_status(obs))
                            if obs['status'] == 'descriptive_only':
                                obs['reason'] = 'The downgrade subtest classifies the response to its offer without completing the handshake.'
                            groups.setdefault((rule, policy, endpoint, q), []).append(obs)
        for (rule, policy, endpoint, q), observations in sorted(groups.items()):
            cell = aggregate(observations)
            if not cell['stable']:
                raise ValueError(f'Unstable repetition: {config} {rule} {policy} {endpoint} {q}')
            old = baseline[rule, endpoint, policy, q]
            rows.append(dict(configuration=config, rule=rule, policy=policy, endpoint=endpoint,
                             question=q, baseline_020={k: old[k] for k in ('answer', 'status')}, **cell))
        for rule in ('primary', 'discard_nonzero', 'retain_completed'):
            for policy in ('strict', 'lenient'):
                counts = Counter(r['status'] for r in rows if r['configuration'] == config
                                 and r['rule'] == rule and r['policy'] == policy and r['question'] in ACCURACY)
                if sum(counts.values()) != 48:
                    raise ValueError('Incomplete accuracy table')
                summary.append(dict(configuration=config, rule=rule, policy=policy, counts=dict(counts)))
    return dict(freeze_sha256=digest(root / FREEZE), rows=rows, summary=summary)


def replay(archive, record, out, root):
    if archive.stat().st_size != record['size'] or digest(archive) != record['sha256']:
        raise ValueError('pqaudit supplementary archive differs')
    unpack(archive, out, record['root'])
    stage = out / record['root']
    verify_files(stage, root / record['manifest'])
    result = evaluate(stage, root)
    data = json.dumps(result, indent=2) + '\n'
    if data.encode() != (root / RESULT).read_bytes():
        raise ValueError('pqaudit score replay differs')
    print(f"PASS pqaudit 0.3.0: 72 invocations, {len(result['rows'])} byte-identical scored rows")
