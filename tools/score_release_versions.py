from collections import Counter, defaultdict
import json
from pathlib import Path
from tools.evaluate_s2_versions import aggregate, report_status
from tools.parse_scanner_v3 import QUESTIONS
from tools.release_versions_adapters import normalize
from tools.rescore_s2_b1 import amended_assess
from tools.score_newer_scanners import ACCURACY


RULES = ('primary', 'discard_nonzero', 'retain_completed')


POLICIES = ('strict', 'lenient')


FREEZE_SHA = 'cc67f41d16659c45095c90199b2bac3c30ed78efb9898c9f21973e29079530be'


CONFIGS = (('sslyze', '7.0.0', 'default'), ('testssl.sh', '3.3dev-8ec2dc23a0d9', 'default'),
           ('pqaudit', '0.4.0', 'default'), ('pqaudit', '0.4.0', 'ca-file'))


def read(path):
    return json.loads(path.read_bytes())


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + '\n')


def cases(endpoints):
    for tool, version, config in CONFIGS:
        base = Path(tool + '@' + version)
        if tool == 'pqaudit':
            base /= config
        for ep in endpoints:
            for rep in (1, 2, 3):
                yield tool, config, ep, rep, base / ep / f'rep{rep}'


def compare(rows, indices):
    comparisons = []
    for row in rows:
        if row['rule'] != 'primary':
            continue
        for name, index in indices.items():
            config = row['configuration'] if name == 'pqaudit_030' else 'default'
            key = row['scanner'], config, row['endpoint'], row['policy'], row['question']
            if key not in index:
                continue
            current = {k: row[k] for k in ('answer', 'status')}
            if current != index[key]:
                comparisons.append({**{k: row[k] for k in ('scanner', 'configuration', 'endpoint', 'policy', 'question')},
                                    'baseline': name, 'baseline_configuration': config,
                                    'before': index[key], 'after': current})
    return comparisons


def score(raw_root, truth, endpoints, indices, out):
    groups = defaultdict(list)
    runs = []
    for tool, config, ep, rep, path in cases(endpoints):
        directory = raw_root / path
        meta = read(directory / 'invocation.json')
        if (meta['scanner'], meta['configuration'], meta['endpoint'], meta['rep']) != (tool, config, ep, rep):
            raise ValueError(f'Invocation identity differs at {path}')
        raw = (directory / 'stdout.txt').read_text()
        capture = read(directory / 'connections.json')
        runs.append(dict(scanner=tool, configuration=config, endpoint=ep, rep=rep,
                         execution_status=meta['status'], exit_code=meta['exit_code'],
                         evidence=path.as_posix(), capture_sha256=capture['pcap_sha256']))
        for rule in RULES:
            result = normalize(tool, raw, meta['status'], meta['exit_code'], rule)
            for policy, answers in result['interpretations'].items():
                for question, answer in answers.items():
                    obs = amended_assess(question, answer, truth[ep][question], tool, policy, raw, capture)
                    if tool == 'sslyze' and obs.get('attribution', {}).get('supporting_evidence'):
                        obs['attribution'] = {**obs['attribution'], 'cause': 'unattributed', 'supporting_evidence': []}
                    obs.update(rep=rep, status=report_status(obs), evidence=path.as_posix())
                    groups[tool, config, rule, ep, policy, question].append(obs)
    rows = []
    counts = defaultdict(Counter)
    for (tool, config, rule, ep, policy, question), reps in sorted(groups.items()):
        cell = aggregate(reps)
        if not cell['stable'] or [r['rep'] for r in reps] != [1, 2, 3]:
            raise ValueError(f'Stop for repetition review: {tool} {config} {rule} {ep} {policy} {question}')
        rows.append(dict(scanner=tool, configuration=config, rule=rule, endpoint=ep, policy=policy,
                         question=question, truth=truth[ep][question], **cell))
        scope = 'accuracy' if question in ACCURACY else 'coverage'
        counts[tool, config, rule, policy, scope][cell['status']] += 1
    summary = []
    for (tool, config, rule, policy, scope), counter in sorted(counts.items()):
        size = 48 if scope == 'accuracy' else 36
        if counter.total() != size:
            raise ValueError('Incomplete table')
        summary.append(dict(scanner=tool, configuration=config, rule=rule, policy=policy,
                            scope=scope, cells=size, counts=dict(sorted(counter.items()))))
    if len(rows) != len(CONFIGS) * len(RULES) * len(POLICIES) * len(truth) * len(QUESTIONS):
        raise ValueError('Incomplete result')
    out.mkdir(parents=True, exist_ok=True)
    metadata = dict(schema_version='release-versions-scoring.1', freeze_sha256=FREEZE_SHA,
                    runs=runs)
    save(out / 'supplementary_result.json', dict(**metadata, rows=rows))
    for rule in RULES:
        selected = [r for r in rows if r['rule'] == rule]
        blocks, projected = [], []
        for row in selected:
            if not blocks or (blocks[-1]['scanner'], blocks[-1]['configuration']) != (row['scanner'], row['configuration']):
                blocks.append(dict(scanner=row['scanner'], configuration=row['configuration'],
                                   first_row=len(projected), row_count=0))
            blocks[-1]['row_count'] += 1
            projected.append({k:v for k,v in row.items() if k not in ('configuration', 'rule')})
        save(out / f'scores_{rule}.json', dict(**metadata, rule=rule, configuration_blocks=blocks, rows=projected))
    save(out / 'summary.json', summary)
    save(out / 'primary_differences.json', compare(rows, indices))
