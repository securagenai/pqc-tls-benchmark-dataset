"""Generate the strict-policy accuracy table from published score rows."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUESTIONS = {'hybrid_supported', 'pq_pure_supported', 'tls12_handshake_succeeds', 'tls13_handshake_succeeds'}
PRIMARY = {'sslyze':'6.1.0', 'testssl.sh':'3.2.5', 'pqaudit':'0.2.0', 'sslscan':'2.2.3'}
NEWER = {'sslyze':'dev 5401672', 'testssl.sh':'3.3dev 3edc351', 'sslscan':'2.2.4'}
DECEMBER = {'sslyze':'7.0.0', 'testssl.sh':'3.3dev 8ec2dc23a0d9', 'pqaudit':'0.4.0'}


RETAIN_COLUMN = 'Correct (retain-completed rule)'
TESTSSL_NOTE = ('testssl.sh 3.3dev exits nonzero after completed scans because it sums individual check return values. '
                'The primary rule therefore leaves those runs unscored.')
TABLE_NOTE = TESTSSL_NOTE + ' pqaudit 0.2.0 abstained because it could not validate the lab certificate.'


def read(name):
    return json.loads((ROOT / name).read_bytes())


def rows():
    yield '2026-11-08', PRIMARY, (read('eval/scores_B1/scores_v31_B1.json')['rows'] +
                                    read('eval/analyses/exit_sensitivity.json')['rows'])
    for projection in read('docs/supplements/currency_results.json'):
        source = ROOT / projection['source']
        if source.exists() and hashlib.sha256(source.read_bytes()).hexdigest() != projection['sha256']:
            raise ValueError('Historical currency score hash differs')
        yield projection['date_utc'], {**PRIMARY, 'sslyze':'6.3.1'}, projection['rows']
    yield '2026-11-18', NEWER, read('eval/newer_versions_20261118/supplementary_result.json')['rows']
    yield '2026-11-21', {'pqaudit':'0.3.0'}, read('eval/pqaudit_030/results.json')['rows']
    yield '2026-12-06', DECEMBER, read('eval/release_versions_202612/supplementary_result.json')['rows']


def table(date_filter=None):
    lines = [f'| Tool | Version | Configuration | Acquisition (UTC) | Correct | Wrong | Abstained | Descriptive only | {RETAIN_COLUMN} |',
             '|---|---|---|---|---:|---:|---:|---:|---:|']
    for date, versions, scores in rows():
        if date_filter and date != date_filter:
            continue
        groups = defaultdict(lambda: defaultdict(dict))
        for row in scores:
            rule = row.get('rule', 'primary')
            if rule not in ('primary', 'retain_completed') or row.get('policy', 'strict') != 'strict' or row['question'] not in QUESTIONS:
                continue
            key = row.get('scanner', 'pqaudit'), row.get('configuration', 'default')
            cell = row['endpoint'], row['question']
            observations = groups[key][rule]
            if cell in observations:
                raise ValueError('Duplicate endpoint and question')
            observations[cell] = row['status']
        for (tool, config), rules in sorted(groups.items()):
            primary = rules['primary']
            counts = Counter(primary.values())
            fields = ('correct', 'wrong', 'abstained', 'descriptive_only')
            if len(primary) != 48 or set(counts) - set(fields):
                raise ValueError('Incomplete primary accuracy denominator')
            retained = '—'
            if 'retain_completed' in rules:
                completed = rules['retain_completed']
                if completed.keys() != primary.keys() or set(completed.values()) - set(fields):
                    raise ValueError('Incomplete retain-completed accuracy denominator')
                retained = sum(value == 'correct' for value in completed.values())
            label = 'SSLyze' if tool == 'sslyze' else tool
            values = [label, versions[tool], 'lab-CA' if config == 'ca-file' else config,
                      date, *(counts[x] for x in fields), retained]
            lines.append('| '+' | '.join(map(str, values))+' |')
    return '\n'.join(lines) + '\n\n' + TABLE_NOTE + '\n'


if __name__ == '__main__':
    print(table(), end='')
