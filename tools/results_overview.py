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


def read(name):
    return json.loads((ROOT / name).read_bytes())


def rows():
    yield '2026-11-08', PRIMARY, read('eval/scores_B1/scores_v31_B1.json')['rows']
    for projection in read('docs/supplements/currency_results.json'):
        source = ROOT / projection['source']
        if source.exists() and hashlib.sha256(source.read_bytes()).hexdigest() != projection['sha256']:
            raise ValueError('Historical currency score hash differs')
        yield projection['date_utc'], {**PRIMARY, 'sslyze':'6.3.1'}, projection['rows']
    yield '2026-11-18', NEWER, read('eval/newer_versions_20261118/scores_primary.json')['rows']
    yield '2026-11-21', {'pqaudit':'0.3.0'}, read('eval/pqaudit_030/results.json')['rows']
    yield '2026-12-06', DECEMBER, read('eval/release_versions_202612/supplementary_result.json')['rows']


def table(date_filter=None):
    lines = ['| Tool | Version | Configuration | Acquisition (UTC) | Correct | Wrong | Abstained | Descriptive only |',
             '|---|---|---|---|---:|---:|---:|---:|']
    for date, versions, scores in rows():
        if date_filter and date != date_filter:
            continue
        groups = defaultdict(dict)
        for row in scores:
            if row.get('rule','primary') != 'primary' or row.get('policy','strict') != 'strict' or row['question'] not in QUESTIONS:
                continue
            key = row.get('scanner','pqaudit'), row.get('configuration','default')
            cell = row['endpoint'], row['question']
            if cell in groups[key]:
                raise ValueError('Duplicate endpoint and question')
            groups[key][cell] = row['status']
        for (tool, config), cells in sorted(groups.items()):
            counts = Counter(cells.values())
            fields = ('correct','wrong','abstained','descriptive_only')
            if len(cells) != 48 or set(counts) - set(fields):
                raise ValueError('Incomplete accuracy denominator')
            label = 'SSLyze' if tool == 'sslyze' else tool
            values = [label, versions[tool], 'lab-CA' if config=='ca-file' else config, date, *(counts[x] for x in fields)]
            lines.append('| '+' | '.join(map(str,values))+' |')
    return '\n'.join(lines)+'\n'


if __name__ == '__main__':
    print(table(), end='')
