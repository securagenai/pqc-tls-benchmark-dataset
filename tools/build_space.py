"""Build the static explorer from published result rows."""
from collections import defaultdict
import json
from pathlib import Path

from tools.results_overview import ROOT, PRIMARY, NEWER, DECEMBER, read

DATASET = 'securagenai/pqc-tls-benchmark-dataset'
TITLE = 'PQC TLS Scanner Results Explorer'
RULES = ('primary', 'discard_nonzero', 'retain_completed')
STATUS = {'correct','wrong','abstained','unlinked','derived','descriptive_only'}
QUESTIONS = ('hybrid_supported','pq_pure_supported','tls12_handshake_succeeds','tls13_handshake_succeeds',
             'browser_like_outcome','retry_behaviour','classical_forced_by_hrr')


def studies():
    primary = read('eval/scores_B1/scores_v31_B1.json')['rows']
    sensitivity = read('eval/analyses/exit_sensitivity.json')['rows']
    yield 'primary', 'Primary acquisition · 8 Nov', PRIMARY, primary + sensitivity
    for data in read('docs/supplements/currency_results.json'):
        single = 'sslyze631' in data['source']
        yield ('currency-sslyze' if single else 'currency'), ('SSLyze currency check · 10 Nov' if single else
               'Three-scanner currency check · 10 Nov'), {**PRIMARY, 'sslyze':'6.3.1'}, data['rows']
    yield 'newer', 'Development versions · 18 Nov', NEWER, read('eval/newer_versions_20261118/supplementary_result.json')['rows']
    yield 'november', 'pqaudit 0.3.0 · 21 Nov', {'pqaudit':'0.3.0'}, read('eval/pqaudit_030/results.json')['rows']
    yield 'december', 'Release versions · 6 Dec', DECEMBER, read('eval/release_versions_202612/supplementary_result.json')['rows']


def payload():
    truth = read('eval/ground_truth_s2.json')['endpoints']
    endpoints = sorted(truth)
    order = [(ep, q) for ep in endpoints for q in QUESTIONS]
    views = {'latest': {'label':'Latest measured versions', 'configs':[], 'rules':RULES}}
    labels, cells, latest = {}, {}, {}
    for study, label, versions, scores in studies():
        groups = defaultdict(dict)
        configs = defaultdict(set)
        for r in scores:
            tool = r.get('scanner','pqaudit')
            config = r.get('configuration','default')
            ident = '/'.join((study,tool,config))
            rule = r.get('rule','primary')
            address = r['endpoint'],r['question']
            grid = groups[rule,ident,r['policy']]
            if address in grid or r['status'] not in STATUS or not isinstance(r['answer'], str):
                raise ValueError('Invalid or duplicate explorer observation')
            grid[address] = [r['answer'], r['status']]
            configs[tool].add(ident)
            labels[ident] = ('SSLyze' if tool == 'sslyze' else tool)+' '+versions[tool]+' · '+('lab-CA' if config=='ca-file' else config)
        rules = [rule for rule in RULES if any(key[0]==rule for key in groups)]
        ids = sorted(ident for group in configs.values() for ident in group)
        for ident in ids:
            for rule in rules:
                for policy in ('strict','lenient'):
                    grid = groups[rule,ident,policy]
                    if set(grid) != set(order):
                        raise ValueError('Incomplete explorer matrix')
                    cells['|'.join((rule,ident,policy))] = [grid[address] for address in order]
        views[study] = dict(label=label, configs=ids, rules=rules)
        latest.update(configs)
    views['latest']['configs'] = [ident for tool in sorted(latest) for ident in sorted(latest[tool])]
    return dict(endpoints=endpoints, questions=QUESTIONS, truth=[truth[e][q] for e,q in order],
                studies=views, labels=labels, cells=cells)


def generate(out):
    data = payload()
    encoded = json.dumps(data,ensure_ascii=True,separators=(',',':')).replace('<',r'\u003c')
    template = (ROOT / 'tools/space_template.html').read_text()
    if template.count('__RESULT_DATA__') != 1:
        raise ValueError('Expected one explorer data slot')
    out.mkdir(parents=True,exist_ok=True)
    (out/'index.html').write_text(template.replace('__RESULT_DATA__',encoded))
    readme = f"""---
title: {TITLE}
sdk: static
app_file: index.html
datasets:
- {DATASET}
tags:
- arxiv:2612.05462
---

# {TITLE}

Latest version: v1.1.0. Explore {len(data['studies'])-1} measured acquisitions. The opening view shows the latest measured version of each scanner.

[Dataset](https://huggingface.co/datasets/{DATASET}) · [Concept DOI](https://doi.org/10.5281/zenodo.24372079) · [Paper](https://arxiv.org/abs/2612.05462)
"""
    (out/'README.md').write_text(readme)


if __name__ == '__main__':
    generate(ROOT/'space')
