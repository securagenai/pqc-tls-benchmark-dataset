#!/usr/bin/env python3
"""Score three currency scanners using primary adapters and existing assessment rules."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.run_currency_scanners import ROOT, HOSTS, SCANNERS, RUN_ID, check_freeze, digest, failure_reason
from tools.parse_scanner_v3 import normalize
from tools.parse_scanner_v3 import QUESTIONS
from tools.rescore_s2_b1 import amended_assess as assess
from tools.evaluate_s2_versions import aggregate, report_status

BASELINE='runs/s2b/scores_v31_attribution_fixed.json'
BASELINE_SHA='223c0ea0dfd296ffba86fd9af91fd8eecf966c7b3ac411516adc3b13786fe17e'


def compare(rows, baseline):
    def index(items):
        result={}
        for r in items:
            if r['scanner'] not in SCANNERS: continue
            key=(r['scanner'],r['endpoint'],r['question'],r['policy'])
            if key in result: raise RuntimeError('Duplicate comparison cell')
            result[key]=r
        return result
    new,old=index(rows),index(baseline)
    expected={(tool,ep,q,p) for tool in SCANNERS for ep in HOSTS for q in QUESTIONS for p in ('strict','lenient')}
    if set(new)!=expected or set(old)!=expected: raise RuntimeError('Incomplete comparison')
    return [{'scanner':tool,'endpoint':ep,'question':q,'policy':p,
             'old':{k:old[tool,ep,q,p][k] for k in ('answer','status')},
             'new':{k:new[tool,ep,q,p][k] for k in ('answer','status')},
             'identical':all(old[tool,ep,q,p][k]==new[tool,ep,q,p][k] for k in ('answer','status'))}
            for tool,ep,q,p in sorted(expected)]


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',type=Path,help='New derived score file; existing files are never replaced')
    args=ap.parse_args()
    if args.out and args.out.exists(): raise FileExistsError('Preserve original scores')
    lock=check_freeze()
    if digest(ROOT/BASELINE)!=BASELINE_SHA: raise RuntimeError('Primary baseline changed')
    run=ROOT/'runs'/RUN_ID
    destination=args.out.resolve() if args.out else run/'scores.json'
    if destination.exists(): raise FileExistsError('Preserve original scores')
    meta=json.loads((run/'run_meta.json').read_text())
    if meta['frozen_inputs']!=lock or not meta['clean_tree']: raise RuntimeError('Acquisition provenance mismatch')
    if not (run/'COMPLETE').exists(): raise RuntimeError('Incomplete acquisition')
    truth=json.loads((ROOT/'eval/ground_truth_s2.json').read_text())['endpoints']
    grouped=defaultdict(list);records=[];seen=set()
    for path in sorted((run/'raw').glob('*/*/rep*/invocation.json')):
        m=json.loads(path.read_text());key=(m['scanner'],m['endpoint'],m['rep'])
        if key in seen or m['scanner'] not in SCANNERS or m['version']!=SCANNERS[m['scanner']][0]: raise RuntimeError('Unexpected invocation')
        seen.add(key)
        for name,sha in m['sha256'].items():
            if digest(path.parent/name)!=sha: raise RuntimeError('Raw evidence changed')
        raw=(path.parent/'stdout.txt').read_text()
        capture=json.loads((path.parent/'connections.json').read_text())
        if capture['pcap_sha256']!=digest(path.parent/'traffic.pcap'): raise RuntimeError('Capture identity mismatch')
        n=normalize(m['scanner'],raw,m['status']);evidence=str(path.relative_to(ROOT))
        records.append({'scanner':m['scanner'],'endpoint':m['endpoint'],'rep':m['rep'],'execution_status':m['status'],
                        'exit_code':m.get('exit_code'),'failure_reason':failure_reason(m,raw,(path.parent/'stderr.txt').read_text()),'duration':m['elapsed_seconds'],
                        'normalized':n,'evidence':evidence})
        for policy,answers in n['interpretations'].items():
            for q in QUESTIONS:
                result=assess(q,answers[q],truth[m['endpoint']][q],m['scanner'],policy,raw,capture)
                result.update(rep=m['rep'],status=report_status(result),evidence=evidence)
                grouped[m['scanner'],m['endpoint'],policy,q].append(result)
    if seen!={(tool,ep,rep) for tool in SCANNERS for ep in HOSTS for rep in (1,2,3)}: raise RuntimeError('Expected exactly 108 runs')
    rows=[]
    for (tool,ep,policy,q),obs in sorted(grouped.items()):
        obs.sort(key=lambda r:r['rep'])
        rows.append({'scanner':tool,'version':SCANNERS[tool][0],'endpoint':ep,'policy':policy,'question':q,
                     'truth':truth[ep][q],**aggregate(obs)})
    comparison=compare(rows,json.loads((ROOT/BASELINE).read_text())['rows'])
    payload={'schema_version':'S3-4b.1','adapter_version':'v3.1','frozen_inputs':lock,
             'baseline':{'path':BASELINE,'sha256':BASELINE_SHA,'adapter':'v3.1'},
             'rows':rows,'runs':records,'comparison':comparison,
             'stop_condition':{'changed_cells':sum(not r['identical'] for r in comparison),
                               'undocumented_failures':sum(r['failure_reason'] is not None for r in records),
                               'unstable_cells':sum(r['status']=='unstable' for r in rows)}}
    with destination.open('x') as f: f.write(json.dumps(payload,indent=2)+'\n')
    print(json.dumps({'status_counts':dict(Counter(r['status'] for r in rows)),**payload['stop_condition']},sort_keys=True))


if __name__=='__main__': main()
