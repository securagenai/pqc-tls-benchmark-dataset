#!/usr/bin/env python3
"""Score the separate currency run with frozen rules, then compare primary answers."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.run_sslyze631 import ROOT, HOSTS, RUN_ID, check_freeze, digest
from tools.parse_sslyze631 import normalize
from tools.parse_scanner_v3 import QUESTIONS
from tools.score_scanners_s2 import assess
from tools.evaluate_s2_versions import aggregate, report_status

BASELINE='runs/s2b/scores_v31_attribution_fixed.json'
BASELINE_SHA='223c0ea0dfd296ffba86fd9af91fd8eecf966c7b3ac411516adc3b13786fe17e'


def compare(rows, baseline):
    def index(items):
        result={}
        for r in items:
            if r['scanner']!='sslyze': continue
            key=(r['endpoint'],r['question'],r['policy'])
            if key in result: raise RuntimeError('Duplicate comparison cell')
            result[key]=r
        return result
    new,old=index(rows),index(baseline)
    expected={(ep,q,p) for ep in HOSTS for q in QUESTIONS for p in ('strict','lenient')}
    if set(new)!=expected or set(old)!=expected: raise RuntimeError('Incomplete comparison')
    return [{'endpoint':ep,'question':q,'policy':p,
             'old':{k:old[ep,q,p][k] for k in ('answer','status')},
             'new':{k:new[ep,q,p][k] for k in ('answer','status')},
             'identical':all(old[ep,q,p][k]==new[ep,q,p][k] for k in ('answer','status'))}
            for ep,q,p in sorted(expected)]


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
        m=json.loads(path.read_text());key=(m['endpoint'],m['rep'])
        if key in seen or m['scanner']!='sslyze' or m['version']!='6.3.1': raise RuntimeError('Unexpected invocation')
        seen.add(key)
        for name,sha in m['sha256'].items():
            if digest(path.parent/name)!=sha: raise RuntimeError('Raw evidence changed')
        raw=(path.parent/'stdout.txt').read_text()
        capture=json.loads((path.parent/'connections.json').read_text())
        if capture['pcap_sha256']!=digest(path.parent/'traffic.pcap'): raise RuntimeError('Capture identity mismatch')
        n=normalize(raw,m['status']);evidence=str(path.relative_to(ROOT))
        records.append({'endpoint':m['endpoint'],'rep':m['rep'],'execution_status':m['status'],
                        'exit_code':m.get('exit_code'),'duration':m['elapsed_seconds'],
                        'normalized':n,'evidence':evidence})
        for policy,answers in n['interpretations'].items():
            for q in QUESTIONS:
                result=assess(q,answers[q],truth[m['endpoint']][q],'sslyze',policy,raw,capture)
                result.update(rep=m['rep'],status=report_status(result),evidence=evidence)
                grouped[m['endpoint'],policy,q].append(result)
    if seen!={(ep,rep) for ep in HOSTS for rep in (1,2,3)}: raise RuntimeError('Expected exactly 36 runs')
    rows=[]
    for (ep,policy,q),obs in sorted(grouped.items()):
        obs.sort(key=lambda r:r['rep'])
        rows.append({'scanner':'sslyze','version':'6.3.1','endpoint':ep,'policy':policy,'question':q,
                     'truth':truth[ep][q],**aggregate(obs)})
    comparison=compare(rows,json.loads((ROOT/BASELINE).read_text())['rows'])
    payload={'schema_version':'S3-4.1','tool':'sslyze@6.3.1','frozen_inputs':lock,
             'baseline':{'path':BASELINE,'sha256':BASELINE_SHA,'adapter':'v3.1'},
             'rows':rows,'runs':records,'comparison':comparison,
             'stop_condition':{'changed_cells':sum(not r['identical'] for r in comparison),
                               'nonzero_or_failed_runs':sum(r['execution_status']!='completed' for r in records),
                               'unstable_cells':sum(r['status']=='unstable' for r in rows)}}
    with destination.open('x') as f: f.write(json.dumps(payload,indent=2)+'\n')
    print(json.dumps({'status_counts':dict(Counter(r['status'] for r in rows)),**payload['stop_condition']},sort_keys=True))


if __name__=='__main__': main()
