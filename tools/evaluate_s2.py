#!/usr/bin/env python3
"""Apply frozen scanner assessments; aggregate repetitions without majority voting."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.run_scanners_s2 import ROOT,HOSTS,check_freeze,digest
from tools.run_calibration import SCANNERS
from tools.parse_scanner_v3 import normalize,QUESTIONS
from tools.score_scanners_s2 import assess


def report_status(result):
    if result['score']!='not_scored':return result['score']
    a=result['answer']
    return 'unlinked' if a.get('origin_kind',a.get('kind'))=='explicit' else 'derived'


def aggregate(observations):
    signatures={(r['answer']['value'],r['status']) for r in observations}
    stable=len(signatures)==1
    return {'answer':observations[0]['answer']['value'] if stable else [r['answer']['value'] for r in observations],
            'status':observations[0]['status'] if stable else 'unstable','stable':stable,'repetitions':observations}


def evaluate(run_dir):
    lock=check_freeze()
    meta=json.loads((run_dir/'run_meta.json').read_text())
    if meta['frozen_inputs']!=lock:raise RuntimeError('Frozen inputs differ from acquisition')
    if not (run_dir/'COMPLETE').exists():raise RuntimeError('Acquisition incomplete')
    dest=run_dir/'scores.json'
    if dest.exists():raise FileExistsError('Keep original scoring output')
    truth=json.loads((ROOT/'eval/ground_truth_s2.json').read_text())['endpoints']
    records=[];grouped=defaultdict(list);seen=set()
    for path in sorted((run_dir/'raw').glob('*/*/rep*/invocation.json')):
        m=json.loads(path.read_text());key=(m['scanner'],m['endpoint'],m['rep'])
        if key in seen:raise RuntimeError('Duplicate invocation')
        seen.add(key)
        for name,sha in m['sha256'].items():
            if digest(path.parent/name)!=sha:raise RuntimeError('Raw integrity failure: '+str(path))
        raw=(path.parent/'stdout.txt').read_text();capture=json.loads((path.parent/'connections.json').read_text())
        if capture['pcap_sha256']!=digest(path.parent/'traffic.pcap'):raise RuntimeError('Capture identity mismatch')
        normalized=normalize(m['scanner'],raw,m['status'])
        evidence=str(path.relative_to(ROOT))
        records.append({'scanner':m['scanner'],'endpoint':m['endpoint'],'rep':m['rep'], 'evidence':evidence,
                        'execution_status':m['status'],'duration':m['elapsed_seconds'],
                        'environment_blocked':m['environment_blocked'],'normalized':normalized})
        for policy,answers in normalized['interpretations'].items():
            for q in QUESTIONS:
                result=assess(q,answers[q],truth[m['endpoint']][q],m['scanner'],policy,raw,capture)
                result.update(rep=m['rep'],status=report_status(result),evidence=evidence)
                grouped[(m['scanner'],m['endpoint'],policy,q)].append(result)
    expected={(tool,ep,rep) for tool in SCANNERS for ep in HOSTS for rep in (1,2,3)}
    if seen!=expected:raise RuntimeError('Expected all 144 invocations')
    rows=[]
    for (tool,ep,policy,q),obs in sorted(grouped.items()):
        obs.sort(key=lambda r:r['rep']);row={'scanner':tool,'endpoint':ep,'policy':policy,'question':q,'truth':truth[ep][q],**aggregate(obs)}
        row['over_attestations']=sum(r['status']=='wrong' and r['answer']['value']=='yes' and row['truth']=='no' for r in obs) if q in ('hybrid_supported','pq_pure_supported') else 0
        row['under_attestations']=sum(r['status']=='wrong' and r['answer']['value']=='no' and row['truth']=='yes' for r in obs) if q in ('hybrid_supported','pq_pure_supported') else 0
        rows.append(row)
    payload={'schema_version':'S2-b.1','frozen_inputs':lock,'rows':rows,'runs':records,
             'status_presentation':'Frozen not_scored is unlinked for native explicit claims, derived for inherited values; neither is scored.'}
    dest.write_text(json.dumps(payload,indent=2)+'\n')
    print(json.dumps(Counter(r['status'] for r in rows),sort_keys=True))
    return payload

if __name__=='__main__':evaluate((ROOT/'runs/s2b/run_meta.json').parent)
