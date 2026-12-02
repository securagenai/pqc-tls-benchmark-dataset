"""[X] Supplementary scoring with unchanged truth, grading, linkage and aggregation rules."""
import argparse,collections,copy,hashlib,json
from pathlib import Path
from tools.newer_scanner_adapters import normalize,RULES
from tools.parse_scanner_v3 import QUESTIONS
from tools.rescore_s2_b1 import amended_assess
from tools.evaluate_s2_versions import aggregate,report_status
ROOT=Path(__file__).resolve().parents[1]
ACCURACY=('hybrid_supported','pq_pure_supported','tls12_handshake_succeeds','tls13_handshake_succeeds')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def score(run,out):
    if not (run/'COMPLETE').exists():raise RuntimeError('Acquisition incomplete')
    lock=json.loads((ROOT/'eval/newer_versions_freeze.json').read_text())
    for name,sha in lock['files'].items():
        if digest(ROOT/name)!=sha:raise RuntimeError('Frozen input differs: '+name)
    truth=json.loads((ROOT/'eval/ground_truth_s2.json').read_text())['endpoints'];groups=collections.defaultdict(list);records=[];seen=set()
    for p in sorted((run/'raw').glob('*/*/rep*/invocation.json')):
        m=json.loads(p.read_text());key=(m['scanner'],m['endpoint'],m['rep'],m['configuration'])
        if key in seen:raise RuntimeError('Duplicate invocation')
        seen.add(key)
        for name,sha in m['sha256'].items():
            if digest(p.parent/name)!=sha:raise RuntimeError('Raw bytes differ')
        raw=(p.parent/'stdout.txt').read_text();cap=json.loads((p.parent/'connections.json').read_text())
        if cap['pcap_sha256']!=digest(p.parent/'traffic.pcap'):raise RuntimeError('Capture hash differs')
        for rule in RULES:
            n=normalize(m['scanner'],raw,m['status'],m['exit_code'],rule)
            records.append(dict(scanner=m['scanner'],endpoint=m['endpoint'],rep=m['rep'],configuration=m['configuration'],rule=rule,evidence=p.relative_to(ROOT).as_posix(),normalized=n))
            for policy,answers in n['interpretations'].items():
                for q,a in answers.items():
                    r=amended_assess(q,a,truth[m['endpoint']][q],m['scanner'],policy,raw,cap)
                    # Historical SSLyze-library causality cannot be transferred to a new build.
                    if m['scanner']=='sslyze' and r.get('attribution',{}).get('supporting_evidence'):
                        r['attribution']={**r['attribution'],'cause':'unattributed','supporting_evidence':[]}
                    r.update(rep=m['rep'],status=report_status(r),evidence=p.relative_to(ROOT).as_posix())
                    groups[(m['scanner'],m['configuration'],rule,m['endpoint'],policy,q)].append(r)
    if len(seen)!=108:raise RuntimeError('Expected exactly 108 default invocations')
    rows=[]
    for (tool,config,rule,ep,policy,q),obs in sorted(groups.items()):
        obs.sort(key=lambda x:x['rep'])
        if [x['rep'] for x in obs]!=[1,2,3]:raise RuntimeError('Missing repetition')
        rows.append(dict(scanner=tool,configuration=config,rule=rule,endpoint=ep,policy=policy,question=q,truth=truth[ep][q],**aggregate(obs)))
    summary=[]
    for tool in lock['scanners']:
        for rule in RULES:
            for policy in ('strict','lenient'):
                for scope,qs in [('accuracy',ACCURACY),('coverage',tuple(q for q in QUESTIONS if q not in ACCURACY))]:
                    subset=[r for r in rows if r['scanner']==tool and r['rule']==rule and r['policy']==policy and r['question'] in qs]
                    summary.append(dict(scanner=tool,configuration='default',rule=rule,policy=policy,scope=scope,cells=len(subset),counts=dict(collections.Counter(r['status'] for r in subset))))
    baseline=json.loads((ROOT/'eval/scores_B1/scores_v31_B1.json').read_text());index={(r['scanner'],r['endpoint'],r['policy'],r['question']):r for r in baseline['rows']}
    differences=[]
    for r in rows:
        if r['rule']!='primary':continue
        b=index[r['scanner'],r['endpoint'],r['policy'],r['question']]
        delta={k:{'old':b[k],'new':r[k]} for k in ('answer','status') if b[k]!=r[k]}
        if delta:differences.append(dict(scanner=r['scanner'],endpoint=r['endpoint'],policy=r['policy'],question=r['question'],changes=delta))
    out.mkdir(parents=True,exist_ok=False)
    for name,data in [('scores.json',dict(schema_version='supplementary-scoring.1',freeze_sha256=digest(ROOT/'eval/newer_versions_freeze.json'),ground_truth_sha256=digest(ROOT/'eval/ground_truth_s2.json'),rows=rows,runs=records)),('summary.json',summary),('primary_differences.json',dict(baseline_sha256=digest(ROOT/'eval/scores_B1/scores_v31_B1.json'),differences=differences))]:
        (out/name).write_text(json.dumps(data,indent=2)+'\n')
    unstable=[r for r in rows if not r['stable']]
    if unstable:raise RuntimeError(f'{len(unstable)} unstable cells: stop for review')
    print(json.dumps(summary,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();score(a.run.resolve(),a.output.resolve())
