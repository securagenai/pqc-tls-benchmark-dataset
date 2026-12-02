#!/usr/bin/env python3
"""Render the archived scanner comparison without changing answers or assessments."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.scanner_adapters.common import clean
from tools.rederive_s2_attribution import assert_only_attribution_changed

ROOT=Path(__file__).resolve().parents[1]
RUN=(ROOT/'runs/s2b/run_meta.json').parent
TOOLS={'sslscan':('2.2.3',3),'sslyze':('6.1.0',2),'testssl.sh':('3.2.5',1),'pqaudit':('0.2.0',2)}
STATES=('correct','wrong','abstained','derived','unlinked','unstable')
QUESTIONS=('hybrid_supported','pq_pure_supported','browser_like_outcome','classical_forced_by_hrr','retry_behaviour','tls12_handshake_succeeds','tls13_handshake_succeeds')


def load(path):return json.loads(path.read_text())

def cell(value):return str(value).replace('|','\\|').replace('\n',' ')

def table(out,headers,rows):
    out.extend(['','| '+' | '.join(headers)+' |','|'+'|'.join('---' for _ in headers)+'|'])
    out.extend('| '+' | '.join(cell(x) for x in row)+' |' for row in rows)
    out.append('')

def evidence(tool,ep,rep=1,name='stdout.txt'):
    return (RUN.relative_to(ROOT)/'raw'/f'{tool}@{TOOLS[tool][0]}'/ep/f'rep{rep}'/name).as_posix()

def link(path,label=None):return f'[{label or path}](../../{path})'

def quotes(tool,ep,pattern):
    text=clean((ROOT/evidence(tool,ep)).read_text())
    return [line.strip() for line in text.splitlines() if pattern in line]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=ROOT/'docs/analyses/adapter_comparison.md')
    args=parser.parse_args()
    data={v:load(RUN/f'scores_v{v}_attribution_fixed.json') for v in ('31','32')}
    for v,p in data.items():assert_only_attribution_changed(load(RUN/f'scores_v{v}.json'),p)
    truth=load(ROOT/'eval/ground_truth_s2.json')['endpoints']
    meta=load(RUN/'run_meta.json');offers=load(RUN/'offers.json')
    index={(v,r['scanner'],r['endpoint'],r['policy'],r['question']):r for v,p in data.items() for r in p['rows']}
    inv={(m['scanner'],m['endpoint'],m['rep']):m for path in (RUN/'raw').glob('*/*/rep*/invocation.json') for m in [load(path)]}
    assert len(index)==1344 and len(inv)==144
    def answer(v,t,ep,policy,q):
        r=index[v,t,ep,policy,q];return f"{r['answer']} / {r['status']}"
    out=['# Historical adapter comparison', '', '[X] This view renders the archived v3.1 and v3.2 answers and attribution-corrected scores. It does not apply later scoring amendments. Each tool/policy has 84 endpoint/question cells and three repetition assessments per cell. Derived and unlinked observations are unscored; this is not an accuracy ranking across different coverage.', '', '[X] Raw quotations below have terminal colour codes removed. Evidence links refer to retained archive members. The defined P1 offer must be linked under the frozen same-connection rule; lack of a linked claim does not establish inability to report negotiated groups.']
    stacks={'sslscan':'static OpenSSL 3.5.9 (upstream default at pin date; lab servers use 3.5.7/3.5.5)', 'sslyze':'nassl 5.4.0, bundled OpenSSL 1.1.1w / 1.0.2e','testssl.sh':'bundled OpenSSL 1.0.2-bad + raw TLS; automatic /usr/bin/openssl fallback observed on TLS1.3-only targets','pqaudit':'rustls 0.23.37 / aws-lc-rs 1.16.1, static; embedded roots'}
    table(out,['Scanner','Tier','Image ID','Crypto stack'],[(f'{t} {ver}',tier,inv[t,'KX-01',1]['image_id'],stacks[t]) for t,(ver,tier) in TOOLS.items()])
    out+=['', '## Aggregate results side by side', '[X] Each side has 84 endpoint/question cells per tool/policy (12×7); each cell has three repetition assessments, so repetition counts are exactly 3× these cell counts. Counts are ordered **correct / wrong / abstained / derived / unlinked / unstable**. Correct+wrong is the answered denominator; abstentions remain explicit, derived/unlinked are unscored. This is not an accuracy ranking across different coverage.', '']
    table(out,['Scanner','Tier','Policy','v3.1 counts (84)','v3.2 counts (84)','v3.1 answered','v3.2 answered'],[(t,TOOLS[t][1],policy,*[' / '.join(str(collections.Counter(r['status'] for r in data[v]['rows'] if r['scanner']==t and r['policy']==policy)[s]) for s in STATES) for v in ('31','32')],*[sum(r['status'] in ('correct','wrong') for r in data[v]['rows'] if r['scanner']==t and r['policy']==policy) for v in ('31','32')]) for t in TOOLS for policy in ('strict','lenient')])
    out+=['', '## Hybrid and pure over-/under-attestation', '[X] Counts below are repetitions, separately by question. Each tool/version/policy/question has 36 attempts. A wrong yes against no is over-attestation; a wrong no against yes is under-attestation. Unknown/abstained/derived/unlinked are not counted as negatives. There are nine hybrid-positive endpoints and one pure-positive endpoint (KX-05).', '']
    table(out,['Scanner','Tier','Policy','Question','v3.1 over / under','v3.2 over / under'],[(t,TOOLS[t][1],policy,q,*[f"{sum(r['over_attestations'] for r in data[v]['rows'] if r['scanner']==t and r['policy']==policy and r['question']==q)} / {sum(r['under_attestations'] for r in data[v]['rows'] if r['scanner']==t and r['policy']==policy and r['question']==q)}" for v in ('31','32')]) for t in TOOLS for policy in ('strict','lenient') for q in QUESTIONS[:2]])
    out+=['', '## KX-05: exact scanner statements', '']
    quote_rows=[]
    for t,pattern in [('sslscan','MLKEM768'),('sslyze','Supported curves:'),('testssl.sh','KEMs offered'),('pqaudit','"error":')]:
        qs=quotes(t,'KX-05',pattern)
        quote_rows.append((t,TOOLS[t][1],'<br>'.join('`'+q+'`' for q in qs),link(evidence(t,'KX-05'))))
    table(out,['Scanner','Tier','Exact output line','Evidence (rep1; rep2/3 alongside)'],quote_rows)
    table(out,['Scanner','Tier','Question','v3.1 strict','v3.1 lenient','v3.2 strict','v3.2 lenient'],[(t,TOOLS[t][1],q,*[answer(v,t,'KX-05',p,q) for v in ('31','32') for p in ('strict','lenient')]) for t in TOOLS for q in QUESTIONS[:2]])
    out+=['', '## KX-03 and RT-02: capability versus the P1 negotiation', '']
    p1={r['endpoint_id']:r for line in (ROOT/'runs/m8b-2/labels.jsonl').read_text().splitlines() for r in [json.loads(line)] if r['profile']=='P1'}
    table(out,['Endpoint','P1 confirmed tuple','Measured browser / classical HRR'],[(ep,p1[ep]['observed'],f"{truth[ep]['browser_like_outcome']} / {truth[ep]['classical_forced_by_hrr']}") for ep in ('KX-03','RT-02')])
    table(out,['Scanner','Tier','Endpoint','Hybrid statement (short quote)','v3.1 strict / lenient','v3.2 strict / lenient','Evidence'],[(t,TOOLS[t][1],ep,'`'+quotes(t,ep,{'sslscan':'X25519MLKEM768','sslyze':'Supported curves:','testssl.sh':'KEMs offered','pqaudit':'"error":'}[t])[0]+'`',answer('31',t,ep,'strict','hybrid_supported')+' ; '+answer('31',t,ep,'lenient','hybrid_supported'),answer('32',t,ep,'strict','hybrid_supported')+' ; '+answer('32',t,ep,'lenient','hybrid_supported'),link(evidence(t,ep))) for ep in ('KX-03','RT-02') for t in TOOLS])
    out+=['', '## Every disagreement and corrected attribution', '']
    table(out,['Adapter','Scanner / tier','Endpoint','Question','Reps','Cause','Scored by','Raw evidence'],[(f'v{v[0]}.{v[1]}','SSLyze 6.1.0 / 2',r['endpoint'],r['question'],'1,2,3',r['repetitions'][0]['attribution']['cause'],r['repetitions'][0]['attribution']['scored_by'],'; '.join(link(evidence('sslyze',r['endpoint'],rep),f'rep{rep}') for rep in (1,2,3))) for v,p in data.items() for r in p['rows'] if r['status']=='wrong'])
    out+=['', '## Scanner-behaviour findings', '## Offers and same-connection eligibility (descriptive, unscored)', '']
    table(out,['Scanner','Tier','Connections','Parse errors','P1-conformant','Offer variants'],[(t,TOOLS[t][1],x['connections'],x['parse_errors'],x['p1_conformant_connections'],len(x['variants'])) for t,x in offers.items()])
    out+=['', '## Durations, exits and instability', '']
    table(out,['Scanner','Tier','Endpoint','Seconds rep1 / rep2 / rep3','Exit rep1 / rep2 / rep3','Timeouts','Invocation evidence'],[(t,TOOLS[t][1],ep,' / '.join(f"{inv[t,ep,r]['elapsed_seconds']:.6f}" for r in (1,2,3)),' / '.join(str(inv[t,ep,r]['exit_code']) for r in (1,2,3)),sum(inv[t,ep,r]['status']=='harness_timeout' for r in (1,2,3)),link(evidence(t,ep,1,'invocation.json'),'rep1 (commands, image)')) for t in TOOLS for ep in sorted(truth)])
    out+=['', '## Full per-cell results', '']
    table(out,['Scanner','Tier','Endpoint','Question','Truth','v3.1 strict','v3.1 lenient','v3.2 strict','v3.2 lenient'],[(t,TOOLS[t][1],ep,q,truth[ep][q],*[answer(v,t,ep,policy,q) for v in ('31','32') for policy in ('strict','lenient')]) for t in TOOLS for ep in sorted(truth) for q in QUESTIONS])
    out+=['', '## Complete offer variants', '']
    table(out,['Scanner','Tier','Count','Groups in order','Shares in order','Versions','Legacy version','Differs from P1'],[(t,TOOLS[t][1],v['count'],v['groups'],v['shares'],v['versions'],v['legacy_version'],v['differs_from_P1']) for t,x in offers.items() for v in x['variants']])
    out+=['', '## Limits and conclusions within this lab', '## Integrity, preserved evidence and commands', '']
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text('\n'.join(out)+'\n')
    print('Report cells:',len(index),'invocations:',len(inv))


if __name__=='__main__':main()
