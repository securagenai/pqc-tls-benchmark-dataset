"""Additional symmetric-exit sensitivity; never rewrites primary scores or adapters."""
import argparse
from collections import Counter,defaultdict
import hashlib,json
from pathlib import Path
from tools.evidence import verified_run
from tools.parse_scanner_v3 import normalize as v31,QUESTIONS
from tools.parse_scanner_v32 import normalize as v32
from tools.rescore_s2_b1 import amended_assess
from tools.evaluate_s2_versions import aggregate,report_status


def interpret(tool,raw,status,exit_code,rule):
    if rule=='discard_nonzero':
        return v31(tool,raw,'harness_error' if exit_code!=0 else status)
    if rule=='retain_completed':return v32(tool,raw,status)
    raise ValueError(rule)


def analyze(root):
    try:run=verified_run(root,'s2b-final.tar.gz')
    except FileNotFoundError as error:raise ValueError('Expected 144 authenticated invocations; archive inputs missing') from error
    truth=json.loads((root/'eval/ground_truth_s2.json').read_text())['endpoints']
    grouped=defaultdict(list);inputs={}
    for p in sorted((run/'raw').glob('*/*/rep*/invocation.json')):
        m=json.loads(p.read_text());raw=(p.parent/'stdout.txt').read_text();cap=json.loads((p.parent/'connections.json').read_text())
        for name,expected in m['sha256'].items():
            assert hashlib.sha256((p.parent/name).read_bytes()).hexdigest()==expected
        assert hashlib.sha256((p.parent/'traffic.pcap').read_bytes()).hexdigest()==cap['pcap_sha256']
        inputs[str(p.relative_to(root))]=hashlib.sha256(p.read_bytes()).hexdigest()
        for rule in ('discard_nonzero','retain_completed'):
            n=interpret(m['scanner'],raw,m['status'],m['exit_code'],rule)
            for policy,aa in n['interpretations'].items():
                for q in QUESTIONS:
                    r=amended_assess(q,aa[q],truth[m['endpoint']][q],m['scanner'],policy,raw,cap)
                    r.update(status=report_status(r),rep=m['rep'],evidence=str(p.relative_to(root)))
                    grouped[rule,m['scanner'],m['endpoint'],policy,q].append(r)
    if len(inputs)!=144:raise ValueError('Expected 144 primary invocations')
    rows=[]
    for (rule,tool,ep,policy,q),rr in sorted(grouped.items()):
        rows.append(dict(rule=rule,scanner=tool,endpoint=ep,policy=policy,question=q,**aggregate(rr)))
    summary=[]
    for rule in ('discard_nonzero','retain_completed'):
        for tool in ('sslscan','sslyze','testssl.sh','pqaudit'):
            for policy in ('strict','lenient'):
                counts=Counter(r['status'] for r in rows if (r['rule'],r['scanner'],r['policy'])==(rule,tool,policy))
                summary.append(dict(rule=rule,scanner=tool,policy=policy,counts=dict(counts)))
    return dict(description='Post-result symmetric-exit sensitivity; primary unchanged; descriptive-only TLS 1.2 subtest semantics apply; zero-exit runs retained under each frozen grammar.',inputs=inputs,summary=summary,rows=rows)


def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path.cwd());p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    data=analyze(a.root)
    with a.output.open('x') as f:json.dump(data,f,indent=2);f.write('\n')
    print(json.dumps(data['summary'],indent=2))
if __name__=='__main__':main()
