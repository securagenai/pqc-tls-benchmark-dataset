#!/usr/bin/env python3
"""Offline answer comparison only; never imports truth or scorer."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.parse_scanner_v3 import normalize as v31
from tools.parse_scanner_v32 import normalize as v32


def compare(root=Path('runs/s2b/raw')):
    differences=[];zero_count=0
    for p in sorted(root.glob('*/*/rep*/invocation.json')):
        m=json.loads(p.read_text());raw=(p.parent/'stdout.txt').read_text()
        old=v31(m['scanner'],raw,m['status']);new=v32(m['scanner'],raw,m['status'])
        questions=sorted({q for policy,aa in old['interpretations'].items() for q,a in aa.items() if a!=new['interpretations'][policy][q]})
        if m['exit_code']==0:
            zero_count+=1
            if questions:raise RuntimeError('STOP: exit-zero answers changed: '+str(p)+' '+str(questions))
        if questions:differences.append({'run':str(p.parent),'questions':questions})
    return differences,zero_count

if __name__=='__main__':
    differences,count=compare()
    Path('docs/runs/s2b_v31_v32_answer_changes.json').write_text(json.dumps(differences,indent=2)+'\n')
    print(json.dumps({'exit_zero_identical':count,'changed_runs':len(differences),'scoring_performed':False}))
