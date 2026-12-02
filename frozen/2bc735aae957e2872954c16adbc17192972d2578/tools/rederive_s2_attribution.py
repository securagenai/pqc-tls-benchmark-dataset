#!/usr/bin/env python3
"""Re-derive attribution only; preserve every other byte of canonical score data."""
import copy
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.score_scanners_s2 import assess
from tools.evaluate_s2_versions import ROOT, report_status, validate_manifest


def without_attribution(value):
    if isinstance(value,dict):
        return {k:without_attribution(v) for k,v in value.items() if k!='attribution'}
    if isinstance(value,list):return [without_attribution(v) for v in value]
    return value


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


def assert_only_attribution_changed(before,after):
    a=canonical(without_attribution(before));b=canonical(without_attribution(after))
    if a!=b:raise RuntimeError('STOP: a non-attribution field changed')
    return hashlib.sha256(a).hexdigest()


def rederive(payload,root=ROOT):
    updated=copy.deepcopy(payload);changes=[]
    for row in updated['rows']:
        for obs in row['repetitions']:
            parent=(root/obs['evidence']).parent
            raw=(parent/'stdout.txt').read_text()
            capture=json.loads((parent/'connections.json').read_text())
            result=assess(row['question'],obs['answer'],row['truth'],row['scanner'],row['policy'],raw,capture)
            result.update(rep=obs['rep'],status=report_status(result),evidence=obs['evidence'])
            assert_only_attribution_changed(obs,result)
            if result.get('attribution')!=obs.get('attribution'):
                changes.append({'scanner':row['scanner'],'endpoint':row['endpoint'],'policy':row['policy'],
                                'question':row['question'],'rep':obs['rep'],'before':obs.get('attribution'),
                                'after':result.get('attribution'),'status_unchanged':obs['status']})
            if 'attribution' in result:obs['attribution']=result['attribution']
    fingerprint=assert_only_attribution_changed(payload,updated)
    return updated,{'non_attribution_sha256_before':fingerprint,'non_attribution_sha256_after':fingerprint,
                    'all_non_attribution_bytes_identical':True,'changed_attributions':changes}


def main():
    run=ROOT/'runs/s2b'
    validate_manifest(ROOT/'docs/runs/s2b_scoring_SHA256SUMS',run)
    outputs=[];validation={}
    for version in ('31','32'):
        source=run/f'scores_v{version}.json'
        target=run/f'scores_v{version}_attribution_fixed.json'
        if target.exists():raise FileExistsError('Preserve existing derived output')
        updated,check=rederive(json.loads(source.read_text()))
        check['source_sha256']=hashlib.sha256(source.read_bytes()).hexdigest()
        data=json.dumps(updated,indent=2)+'\n'
        check['derived_sha256']=hashlib.sha256(data.encode()).hexdigest()
        outputs.append((target,data));validation[version]=check
    for target,data in outputs:target.write_text(data)
    (run/'attribution_validation.json').write_text(json.dumps(validation,indent=2)+'\n')
    print(json.dumps({v:len(c['changed_attributions']) for v,c in validation.items()}))


if __name__=='__main__':main()
