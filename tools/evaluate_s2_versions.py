#!/usr/bin/env python3
"""Apply frozen S2 assessments; aggregate repetitions without majority voting."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.frozen import blob as frozen_blob
from tools.run_scanners_s2 import ROOT,HOSTS,check_freeze,digest
from tools.run_calibration import SCANNERS
from tools.parse_scanner_v3 import normalize,QUESTIONS
from tools.score_scanners_s2 import assess
from tools.parse_scanner_v32 import normalize as normalize_v32
import hashlib
import subprocess

NORMALIZERS={'v3.1':normalize, 'v3.2':normalize_v32}
LOCKS={'v3.1':'eval/s2_frozen_inputs.json', 'v3.2':'eval/s2_frozen_inputs_v32.json'}


def load_lock(version):
    return json.loads((ROOT/LOCKS[version]).read_text())


def validate_lock(lock, historical_prereg=False, root=ROOT):
    checked={}
    for name,entry in lock['files'].items():
        archived=(frozen_blob(entry['commit'], name, root)
                  if 'commit' in entry else None)
        data=(archived if historical_prereg and name=='docs/preregistration_S2.md'
              else (root/name).read_bytes())
        if data is None or hashlib.sha256(data).hexdigest()!=entry['sha256']:
            raise RuntimeError('Frozen input differs: '+name)
        if archived is not None and archived!=data:
            raise RuntimeError('Frozen Git bytes differ: '+name)
        checked[name]={'sha256':entry['sha256'],
                       'source':'historical Git blob' if historical_prereg and name=='docs/preregistration_S2.md' else 'working tree and frozen Git where recorded'}
    return checked


def validate_manifest(path, base):
    count=0
    for line in path.read_text().splitlines():
        sha,name=line.split('  ',1)
        target=(base/name).resolve()
        if not target.is_relative_to(base.resolve()):raise RuntimeError('Unsafe checksum path')
        if digest(target)!=sha:raise RuntimeError('Evidence changed: '+name)
        count+=1
    return count


def preflight(run_dir):
    checked={v:validate_lock(load_lock(v),historical_prereg=(v=='v3.1')) for v in NORMALIZERS}
    checked['acquisition_files']=validate_manifest(ROOT/'docs/runs/s2b_SHA256SUMS',run_dir)
    return checked



def report_status(result):
    if result['score']!='not_scored':return result['score']
    a=result['answer']
    return 'unlinked' if a.get('origin_kind',a.get('kind'))=='explicit' else 'derived'


def aggregate(observations):
    signatures={(r['answer']['value'],r['status']) for r in observations}
    stable=len(signatures)==1
    return {'answer':observations[0]['answer']['value'] if stable else [r['answer']['value'] for r in observations],
            'status':observations[0]['status'] if stable else 'unstable','stable':stable,'repetitions':observations}


def evaluate_version(run_dir, version, lock):
    normalize = NORMALIZERS[version]
    meta=json.loads((run_dir/'run_meta.json').read_text())
    if meta['frozen_inputs']!=load_lock('v3.1'):raise RuntimeError('Frozen inputs differ from acquisition')
    if not (run_dir/'COMPLETE').exists():raise RuntimeError('Acquisition incomplete')
    dest=run_dir/('scores_'+version.replace('.', '')+'.json')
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
    payload={'schema_version':'S2-b-comparison.1','adapter_version':version,'frozen_inputs':lock,'rows':rows,'runs':records,
             'status_presentation':'Frozen not_scored is unlinked for native explicit claims, derived for inherited values; neither is scored.'}
    dest.write_text(json.dumps(payload,indent=2)+'\n')
    print(json.dumps(Counter(r['status'] for r in rows),sort_keys=True))
    return payload




def main():
    run_dir=ROOT/'runs/s2b'
    for version in NORMALIZERS:
        if (run_dir/('scores_'+version.replace('.', '')+'.json')).exists():
            raise FileExistsError('Preserve previous scores')
    checked=preflight(run_dir)
    (run_dir/'scoring_preflight.json').write_text(json.dumps(checked,indent=2)+'\n')
    for version in NORMALIZERS:
        evaluate_version(run_dir,version,load_lock(version))


if __name__=='__main__':main()
