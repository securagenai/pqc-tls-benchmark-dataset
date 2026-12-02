#!/usr/bin/env python3
import argparse
from collections import defaultdict, Counter
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.parse_scanner import normalize
from tools.run_scanners import check_freeze

QUESTIONS = ('hybrid_supported','retry_behaviour','tls13_supported','tls12_supported')
ROOT = Path(__file__).resolve().parents[1]


def grade(answer, truth):
    if truth == 'unknown': return 'excluded'
    if answer['status'] == 'abstained' or answer['value']=='unknown': return 'abstained'
    return 'correct' if answer['value']==truth else 'wrong'


def aggregate(answers, truth):
    grades=[grade(a,truth) for a in answers]
    stable=len({(a['value'],a['status']) for a in answers})==1
    return {'answer':answers[0]['value'] if stable else [a['value'] for a in answers],
            'status':grades[0] if stable else 'unstable', 'repetition_scores':grades}


def attribution(answer, raw, result):
    if result!='wrong':
        if answer.get('kind')=='execution_failure':return 'environment' if 'certificate' in raw.lower() else 'unattributed'
        return None
    if answer.get('kind')=='inventory_omission':return 'interpretation'
    return 'unattributed'


def assessment_v2(question, answer, truth, tool, policy, raw):
    direct = (answer.get('kind') == 'explicit' and answer['status'] == 'claimed'
              and answer['value'] != 'unknown' and bool(answer.get('evidence')))
    derived = question == 'retry_behaviour' and not direct
    result = 'derived' if derived else grade(answer, truth)
    omission = answer.get('kind') == 'inventory_omission'
    cause = 'unattributed'
    evidence = []
    if answer.get('kind') == 'execution_failure' and 'certificate' in raw.lower():
        cause = 'environment'
    elif tool == 'sslyze' and question in ('hybrid_supported', 'pq_pure_supported') and omission:
        cause = 'scanner'
        evidence = ['scanners/sslyze@6.1.0/build/bundled-openssl-by-extension.txt',
                    'scanners/sslyze@6.1.0/build/runtime.txt']
    scored_by = None if derived else (
        ('strict omission policy' if policy == 'strict' else 'lenient policy')
        if omission else 'explicit claim' if direct else None)
    return {'score': result, 'evidence_basis': 'derived' if derived else answer.get('kind'),
            'attribution': {'cause': cause, 'scored_by': scored_by,
                            'supporting_evidence': evidence}}


def aggregate_v2(observations):
    stable = len({(x['answer']['value'], x['answer']['status'], x['score'])
                  for x in observations}) == 1
    scores = [x['score'] for x in observations]
    return {'answer': observations[0]['answer']['value'] if stable else
                     [x['answer']['value'] for x in observations],
            'status': 'derived' if set(scores) == {'derived'} else scores[0] if stable else 'unstable',
            'answers_stable': stable, 'repetition_scores': scores}


def rescore_calibration(out, version='v1'):
    destination=out/('calibration_rescore_v2' if version == 'v2' else 'calibration_rescore')
    destination.mkdir(exist_ok=False)
    for path in sorted((ROOT/'scanners').glob('*/calibration*/invocation.json')):
        tool=path.parent.parent.name.split('@')[0]
        meta=json.loads(path.read_text());raw=(path.parent/'stdout.txt').read_text()
        status=meta.get('status','completed' if meta.get('exit_code')==0 else 'scanner_nonzero')
        result=normalize(tool,raw,status)
        result['source']=path.relative_to(ROOT).as_posix()
        result['source_sha256']=hashlib.sha256((path.parent/'stdout.txt').read_bytes()).hexdigest()
        if version == 'v2':
            result['assessments'] = {
                policy: {q: assessment_v2(q, answers[q], 'unknown', tool, policy, raw)
                         for q in QUESTIONS}
                for policy, answers in result['interpretations'].items()}
            result['calibration_unscored'] = True
        name=path.parent.parent.name+'-'+path.parent.name+'.json' 
        (destination/name).write_text(json.dumps(result,indent=2)+'\n')


def score(run_dir, version='v1'):
    if version not in ('v1', 'v2'): raise ValueError('Unknown scoring version')
    target = run_dir/('scores_v2.json' if version == 'v2' else 'scores.json')
    if target.exists(): raise FileExistsError('Keep previous scoring output')
    check_freeze()
    truth_path=ROOT/'eval/ground_truth_batch1.json'
    meta=json.loads((run_dir/'run_meta.json').read_text())
    if hashlib.sha256(truth_path.read_bytes()).hexdigest()!=meta['ground_truth_sha256']:
        raise RuntimeError('Ground truth changed')
    if not (run_dir/'COMPLETE').exists(): raise RuntimeError('Acquisition incomplete')
    truth=json.loads(truth_path.read_text())['endpoints']
    results=[];grouped=defaultdict(list)
    for path in sorted((run_dir/'raw').glob('*/*/rep*/invocation.json')):
        inv=json.loads(path.read_text());raw=(path.parent/'stdout.txt').read_text()
        for filename,digest in inv['sha256'].items():
            if hashlib.sha256((path.parent/filename).read_bytes()).hexdigest()!=digest:
                raise RuntimeError('Raw evidence changed')
        normalized=normalize(inv['scanner'],raw,inv['status'])
        record={'scanner':inv['scanner'],'endpoint':inv['endpoint'],'rep':inv['rep'],
                'evidence':path.relative_to(ROOT).as_posix(),'execution_status':inv['status'],
                'duration':inv['elapsed_seconds'],'normalized':normalized}
        results.append(record)
        for policy,answers in normalized['interpretations'].items():
            for question in QUESTIONS:
                answer=answers[question];expected=truth[inv['endpoint']][question]
                g=grade(answer,expected);attr=attribution(answer,raw,g)
                if g=='wrong' and answer.get('kind')=='conditional' and answers['hybrid_supported'].get('kind')=='inventory_omission':attr='interpretation'
                observation = {'rep':inv['rep'],'answer':answer,'score':g,'attribution':attr,'evidence':record['evidence']}
                if version == 'v2':
                    observation.update(assessment_v2(question, answer, expected, inv['scanner'], policy, raw))
                grouped[(inv['scanner'],inv['endpoint'],policy,question)].append(observation)
    if len(results)!=72: raise RuntimeError('Expected exactly 72 invocations')
    rows=[]
    for (tool,endpoint,policy,question),observations in sorted(grouped.items()):
        observations.sort(key=lambda x:x['rep'])
        if [x['rep'] for x in observations]!=[1,2,3]:raise RuntimeError('Incomplete repetitions')
        expected=truth[endpoint][question]
        row={'scanner':tool,'endpoint':endpoint,'policy':policy,'question':question,'truth':expected,
             **aggregate([x['answer'] for x in observations],expected),'repetitions':observations}
        if version == 'v2': row.update(aggregate_v2(observations))
        row['over_attestations']=sum(x['answer']['value']=='yes' and expected=='no' for x in observations) if question=='hybrid_supported' else 0
        row['under_attestations']=sum(x['answer']['value']=='no' and expected=='yes' for x in observations) if question=='hybrid_supported' else 0
        rows.append(row)
    payload={'schema_version':'S1-c.1','rows':rows,'runs':results}
    if version == 'v2':
        payload['schema_version'] = 'S1-c.2'
        payload['source_scores_sha256'] = hashlib.sha256((run_dir/'scores.json').read_bytes()).hexdigest()
        payload['scorer_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        payload['preregistration_sha256'] = hashlib.sha256((ROOT/'docs/preregistration_S1.md').read_bytes()).hexdigest()
    target.write_text(json.dumps(payload,indent=2)+'\n')
    rescore_calibration(run_dir, version)
    print(json.dumps(Counter(row['status'] for row in rows),sort_keys=True))
    return payload

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--run-dir',type=Path,default=ROOT/'runs/s1c')
    parser.add_argument('--scoring-version', choices=('v1', 'v2'), default='v1')
    args = parser.parse_args()
    score(args.run_dir.resolve(), args.scoring_version)
