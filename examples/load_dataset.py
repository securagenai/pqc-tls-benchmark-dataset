#!/usr/bin/env python3
"""Standard-library table loader for labels, ground truth and scores.
Run after local evidence fetch: python3 examples/load_dataset.py --root . --out example_tables
The command creates the output directory; it is not an input dependency.
Historical variants keep source_file; nested values and null/booleans use JSON in CSV cells.
This loads existing values; it does not infer labels or recompute scores.
"""
from pathlib import Path
import argparse,csv,json

def labels(path,root):
    for line_no,line in enumerate(path.read_text(encoding='utf-8').splitlines(),1):
        if not line.strip():continue
        r=json.loads(line);o=r.get('observed') or [None]*4
        yield dict(source_file=path.relative_to(root).as_posix(),line=line_no,endpoint=r['endpoint_id'],profile=r['profile'],status=r['status'],outcome=o[0],tls_version=o[1],group=o[2],hrr=o[3],handshakes=r['n_handshakes'],detail=r.get('detail'))

def ground_truth(path,root):
    x=json.loads(path.read_text(encoding='utf-8'))
    for ep,fields in x['endpoints'].items():
        for q,value in fields.items():
            yield dict(source_file=path.relative_to(root).as_posix(),schema_version=x.get('schema_version'),endpoint=ep,question=q,value=value,field_role='metadata' if q=='confirmed_profiles' else 'truth_question')

def scores(path,root):
    x=json.loads(path.read_text(encoding='utf-8'))
    for r in x['rows']:
        yield dict(source_file=path.relative_to(root).as_posix(),schema_version=x.get('schema_version'),adapter_version=x.get('adapter_version'),**r)

def write_table(path,rows):
    rows=list(rows);keys=sorted({k for r in rows for k in r});path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=keys);writer.writeheader()
        for r in rows:
            writer.writerow({k:json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) or v is None or isinstance(v,bool) else v for k,v in r.items()})
    return len(rows)

def load(root,out):
    catalogue=json.loads((root/'eval/evidence_archives.json').read_text())['archives']
    installed=sorted({v['root'] for v in catalogue.values() if v['install']})
    label_files=[];score_files=list((root/'eval').rglob('scores*.json'))
    for name in installed:
        run=root/'runs'/name
        label_files.extend(run.glob('labels*.jsonl'))
        score_files.extend(run.glob('scores*.json'))
    sensitivity=root/'eval/analyses/exit_sensitivity.json'
    if sensitivity.exists():score_files.append(sensitivity)
    counts={}
    counts['labels']=write_table(out/'labels.csv',(r for p in sorted(label_files) for r in labels(p,root)))
    counts['truth']=write_table(out/'ground_truth.csv',(r for p in sorted((root/'eval').glob('ground_truth*.json')) for r in ground_truth(p,root)))
    counts['scores']=write_table(out/'scores.csv',(r for p in sorted(set(score_files)) for r in scores(p,root)))
    summary={'self_audit_example':True,'rows':counts,'label_files':len(label_files),'score_files':len(set(score_files)),'missing_installed_runs':[name for name in installed if not (root/'runs'/name).is_dir()],'scope':'Installed run top-level files plus eval truth, scores and symmetric-rule sensitivity; historical archives remain separate. No implicit pooling.'}
    (out/'loader_summary.json').write_text(json.dumps(summary,indent=2)+'\n');return summary

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,default=Path('.'));ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();print(json.dumps(load(a.root.resolve(),a.out),indent=2))
