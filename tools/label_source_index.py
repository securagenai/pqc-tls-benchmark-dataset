"""Add source-run metadata to new exports without rewriting historical label bytes."""
import argparse,hashlib,json
from pathlib import Path

def index_sources(sources):
    records=[];seen=set()
    for run_id,path in sources:
        if not run_id or run_id in seen:raise ValueError('Run IDs must be nonempty and unique')
        seen.add(run_id);raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
        meta_path=path.parent/'run_meta.json';meta=json.loads(meta_path.read_text()) if meta_path.exists() else {}
        for line,row in enumerate(raw.decode().splitlines(),1):
            label=json.loads(row)
            records.append(dict(run_id=run_id,endpoint_id=label['endpoint_id'],profile=label['profile'],source_run=dict(run_id=run_id,labels_file=path.name,labels_sha256=digest,line=line,commit=meta.get('git_commit',meta.get('commit')),run_meta_sha256=hashlib.sha256(meta_path.read_bytes()).hexdigest() if meta_path.exists() else None)))
    return {'schema_version':'label-source-index.1','records':records}

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',action='append',required=True,help='RUN_ID=LABELS_PATH');p.add_argument('--out',type=Path,required=True);p.add_argument('--export',action='store_true',help='New envelope export with original label objects and source metadata');a=p.parse_args()
    sources=[(x.split('=',1)[0],Path(x.split('=',1)[1])) for x in a.source];data=index_sources(sources)
    if a.export:
        labels=[json.loads(l) for _,p in sources for l in p.read_text().splitlines()]
        data={'schema_version':'label-export.1','records':[dict(label=label,**meta) for label,meta in zip(labels,data['records'])]}
    with a.out.open('x') as f:json.dump(data,f,indent=2);f.write('\n')
if __name__=='__main__':main()
