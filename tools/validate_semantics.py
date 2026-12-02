"""Offline semantic-v1 validation; acceptance is not evidence of label validity."""
import argparse,collections,json,re,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SCHEMAS={p.name:json.loads(p.read_text()) for p in (ROOT/'schemas/semantic-v1').glob('*.json')}
TYPES={'object':dict,'array':list,'string':str,'integer':int,'number':(float,int),'boolean':bool,'null':type(None)}
def validate(v,s,path='$'):
    def check(ok,why):
        if not ok:raise ValueError(path+': '+why)
    if s is True:return
    if s is False:check(False,'forbidden')
    if '$ref' in s:validate(v,SCHEMAS[s['$ref']],path)
    if 'type' in s:
        ts=s['type'] if isinstance(s['type'],list) else [s['type']]
        check(any(isinstance(v,TYPES[t]) and not(t in ('integer','number') and isinstance(v,bool)) for t in ts),'type')
    if 'enum' in s:check(any(type(v)==type(x) and v==x for x in s['enum']),'enum')
    if 'const' in s:check(type(v)==type(s['const']) and v==s['const'],'const')
    for key in ('anyOf','oneOf'):
        if key in s:
            hits=0
            for sub in s[key]:
                try:validate(v,sub,path);hits+=1
                except ValueError:pass
            check(hits>0 if key=='anyOf' else hits==1,key)
    for sub in s.get('allOf',[]):validate(v,sub,path)
    if 'if' in s:
        try:validate(v,s['if'],path);matched=True
        except ValueError:matched=False
        validate(v,s.get('then' if matched else 'else',{}),path)
    if isinstance(v,dict):
        check(all(k in v for k in s.get('required',[])),'required')
        for k,x in v.items():validate(x,s.get('properties',{}).get(k,s.get('additionalProperties',{})),path+'.'+k)
    elif isinstance(v,list):
        check(len(v)>=s.get('minItems',0) and len(v)<=s.get('maxItems',len(v)),'length')
        prefix=s.get('prefixItems',[])
        for i,x in enumerate(v):validate(x,prefix[i] if i<len(prefix) else s.get('items',{}),path+f'[{i}]')
    elif isinstance(v,str) and 'pattern' in s:check(re.search(s['pattern'],v) is not None,'pattern')
    elif type(v) in (int,float):check(s.get('minimum',v)<=v<=s.get('maximum',v),'range')

def kind(name):
    p=Path(name)
    if p.name=='s2b_D5_exit_sensitivity.json':return 'd5'
    if p.name.startswith('scores') and p.suffix=='.json':return 'scores'
    if p.name.startswith('ground_truth') and p.suffix=='.json':return 'ground_truth'
    if p.name.startswith('labels') and p.suffix in ('.json','.jsonl'):return 'label'
    if p.name.startswith('handshakes') and p.suffix=='.jsonl':return 'handshake'
    if p.parent.name=='release_check' and p.name=='records.json':return 'handshake'

def records(raw,name):
    value=[json.loads(x) for x in raw.splitlines() if x.strip()] if name.endswith('.jsonl') else json.loads(raw)
    return value if isinstance(value,list) else [value]

def instances(root):
    # Archives are streamed separately: historical overlapping snapshots are never merged.
    for top in ('eval','frozen','tests/fixtures','docs/runs'):
        for p in sorted((root/top).rglob('*')):
            k=kind(p.name if p.parent.name!='release_check' else str(p))
            if p.is_file() and k:
                for i,v in enumerate(records(p.read_bytes(),p.name)):yield p.relative_to(root).as_posix()+f':{i+1}',k,v
    catalogue=json.loads((root/'eval/evidence_archives.json').read_text())['archives']
    for archive,entry in catalogue.items():
        p=root/'runs'/archive
        if p.exists():
            with tarfile.open(p) as tf:
                for m in tf:
                    k=kind(m.name)
                    if m.isfile() and k:
                        for i,v in enumerate(records(tf.extractfile(m).read(),m.name)):yield archive+'!'+m.name+f':{i+1}',k,v
        elif entry['install']:
            for p in sorted((root/'runs'/entry['root']).rglob('*')):
                k=kind(p.name)
                if p.is_file() and k:
                    for i,v in enumerate(records(p.read_bytes(),p.name)):yield p.relative_to(root).as_posix()+f':{i+1}',k,v

def audit(root):
    counts=collections.Counter();failures=[]
    for name,k,v in instances(root):
        counts[k]+=1
        try:validate(v,SCHEMAS[k+'.schema.json'],name)
        except ValueError as e:failures.append(str(e))
    catalogue=json.loads((root/'eval/evidence_archives.json').read_text())['archives']
    unavailable=[n for n in catalogue if not (root/'runs'/n).exists()]
    return {'schema':'semantic-v1','self_audit':True,'counts':dict(counts),'failures':failures,'archives_not_streamed':unavailable,'qualification':'Shape and permitted values only; not label validity. Extracted installed snapshots are checked when archives are absent.'}
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=ROOT);ap.add_argument('--output',type=Path);a=ap.parse_args();r=audit(a.root)
    if a.output:a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(r,indent=2));raise SystemExit(bool(r['failures']))
