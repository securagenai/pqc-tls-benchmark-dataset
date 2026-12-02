#!/usr/bin/env python3
"""Validate the published JSON Schema subset without package/network dependencies."""
import json
from pathlib import Path
import re
import sys
ROOT=Path(__file__).resolve().parents[1]
TYPES={'object':dict,'array':list,'string':str,'boolean':bool,'integer':int,'number':(float,int),'null':type(None)}


def validate(value,schema,path='$'):
    def check(ok,msg):
        if not ok:raise ValueError(path+': '+msg)
    if 'type' in schema:
        types=schema['type'] if isinstance(schema['type'],list) else [schema['type']]
        check(any(isinstance(value,TYPES[t]) and not (t in ('integer','number') and isinstance(value,bool)) for t in types),'type')
    if 'enum' in schema:check(value in schema['enum'],'enum')
    if 'anyOf' in schema:
        successes=0
        for s in schema['anyOf']:
            try:validate(value,s,path);successes+=1
            except ValueError:pass
        check(successes>0,'anyOf')
    if isinstance(value,dict):
        check(all(k in value for k in schema.get('required',[])),'required')
        for k,v in value.items():
            child=schema.get('properties',{}).get(k,schema.get('additionalProperties',{}))
            check(child is not False,'additionalProperties')
            if isinstance(child,dict):validate(v,child,path+'.'+k)
    if isinstance(value,list):
        check(len(value)>=schema.get('minItems',0),'minItems');check(len(value)<=schema.get('maxItems',len(value)),'maxItems')
        for i,v in enumerate(value):validate(v,schema.get('items',{}),path+f'[{i}]')
    if isinstance(value,str) and 'pattern' in schema:check(re.search(schema['pattern'],value) is not None,'pattern')
    if isinstance(value,(int,float)) and not isinstance(value,bool):check(value>=schema.get('minimum',value),'minimum')


def instances(root=ROOT):
    for top in ('eval','frozen','tests/fixtures'):
        for p in sorted((root/top).rglob('*')):
            if not p.is_file():continue
            kind=None
            if p.name.startswith('ground_truth') and p.suffix=='.json':kind='ground_truth'
            elif p.name.startswith('scores') and p.suffix=='.json':kind='scores'
            elif p.name.startswith('labels') and p.suffix in ('.json','.jsonl'):kind='label'
            elif p.name.startswith('handshakes') and p.suffix=='.jsonl':kind='handshake'
            elif p.parent.name=='release_check' and p.name=='records.json':kind='handshake'
            if not kind:continue
            items=[json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.suffix=='.jsonl' else json.loads(p.read_text())
            if isinstance(items,dict):items=[items]
            for obj in items:yield p,kind,obj


def main():
    schemas={p.name.split('.')[0]:json.loads(p.read_text()) for p in (ROOT/'schemas').glob('*.schema.json')}
    count=0
    for p,kind,obj in instances():validate(obj,schemas[kind],str(p.relative_to(ROOT)));count+=1
    print('PASS schemas:',count,'committed record instances')

if __name__=='__main__':main()
