"""Generate deterministic public count tables and package metadata from retained inputs."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

QUESTIONS=('hybrid_supported','pq_pure_supported','tls12_handshake_succeeds','tls13_handshake_succeeds')

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def encoded(data):
    return json.dumps(data,indent=2,sort_keys=True)+'\n'

def enum_catalogue(source):
    """Preserve every observed and reserved enum record with input hashes."""
    raw=source.read_bytes();data=json.loads(raw)
    return dict(format_version=1,source_sha256=hashlib.sha256(raw).hexdigest(),
                ledger_sha256=data['source_sha256'],
                count_scope='Historical copies are included; counts are not unique trials.',
                observed=data['observed'],unused=data['unused'])

def counts(primary,sensitivity,primary_path,sensitivity_path):
    tools=('sslscan','sslyze','testssl.sh','pqaudit');result=[]
    for tool in tools:
        for policy in ('strict','lenient'):
            rules={}
            for rule,source,path in [('primary',primary,primary_path),('discard_nonzero',sensitivity,sensitivity_path),('retain_completed',sensitivity,sensitivity_path)]:
                indices=[i for i,r in enumerate(source['rows']) if r['scanner']==tool and r['policy']==policy and r['question'] in QUESTIONS and (rule=='primary' or r['rule']==rule)]
                cells=[(source['rows'][i]['endpoint'],source['rows'][i]['question']) for i in indices]
                if len(indices)!=48 or len(set(cells))!=48:raise ValueError('Expected 48 distinct accuracy cells')
                rules[rule]=dict(counts=dict(Counter(source['rows'][i]['status'] for i in indices)),source=path,row_indices=indices)
            result.append(dict(scanner=tool,policy=policy,rules=rules))
    return dict(schema_version='four-question-counts.1',questions=list(QUESTIONS),rows=result)

def newer(root):
    folder=root/'eval/newer_versions_20261118';rows=[];inputs={}
    for rule in ('primary','discard_nonzero','retain_completed'):
        p=folder/f'scores_{rule}.json';payload=json.loads(p.read_text());inputs[p.relative_to(root).as_posix()]=digest(p)
        if len(payload['rows'])!=504:raise ValueError('Expected 504 supplementary cells per rule')
        for tool in ('sslscan','sslyze','testssl.sh'):
            for policy in ('strict','lenient'):
                indices=[i for i,r in enumerate(payload['rows']) if r['scanner']==tool and r['policy']==policy and r['question'] in QUESTIONS]
                if len(indices)!=48:raise ValueError('Missing supplementary cells')
                rows.append(dict(scanner=tool,policy=policy,rule=rule,counts=dict(Counter(payload['rows'][i]['status'] for i in indices)),source=p.relative_to(root).as_posix(),row_indices=indices))
    return dict(schema_version='supplementary-counts.1',questions=list(QUESTIONS),inputs=inputs,rows=rows)

def endpoint_pairs(root):
    import itertools
    from tools import design_batch2
    previous=design_batch2.ROOT
    try:
        design_batch2.ROOT=root
        endpoints=design_batch2.combined()['endpoints']
        return [dict(a=a['id'],b=b['id'],differing_factors=design_batch2.differences(a,b),effective_server_preference={'a':a['server_preference']['ssl_prefer_server_ciphers'],'b':b['server_preference']['ssl_prefer_server_ciphers']}) for a,b in itertools.combinations(endpoints,2)]
    finally:design_batch2.ROOT=previous

def package(root):
    # Inventory the files below the supplied root.
    paths=sorted(p for p in root.rglob('*') if p.is_file() and p.parts[len(root.parts)] not in ('runs','.git') and '__pycache__' not in p.parts and p.relative_to(root).as_posix() not in ('release/package.json','PUBLIC_SHA256SUMS'))
    catalogue=root/'eval/evidence_archives.json'
    # Content inventory counts every selected copy; the sealed path mapping lives
    # in PUBLIC_SHA256SUMS, avoiding duplicate historical-location prose here.
    content={}
    for p in paths:
        sha=digest(p)
        item=content.setdefault(sha,dict(size=p.stat().st_size,copies=0))
        item['copies']+=1
    catalogues={'eval/evidence_archives.json':digest(catalogue)}
    supplementary=root/'eval/supplementary_archives.json'
    if supplementary.exists():catalogues['eval/supplementary_archives.json']=digest(supplementary)
    return dict(format_version=2,package='TLS key-exchange benchmark',supplementary_scanner_versions={k:v['version'] for k,v in json.loads((root/'eval/newer_versions_freeze.json').read_text())['scanners'].items()},archive_catalogues=catalogues,path_inventory='PUBLIC_SHA256SUMS',selected_files=len(paths),content=content)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kind',choices=('four-question-counts','newer-versions','endpoint-pairs','package','enum-catalogue'),required=True);p.add_argument('--root',type=Path,default=Path.cwd());p.add_argument('--input',type=Path);p.add_argument('--primary',default='eval/scores_B1/scores_v31_B1.json');p.add_argument('--sensitivity',default='eval/analyses/exit_sensitivity.json');p.add_argument('--output',type=Path,required=True);a=p.parse_args();root=a.root.resolve()
    if a.kind=='enum-catalogue' and a.input is None:p.error('--input is required for enum-catalogue')
    if a.kind=='four-question-counts':
        data=counts(json.loads((root/a.primary).read_text()),json.loads((root/a.sensitivity).read_text()),a.primary,a.sensitivity)
        data['inputs']={name:dict(path=path,sha256=digest(root/path)) for name,path in [('primary',a.primary),('symmetric',a.sensitivity)]}
    elif a.kind=='endpoint-pairs':data=endpoint_pairs(root)
    elif a.kind=='enum-catalogue':data=enum_catalogue(a.input)
    else:data=newer(root) if a.kind=='newer-versions' else package(root)
    with a.output.open('x') as f:f.write(encoded(data))
if __name__=='__main__':main()
