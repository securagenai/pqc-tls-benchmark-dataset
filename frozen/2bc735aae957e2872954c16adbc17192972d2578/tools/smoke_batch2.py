#!/usr/bin/env python3
import json
from pathlib import Path
import subprocess
from tools import run_matrix as matrix
from tools.design_batch2 import combined
from tools.verify import norm


def main():
    state=matrix.repository_state()
    root=Path(matrix.ROOT);dest=root/'runs/m8b-smoke'
    dest.mkdir(exist_ok=False)
    for d in ('pcap','client'): (dest/d).mkdir()
    profiles=json.loads((root/'profiles/profiles.json').read_text())['profiles']
    profiles.update(json.loads((root/'profiles/profiles_batch2.json').read_text())['profiles'])
    ids={e['id'] for e in json.loads((root/'manifests/endpoints_batch2.json').read_text())['endpoints']}
    (dest/'meta.json').write_text(json.dumps({'repository':state,'commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()},indent=2))
    bad=[]
    with (dest/'handshakes.jsonl').open('w') as out:
        for ep in combined()['endpoints']:
            if ep['id'] not in ids: continue
            probes=['P1']+(['P4'] if ep['id']=='KX-05' else ['P3'] if ep['id']=='KX-04' else [])
            for pid in probes:
                r=matrix.one(str(dest),ep,pid,profiles[pid],'openssl',0,False)
                out.write(json.dumps(r)+'\n');out.flush()
                if not r['conformance']['ok'] or norm(r['pcap']['ours'])!=norm(ep['expected'][pid]):
                    bad.append(r['handshake_id'])
            logs=subprocess.run(['docker','logs',ep['container']],capture_output=True,text=True)
            text=logs.stdout+logs.stderr;(dest/(ep['id']+'.nginx.log')).write_text(text)
            if logs.returncode or '[emerg]' in text or 'SSL_CTX_set1' in text:bad.append(ep['id']+' nginx configuration')
    (dest/'result.json').write_text(json.dumps({'stop_findings':bad},indent=2))
    if bad: raise RuntimeError('Stop before matrix: '+str(bad))

if __name__=='__main__': main()
