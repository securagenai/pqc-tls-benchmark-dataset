#!/usr/bin/env python3
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.client_obs import parse_openssl, parse_go


def recompute(record, raw):
    result=copy.deepcopy(record)
    impl=record['client']['impl']
    if impl=='openssl':client=parse_openssl(raw)
    elif impl=='go':client=parse_go(raw.split('\n--- stderr ---\n',1)[0])
    else:raise ValueError('Unknown client implementation')
    client['impl']=impl
    result['client']=client
    return result


def main():
    ap=argparse.ArgumentParser();ap.add_argument('run',type=Path);ap.add_argument('--out-dir',type=Path,required=True)
    args=ap.parse_args();args.out_dir.mkdir(parents=True,exist_ok=True)
    target=args.out_dir/'handshakes.renormalized.jsonl'
    source=args.run/'handshakes.jsonl';original=source.read_bytes();changes=[];raw_hashes={}
    with target.open('x') as out:
        for line in original.decode().splitlines():
            record=json.loads(line);raw_path=args.run/'client'/(record['handshake_id']+'.txt');raw=raw_path.read_bytes()
            raw_hashes[str(raw_path)]=hashlib.sha256(raw).hexdigest()
            result=recompute(record,raw.decode())
            if result['client']!=record['client']:
                changes.append({'handshake_id':record['handshake_id'],'before':record['client'],'after':result['client']})
            out.write(json.dumps(result)+'\n')
    audit={'source':str(source),'source_sha256':hashlib.sha256(original).hexdigest(),'raw_sha256':raw_hashes,'derived_sha256':hashlib.sha256(target.read_bytes()).hexdigest(),'changes':changes,'parser_sha256':hashlib.sha256(Path('tools/client_obs.py').read_bytes()).hexdigest(),'commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()}
    assert source.read_bytes()==original
    with (args.out_dir/'renormalization_audit.json').open('x') as out:json.dump(audit,out,indent=2)
    print(json.dumps({'source':str(source),'changed_clients':len(changes),'derived':str(target)}))

if __name__=='__main__':main()
