#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools import run_calibration as cal

TARGETS={'CAL-01':'cal01.lab.test:443','CAL-02':'cal02.lab.test:443'}


def command(tool,target,name):
    if target not in TARGETS.values():raise ValueError('S2 calibration permits only CAL-01/CAL-02')
    return ['docker','create','--network','pqclab-net','--name',name,cal.SCANNERS[tool][1],target]


def run(tool,target):
    name='pqclab-s2cal-'+uuid.uuid4().hex
    argv=command(tool,target,name)
    endpoint=next(k for k,v in TARGETS.items() if v==target)
    version,image=cal.SCANNERS[tool]
    out=cal.ROOT/'scanners'/f'{tool}@{version}'/'s2-calibration'/endpoint
    out.mkdir(parents=True,exist_ok=False)
    meta={'run_id':'S2-a-'+endpoint,'scanner':tool,'version':version,'target':target,'image_id':image,'argv':argv,
          'start_argv':['docker','start','--attach',name],'started':datetime.datetime.now(datetime.timezone.utc).isoformat(),
          'commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
          'git_status':subprocess.check_output(['git','status','--porcelain'],text=True)}
    (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    meta.update(cal.execute(argv,name,out))
    meta['sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.glob('*.txt')}
    (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    print(json.dumps({'scanner':tool,'target':target,'status':meta['status'],'seconds':meta['elapsed_seconds']}),flush=True)
    if meta['status'] in ('harness_error','harness_interrupted'):raise RuntimeError(meta['status'])
    if tool=='pqaudit' and meta['status']!='completed' and 'UnknownIssuer' not in (out/'stdout.txt').read_text():
        raise RuntimeError('pqaudit failure other than known trust issue; preserve output and stop')
    return meta

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('tool',choices=cal.SCANNERS);ap.add_argument('--target',choices=TARGETS.values(),required=True)
    args=ap.parse_args();run(args.tool,args.target)
