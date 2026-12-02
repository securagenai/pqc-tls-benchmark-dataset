#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.frozen import blob as frozen_blob
from tools import run_calibration as cal

ROOT = Path(__file__).resolve().parents[1]
FREEZE = '52373a26daadc63a688fb7c3eeb041b537d87c91'
HOSTS = {'KX-01': 'kx01.lab.test:443', 'KX-02': 'kx02.lab.test:443',
         'PV-01': 'pv01.lab.test:443', 'RT-01': 'rt01.lab.test:443',
         'RT-03-fixed': 'rt03f.lab.test:443', 'RT-03-cve': 'rt03c.lab.test:443'}
REPS = 3


def validate_target(target):
    if target not in HOSTS.values():
        raise ValueError('Target is not in the six-host Batch-1 allowlist')


def command(tool, target, name):
    validate_target(target)
    _, image = cal.SCANNERS[tool]
    return ['docker', 'create', '--network', 'pqclab-net', '--name', name, image, target]


def frozen_files():
    return [ROOT/'tools/parse_scanner.py', *sorted((ROOT/'tools/scanner_adapters').glob('*.py'))]


def check_freeze():
    hashes = {}
    for path in frozen_files():
        relative = path.relative_to(ROOT).as_posix()
        frozen = frozen_blob(FREEZE, relative, ROOT)
        if path.read_bytes() != frozen:
            raise RuntimeError('Frozen adapter changed: ' + relative)
        hashes[relative] = hashlib.sha256(frozen).hexdigest()
    return hashes


def attempt(tool, endpoint, target, rep, run_dir):
    validate_target(target)
    if HOSTS.get(endpoint) != target:
        raise ValueError('Endpoint/target mismatch')
    if type(rep) is not int or rep not in range(1, REPS+1):
        raise ValueError('Invalid repetition')
    version, image = cal.SCANNERS[tool]
    out = run_dir/'raw'/f'{tool}@{version}'/endpoint/f'rep{rep}'
    out.mkdir(parents=True, exist_ok=False)
    name = 'pqclab-s1c-' + uuid.uuid4().hex
    argv = command(tool, target, name)
    meta = {'run_id':'s1c', 'scanner':tool, 'version':version, 'configuration':'default',
            'endpoint':endpoint, 'target':target, 'rep':rep, 'image_id':image,
            'argv':argv, 'start_argv':['docker','start','--attach',name],
            'started':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    meta.update(cal.execute(argv,name,out))
    meta['ended'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta['sha256'] = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in out.glob('*.txt')}
    (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    print(json.dumps({k:meta.get(k) for k in ('scanner','endpoint','rep','status','exit_code','elapsed_seconds')}),flush=True)
    if meta['status'] in ('harness_error','harness_interrupted'):
        raise RuntimeError('Stopped after ' + meta['status'])
    return meta


def run_all():
    for target in HOSTS.values(): validate_target(target)
    status = subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)
    if status:
        raise RuntimeError('Commit the runner before first scoring: dirty tree')
    hashes = check_freeze()
    inspections = {}
    for tool, (_, image) in cal.SCANNERS.items():
        info = json.loads(subprocess.check_output(['docker','image','inspect',image]))[0]
        if info['Id'] != image: raise RuntimeError('Image ID mismatch')
        inspections[tool] = {'Id':info['Id'], 'RootFS':info['RootFS']}
    out = ROOT/'runs/s1c'
    out.mkdir(parents=True,exist_ok=False)
    meta = {'run_id':'s1c','git_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'clean_tree':True,'adapter_freeze':FREEZE,'adapter_sha256':hashes,
            'ground_truth_sha256':hashlib.sha256((ROOT/'eval/ground_truth_batch1.json').read_bytes()).hexdigest(),
            'preregistration_sha256':hashlib.sha256((ROOT/'docs/preregistration_S1.md').read_bytes()).hexdigest(),
            'images':inspections,'targets':HOSTS,'repetitions':REPS,'timeout_seconds':cal.TIMEOUT_SECONDS,'retries':0}
    (out/'run_meta.json').write_text(json.dumps(meta,indent=2)+'\n')
    for tool in cal.SCANNERS:
        for endpoint,target in HOSTS.items():
            for rep in range(1,REPS+1): attempt(tool,endpoint,target,rep,out)
    (out/'COMPLETE').write_text('72 default invocations completed; no automatic retries\n')

if __name__ == '__main__':
    argparse.ArgumentParser(description='Three default attempts on each of six allowlisted Batch-1 hosts').parse_args()
    run_all()
