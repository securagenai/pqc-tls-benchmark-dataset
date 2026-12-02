#!/usr/bin/env python3
"""Supported offline replay: pinned historical code, additive outputs, hash comparison."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.evidence import ROOT, catalogue, digest, verify_files
from tools.frozen import materialize


def run(args,cwd):
    print('+', ' '.join(map(str,args)),flush=True)
    subprocess.run(list(map(str,args)),cwd=cwd,check=True,
                   env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})


def compare(actual,expected):
    if actual.read_bytes()!=expected.read_bytes():raise ValueError('Replay differs: '+str(actual))
    print('PASS byte identity',expected, digest(actual),flush=True)


def checkout(root,commit,parent,name):
    dest=parent/name
    materialize(commit,dest,root)
    print('PASS frozen snapshot',commit,flush=True)
    return dest


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out-dir',type=Path,default=(ROOT/'runs/replay/ground_truth_batch1.json').parent)
    args=ap.parse_args();out=args.out_dir.resolve();out.mkdir(parents=True,exist_ok=False)
    cat=catalogue()
    for name,info in cat['archives'].items():
        archive=ROOT/'runs'/name
        if digest(archive)!=info['sha256']:raise ValueError('Archive changed: '+name)
        verify_files(ROOT/'runs'/'evidence'/name.removesuffix('.tar.gz')/info['root'],ROOT/info['manifest'])
        if info['install']: verify_files(ROOT/'runs'/info['root'],ROOT/info['manifest'])
    for name in ('m7','m8b-2','m9-currency-1','m9-currency-2'):
        base=ROOT/'runs'/name
        command=['python3',ROOT/'tools/verify.py',base/'handshakes.jsonl','--out',out/(name+'_labels.jsonl')]
        if name!='m7':command+=['--manifest',base/'manifest.json','--profiles',base/'profiles.json']
        run(command,ROOT);compare(out/(name+'_labels.jsonl'),base/'labels.jsonl')
    for s2,name in ((False,'ground_truth_batch1.json'),(True,'ground_truth_s2.json')):
        command=['python3','tools/derive_endpoint_labels.py','--out',out/name]
        if s2:command+=['--s2']
        run(command,ROOT);compare(out/name,ROOT/'eval'/name)
    with tempfile.TemporaryDirectory(prefix='pqc-historical-replay-') as td:
        parent=Path(td)
        for phase,commit in cat['scorers'].items():
            tree=checkout(ROOT,commit,parent,phase)
            run_id='s1c' if phase=='s1' else 's2b'
            source=ROOT/'runs'/run_id
            work=tree/'runs'/run_id;work.mkdir(parents=True)
            names=['raw','run_meta.json','COMPLETE']+(['scores.json'] if phase=='s1' else [])
            for name in names:(work/name).symlink_to(source/name,target_is_directory=(name=='raw'))
            if phase=='s1':
                run(['python3',ROOT/'tools/replay_historical.py','--root',tree,'--phase','s1'],tree)
                compare(work/'scores_v2.json',source/'scores_v2.json')
                shutil.copyfile(work/'scores_v2.json',out/'s1_scores_v2.json')
            else:
                run(['python3',ROOT/'tools/replay_historical.py','--root',tree],tree)
                for v in ('31','32'):
                    compare(work/f'scores_v{v}.json',source/f'scores_v{v}_attribution_fixed.json')
                    shutil.copyfile(work/f'scores_v{v}.json',out/f's2_scores_v{v}.json')
    b1=out/'B1'
    run(['python3',ROOT/'tools/rescore_s2_b1.py','--out-dir',b1],ROOT)
    verify_files(b1,ROOT/'docs/runs/s2b_B1_SHA256SUMS')
    for name in ('eval/scores_B1/scores_v31_B1.json','eval/scores_B1/scores_v32_B1.json'):
        compare(b1/Path(name).name,ROOT/name)
    print('PASS B-1 amended scores match committed hashes; historical scores preserved',flush=True)
    for name,script in (('s3_sslyze631','score_sslyze631.py'),('s3_currency_scanners','score_currency_scanners.py')):
        destination=out/(name+'_scores.json')
        run(['python3',ROOT/'tools'/script,'--out',destination],ROOT)
        compare(destination,ROOT/'runs'/name/'scores.json')
    print('PASS additional currency labels and primary scanner scores',flush=True)
    run(['python3','-m','unittest','discover','-s','tests',
         '-p','test_client_archive_regression.py','-v'],ROOT)
    print('PASS archived parser-wide regression: sealed handshake inputs',flush=True)
    print('PASS replay: archives, labels, ground truths, pilot scores, primary v3.1/v3.2 corrected attribution, B-1',flush=True)

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,subprocess.CalledProcessError) as e:
        print('FAIL replay:',e,file=sys.stderr);sys.exit(1)
