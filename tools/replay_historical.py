#!/usr/bin/env python3
"""Internal CLI worker for make replay; imports only the pinned checkout's code."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from frozen import blob as snapshot_blob


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--phase',choices=('s1','s2'),default='s2')
    args=p.parse_args()
    sys.path.insert(0,str(args.root))
    if args.phase=='s1':
        from tools import score_scanners, run_scanners
        # Historical source bytes stay unchanged; only the Git blob transport is replaced.
        def check():
            result={}
            for path in run_scanners.frozen_files():
                name=path.relative_to(args.root).as_posix()
                frozen=snapshot_blob(run_scanners.FREEZE,name)
                if path.read_bytes()!=frozen:raise RuntimeError('Frozen adapter differs: '+name)
                result[name]=hashlib.sha256(frozen).hexdigest()
            return result
        score_scanners.check_freeze=check
        score_scanners.score((args.root/'runs/s1c/scores.json').parent,'v2')
        return
    from tools.evaluate_s2_versions import evaluate_version, load_lock
    for version in ('v3.1','v3.2'):
        lock=load_lock(version)
        # Historical scorer/preregistration revisions are pinned by the checkout commit.
        for name,entry in lock['files'].items():
            if name in ('tools/score_scanners.py','docs/preregistration_S2.md'):continue
            if hashlib.sha256((args.root/name).read_bytes()).hexdigest()!=entry['sha256']:
                raise ValueError('Frozen adapter/input differs: '+name)
        evaluate_version((args.root/'runs/s2b/run_meta.json').parent,version,lock)

if __name__=='__main__':main()
