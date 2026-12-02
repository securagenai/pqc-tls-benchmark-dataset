#!/usr/bin/env python3
"""Capture-only calibration runner: two allowed hosts, immutable prior evidence."""
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import signal
import sys
import time
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools import run_calibration as cal
from tools.run_calibration_s2 import TARGETS
from tools.scanner_connections import parse_capture,claim_gate
from tools.parse_sslyze631 import normalize

CAPTURE='pqclab/capture:local'
SCANNERS={'sslyze@6.3.1': ('6.3.1', 'sha256:9262a6da809c0e963b7f65b2cb5cd883045439b3a68beac5d166f77dcd11a898')}

def command(tool,target,name):
    if target not in TARGETS.values(): raise ValueError('Only CAL-01/CAL-02 permitted')
    if tool not in SCANNERS: raise ValueError('Only separate SSLyze 6.3.1 is approved')
    return ['docker','create','--network','pqclab-net','--name',name,SCANNERS[tool][1],target]


def capture_command(target,name,out):
    if target not in TARGETS.values():raise ValueError('Only CAL-01/CAL-02 permitted')
    endpoint='ep-cal01' if target==TARGETS['CAL-01'] else 'ep-cal02'
    return ['docker','run','-d','--name',name,'--net','container:'+endpoint,
            '--cap-add','NET_RAW','--cap-add','NET_ADMIN','-v',str(out.resolve())+':/pcap',CAPTURE,
            'tcpdump','-i','eth0','-U','-s','0','-w','/pcap/traffic.pcap','tcp','port','443']


def offline_command(out):
    return ['docker','run','--rm','--network','none','-v',str(out.resolve())+':/pcap:ro',CAPTURE,
            'tshark','-r','/pcap/traffic.pcap','-T','fields','-e','tcp.stream','-e','ip.src','-e','tcp.srcport',
            '-e','ip.dst','-e','tcp.dstport','-e','tls.handshake.type']


def run(tool,target,rep):
    if type(rep) is not int or rep not in (1,2,3): raise ValueError("Repetition must be 1, 2 or 3")
    name='s3cal631-'+uuid.uuid4().hex;capname=name+'-capture'
    argv=command(tool,target,name) # validates before filesystem or Docker
    version,image=SCANNERS[tool];ep=next(k for k,v in TARGETS.items() if v==target)
    out=cal.ROOT/'runs'/'s3-sslyze631'/'calibration'/ep/f'rep{rep}'
    out.mkdir(parents=True,exist_ok=False)
    capcmd=capture_command(target,capname,out)
    meta={'run_id':f'S3-3-{ep}-rep{rep}','rep':rep,'scanner':tool,'version':version,'target':target,'image_id':image,'argv':argv,
          'capture_argv':capcmd,'offline_argv':offline_command(out),'started':datetime.datetime.now(datetime.timezone.utc).isoformat(),
          'commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
          'git_status':subprocess.check_output(['git','status','--porcelain'],text=True)}
    def save(): (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    meta['capture_image_id']=subprocess.check_output(['docker','image','inspect',CAPTURE,'--format','{{.Id}}'],text=True).strip()
    save()
    def interrupted(signum,frame):raise InterruptedError('signal '+str(signum))
    handlers={sig:signal.signal(sig,interrupted) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        p=subprocess.run(capcmd,capture_output=True,text=True,timeout=30)
        meta['capture_start']={'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr};save()
        if p.returncode:raise RuntimeError('Capture startup failed')
        for _ in range(30):
            logs=subprocess.run(['docker','logs',capname],capture_output=True,text=True,timeout=10)
            if 'listening on eth0' in logs.stderr:break
            time.sleep(.1)
        else:raise RuntimeError('Capture not ready')
        meta.update(cal.execute(argv,name,out));time.sleep(1)
    finally:
        for sig in handlers:signal.signal(sig,signal.SIG_IGN)
        try:
            stop=subprocess.run(['docker','stop','-t','5',capname],capture_output=True,text=True,timeout=15)
            meta['capture_stop']={'returncode':stop.returncode,'stdout':stop.stdout,'stderr':stop.stderr}
            logs=subprocess.run(['docker','logs',capname],capture_output=True,text=True,timeout=10)
            (out/'capture.log').write_text(logs.stdout+logs.stderr)
        finally:
            try:meta['capture_cleanup']=cal.cleanup(capname)
            finally:
                save()
                for sig,handler in handlers.items():signal.signal(sig,handler)
    if meta.get('status') in ('harness_error','harness_interrupted'):raise RuntimeError(meta['status'])
    if tool=='pqaudit' and 'UnknownIssuer' not in (out/'stdout.txt').read_text() and meta['status']!='completed':
        raise RuntimeError('pqaudit non-trust failure')
    p=subprocess.run(offline_command(out),capture_output=True,text=True,timeout=90)
    (out/'tshark.tsv').write_text(p.stdout);(out/'tshark.stderr').write_text(p.stderr)
    meta['offline_exit']=p.returncode
    capture=parse_capture(out/'traffic.pcap');(out/'connections.json').write_text(json.dumps(capture,indent=2)+'\n')
    raw=(out/'stdout.txt').read_text();norm=normalize(raw,meta['status'])
    (out/'normalized_631.json').write_text(json.dumps(norm,indent=2)+'\n')
    links={policy:{q:claim_gate(answers[q],raw,capture) for q in ('browser_like_outcome','classical_forced_by_hrr')} for policy,answers in norm['interpretations'].items()}
    (out/'claim_links.json').write_text(json.dumps(links,indent=2)+'\n')
    meta['sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file() and p.name!='invocation.json'};save()
    if meta['offline_exit']:raise RuntimeError('offline analysis failed')
    print(tool,ep,meta['status'],len(capture['connections']),flush=True)
    return meta

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser(description='SSLyze 6.3.1: calibration only, no scored hosts')
    ap.add_argument('--target',choices=TARGETS.values(),required=True)
    ap.add_argument('--rep',type=int,choices=(1,2,3),required=True)
    args=ap.parse_args();run('sslyze@6.3.1',args.target,args.rep)
