"""[X] Supplementary default acquisition; immutable primary data is never written."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools import run_calibration as cal
from tools.run_scanners_s2 import HOSTS as PRIMARY_HOSTS, finish_capture
HOSTS={ep:(target,"newer-"+container) for ep,(target,container) in PRIMARY_HOSTS.items()}
from tools.scanner_connections import parse_capture
ROOT=Path(__file__).resolve().parents[1]
FREEZE=ROOT/'eval/newer_versions_freeze.json'
RUN=ROOT/'runs/newer_versions_scored_20261118'


def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def inspect(kind,name):return json.loads(subprocess.check_output(['docker',kind,'inspect',name],text=True))[0]


def validate(tool,endpoint,rep,lock):
    if tool not in lock['scanners'] or endpoint not in HOSTS or type(rep) is not int or rep not in (1,2,3):
        raise ValueError('Only pinned scanners, twelve lab endpoints, and repetitions 1..3')
    if lock['scanners'][tool]['configurations'] != {'default': []}:
        raise ValueError('Only the frozen default configurations are enabled')


def check_freeze():
    lock=json.loads(FREEZE.read_text())
    for name,expected in lock['files'].items():
        if digest(ROOT/name)!=expected:raise RuntimeError('Frozen supplementary input changed: '+name)
    committed=subprocess.check_output(['git','show','HEAD:eval/newer_versions_freeze.json'],cwd=ROOT)
    if committed!=FREEZE.read_bytes():raise RuntimeError('Freeze must be committed before scored acquisition')
    if subprocess.run(['git','diff','--quiet','HEAD'],cwd=ROOT).returncode:raise RuntimeError('Tracked tree is not clean')
    return lock


def commands(tool,endpoint,rep,lock,name,out):
    validate(tool,endpoint,rep,lock)
    target,server=HOSTS[endpoint];image=lock['scanners'][tool]['image_id'];cap=lock['capture_image_id']
    scanner=['docker','create','--network','pqclab-net','--name',name,image,target]
    captures=[]
    for suffix,dest,flt in [('-capture',out,['tcp','port','443']),('-all',out/'all_traffic',['tcp','or','udp'])]:
        captures.append((name+suffix,dest,['docker','run','-d','--name',name+suffix,'--net','container:'+server,'--cap-add','NET_RAW','--cap-add','NET_ADMIN','-v',str(dest.resolve())+':/pcap',cap,'tcpdump','-i','eth0','-U','-s','0','-w','/pcap/traffic.pcap',*flt]))
    return scanner,captures


def attempt(tool,endpoint,rep,lock):
    check_freeze();validate(tool,endpoint,rep,lock)
    im=lock['scanners'][tool];out=RUN/'raw'/f"{tool}@{im['version']}"/endpoint/f'rep{rep}'
    out.mkdir(parents=True,exist_ok=False);(out/'all_traffic').mkdir()
    name='newer-'+uuid.uuid4().hex;scanner,captures=commands(tool,endpoint,rep,lock,name,out)
    meta=dict(run_id=RUN.name,scanner=tool,version=im['version'],configuration='default',endpoint=endpoint,rep=rep,target=HOSTS[endpoint][0],image_id=im['image_id'],capture_image_id=lock['capture_image_id'],argv=scanner,start_argv=['docker','start','--attach',name],capture_argv=captures[0][2],all_traffic_capture_argv=captures[1][2],started=datetime.datetime.now(datetime.timezone.utc).isoformat())
    def save():(out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    save();started=[]
    try:
        for capname,dest,argv in captures:
            p=subprocess.run(argv,capture_output=True,text=True,timeout=30)
            meta[capname.rsplit('-',1)[-1]+'_start']={'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
            if p.returncode:raise RuntimeError('Capture creation failed')
            started.append((capname,dest))
            for _ in range(30):
                logs=subprocess.run(['docker','logs',capname],capture_output=True,text=True,timeout=10)
                if 'listening on eth0' in logs.stderr:break
                time.sleep(.1)
            else:raise RuntimeError('Capture not ready')
        meta.update(cal.execute(scanner,name,out));time.sleep(1)
    finally:
        for capname,dest in started:
            details={};finish_capture(capname,dest,details)
            if dest==out:meta.update(details)
            else:meta['all_traffic_capture']=details
        save()
    if meta.get('status','harness_error').startswith('harness_'):raise RuntimeError(meta.get('status','harness_error'))
    offline=['docker','run','--name',name+'-offline','--network','none','-v',str(out.resolve())+':/pcap:ro',lock['capture_image_id'],'tshark','-n','-r','/pcap/traffic.pcap','-T','fields','-e','tcp.stream','-e','ip.src','-e','tcp.srcport','-e','ip.dst','-e','tcp.dstport','-e','tls.handshake.type']
    try:
        p=subprocess.run(offline,capture_output=True,text=True,timeout=90);(out/'tshark.tsv').write_text(p.stdout);(out/'tshark.stderr').write_text(p.stderr);meta['offline_exit']=p.returncode;meta['offline_argv']=offline
    finally:meta['offline_cleanup']=cal.cleanup(name+'-offline');save()
    if p.returncode:raise RuntimeError('Offline decoder failed')
    (out/'connections.json').write_text(json.dumps(parse_capture(out/'traffic.pcap'),indent=2)+'\n')
    meta['ended']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta['sha256']={p.relative_to(out).as_posix():digest(p) for p in out.rglob('*') if p.is_file() and p.name!='invocation.json'};save()
    print(json.dumps({k:meta[k] for k in ('scanner','endpoint','rep','status','exit_code','elapsed_seconds')}),flush=True)


def main():
    lock=check_freeze()
    if RUN.exists():raise FileExistsError('Never overwrite or silently retry a scored run')
    net=inspect('network','pqclab-net')
    if not net['Internal']:raise RuntimeError('Lab network must be internal')
    endpoints={}
    for ep,(target,container) in HOSTS.items():
        d=inspect('container',container);expected=lock['server_images']['3.5.5' if ep=='RT-03-cve' else '3.5.7']
        if d['Image']!=expected or not d['State']['Running'] or set(d['NetworkSettings']['Networks'])!={'pqclab-net'}:raise RuntimeError('Primary server image/running/isolation mismatch: '+ep)
        endpoints[ep]={'image_id':d['Image'],'container_id':d['Id']}
    for im in lock['scanners'].values():
        if inspect('image',im['image_id'])['Id']!=im['image_id']:raise RuntimeError('Scanner image unavailable')
    RUN.mkdir()
    meta=dict(run_id=RUN.name,started=datetime.datetime.now(datetime.timezone.utc).isoformat(),freeze_commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),freeze_sha256=digest(FREEZE),endpoints=endpoints,scanners=lock['scanners'],timeout_seconds=125,repetitions=3,retries=0,configurations=['default'])
    (RUN/'run_meta.json').write_text(json.dumps(meta,indent=2)+'\n')
    for tool in lock['scanners']:
        for ep in HOSTS:
            for rep in (1,2,3):attempt(tool,ep,rep,lock)
    (RUN/'COMPLETE').write_text('108 default invocations; no retries; no secondary configuration required\n')
if __name__=='__main__':main()
