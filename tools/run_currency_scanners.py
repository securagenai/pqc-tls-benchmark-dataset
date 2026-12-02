#!/usr/bin/env python3
"""Three-scanner server-currency acquisition; primary adapters and twelve scored hosts."""
import datetime
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.frozen import blob as frozen_blob
from tools import run_calibration as cal
from tools.scanner_connections import parse_capture

ROOT=Path(__file__).resolve().parents[1]
HOSTS={
 'KX-01':('kx01.lab.test:443','ep-kx01'), 'KX-02':('kx02.lab.test:443','ep-kx02'),
 'PV-01':('pv01.lab.test:443','ep-pv01'), 'RT-01':('rt01.lab.test:443','ep-rt01'),
 'RT-03-fixed':('rt03f.lab.test:443','ep-rt03-fixed'), 'RT-03-cve':('rt03c.lab.test:443','ep-rt03-cve'),
 'KX-03':('kx03.lab.test:443','ep-kx03'), 'KX-03a':('kx03a.lab.test:443','ep-kx03a'),
 'KX-04':('kx04.lab.test:443','ep-kx04'), 'KX-05':('kx05.lab.test:443','ep-kx05'),
 'KX-02-t13':('kx02t13.lab.test:443','ep-kx02t13'), 'RT-02':('rt02.lab.test:443','ep-rt02')}
CAPTURE='pqclab/capture:local'
SCANNERS={tool:cal.SCANNERS[tool] for tool in ('sslscan','testssl.sh','pqaudit')}
RUN_ID='s3_currency_scanners'


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def check_freeze():
    from tools.run_sslyze631 import check_freeze as check_current
    current=check_current()
    path=ROOT/'eval/s2_frozen_inputs.json'
    if digest(path)!='699189faaaa9d00de3dc2d3abf478b36014984f56dfd4e0c86c53c6d576aa7de':
        raise RuntimeError('Primary freeze record changed')
    primary=json.loads(path.read_text())
    for name,record in primary['files'].items():
        snapshot=frozen_blob(record['commit'],name,ROOT)
        if hashlib.sha256(snapshot).hexdigest()!=record['sha256']:
            raise RuntimeError('Primary snapshot changed: '+name)
        # Current preregistration and corrected attribution are checked by check_current.
        if name not in ('docs/preregistration_S2.md','tools/score_scanners.py','tools/run_scanners.py'):
            if (ROOT/name).read_bytes()!=snapshot: raise RuntimeError('Primary adapter changed: '+name)
    if digest(ROOT/'tools/rescore_s2_b1.py')!='85c59d14ebc3be9ea8d87aed3bc5b7fe3d592efac19b28bb4c2a444a62bdf40c':
        raise RuntimeError('Disclosed descriptive-only assessment changed')
    return {'primary':primary,'current_rules':current}


def failure_reason(meta, raw, stderr=''):
    for key in ('cleanup','capture_cleanup','offline_cleanup'):
        c=meta.get(key,{})
        if c.get('remove_exit')!=0 or c.get('inspect_exit')!=1: return 'Container cleanup failed: '+key
    if meta['status']=='completed' and meta['exit_code']==0: return None
    if meta['status']!='scanner_nonzero': return meta['status']
    if meta['scanner']=='pqaudit' and meta['exit_code']==2 and 'UnknownIssuer' in raw:
        try:
            targets=json.loads(raw)['targets']
            if len(targets)==1 and 'UnknownIssuer' in str(targets[0].get('error')): return None
        except (ValueError,KeyError,TypeError): pass
    if meta['scanner']=='testssl.sh' and meta['endpoint']=='RT-02' and meta['exit_code']==2:
        from tools.scanner_adapters.common import clean
        text=clean(raw)
        warnings=('Ticket resumption test failed, pls report','ID resumption test failed, pls report')
        problem_lines=[l for l in text.splitlines() if 'failed' in l.lower() or 'error' in l.lower()]
        if all(w in text for w in warnings) and problem_lines and all(any(w in l for w in warnings) for l in problem_lines) and not stderr.strip(): return None
    return 'Undocumented scanner failure'


def validate(endpoint,target):
    if endpoint not in HOSTS or HOSTS[endpoint][0]!=target:raise ValueError('Only the twelve scored hosts are allowed')


def commands(tool,endpoint,target,name,out,capture_image):
    validate(endpoint,target)
    if tool not in SCANNERS: raise ValueError('Only the three configured scanners are allowed')
    scanner=['docker','create','--network','pqclab-net','--name',name,SCANNERS[tool][1],target]
    capture=['docker','run','-d','--name',name+'-capture','--net','container:'+HOSTS[endpoint][1],
             '--cap-add','NET_RAW','--cap-add','NET_ADMIN','-v',str(out.resolve())+':/pcap',capture_image,
             'tcpdump','-i','eth0','-U','-s','0','-w','/pcap/traffic.pcap','tcp','port','443']
    offline=['docker','run','--name',name+'-offline','--network','none','-v',str(out.resolve())+':/pcap:ro',capture_image,
             'tshark','-r','/pcap/traffic.pcap','-T','fields','-e','tcp.stream','-e','ip.src','-e','tcp.srcport',
             '-e','ip.dst','-e','tcp.dstport','-e','tls.handshake.type']
    return scanner,capture,offline


def finish_capture(name,out,meta):
    try:
        stop=subprocess.run(['docker','stop','-t','5',name],capture_output=True,text=True,timeout=15)
        meta['capture_stop']={'returncode':stop.returncode,'stdout':stop.stdout,'stderr':stop.stderr}
        logs=subprocess.run(['docker','logs',name],capture_output=True,text=True,timeout=10)
        (out/'capture.log').write_text(logs.stdout+logs.stderr)
    finally:meta['capture_cleanup']=cal.cleanup(name)


def attempt(tool,endpoint,target,rep,run_dir,capture_image):
    validate(endpoint,target)
    if type(rep) is not int or rep not in (1,2,3):raise ValueError('Exactly repetitions 1,2,3')
    check_freeze()
    version,image=SCANNERS[tool];out=run_dir/'raw'/f'{tool}@{version}'/endpoint/f'rep{rep}'
    name='s3-currency-'+uuid.uuid4().hex
    scanner,capture,offline=commands(tool,endpoint,target,name,out,capture_image)
    out.mkdir(parents=True,exist_ok=False)
    meta={'run_id':RUN_ID,'scanner':tool,'version':version,'endpoint':endpoint,'target':target,'rep':rep,
          'configuration':'default','image_id':image,'capture_image_id':capture_image,
          'argv':scanner,'start_argv':['docker','start','--attach',name], 'capture_argv':capture,'offline_argv':offline,
          'started':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    def save(): (out/'invocation.json').write_text(json.dumps(meta,indent=2)+'\n')
    def interrupt(sig,frame):raise InterruptedError('signal '+str(sig))
    handlers={sig:signal.signal(sig,interrupt) for sig in (signal.SIGINT,signal.SIGTERM)}
    save()
    try:
        p=subprocess.run(capture,capture_output=True,text=True,timeout=30)
        meta['capture_start']={'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr};save()
        if p.returncode:raise RuntimeError('Capture startup failed')
        for _ in range(30):
            logs=subprocess.run(['docker','logs',name+'-capture'],capture_output=True,text=True,timeout=10)
            if 'listening on eth0' in logs.stderr:break
            time.sleep(.1)
        else:raise RuntimeError('Capture not ready')
        meta.update(cal.execute(scanner,name,out));time.sleep(1)
    finally:
        for sig in handlers:signal.signal(sig,signal.SIG_IGN)
        try:finish_capture(name+'-capture',out,meta)
        finally:
            save()
            for sig,handler in handlers.items():signal.signal(sig,handler)
    if meta.get('status') in ('harness_error','harness_interrupted'):raise RuntimeError(meta['status'])
    handlers={sig:signal.signal(sig,interrupt) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        with (out/'tshark.tsv').open('w') as stdout,(out/'tshark.stderr').open('w') as stderr:
            p=subprocess.run(offline,stdout=stdout,stderr=stderr,text=True,timeout=90)
        meta['offline_exit']=p.returncode
    finally:
        for sig in handlers:signal.signal(sig,signal.SIG_IGN)
        try:meta['offline_cleanup']=cal.cleanup(name+'-offline')
        finally:
            save()
            for sig,handler in handlers.items():signal.signal(sig,handler)
    if meta['offline_exit']:raise RuntimeError('Offline tshark failed')
    parsed=parse_capture(out/'traffic.pcap')
    (out/'connections.json').write_text(json.dumps(parsed,indent=2)+'\n')
    meta['environment_blocked']=tool=='pqaudit' and 'UnknownIssuer' in (out/'stdout.txt').read_text()
    meta['ended']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta['sha256']={p.name:digest(p) for p in out.iterdir() if p.is_file() and p.name!='invocation.json'};save()
    print(json.dumps({k:meta[k] for k in ('scanner','endpoint','rep','status','elapsed_seconds','environment_blocked')}),flush=True)
    return meta


def run_all():
    lock=check_freeze()
    status=subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)
    if status:raise RuntimeError('Clean tree required; no allow-dirty override')
    images={}
    for tool,(_,image) in SCANNERS.items():
        info=json.loads(subprocess.check_output(['docker','image','inspect',image]))[0]
        if info['Id']!=image:raise RuntimeError('Scanner image mismatch')
        images[tool]=info['Id']
    capture=json.loads(subprocess.check_output(['docker','image','inspect',CAPTURE]))[0]['Id']
    expected_images=json.loads((ROOT/'lab/currency/image_ids.json').read_text())
    if capture!=expected_images[CAPTURE]:raise RuntimeError('Capture image differs from closed Batch 2')
    endpoints={}
    for ep,(_,container) in HOSTS.items():
        info=json.loads(subprocess.check_output(['docker','inspect',container]))[0]
        if not info['State']['Running'] or set(info['NetworkSettings']['Networks'])!={'pqclab-net'}:raise RuntimeError('Endpoint not isolated/running')
        version='3.5.5' if ep=='RT-03-cve' else '3.5.9-nginx1.30.6'
        if info['Image']!=expected_images['pqclab/nginx-openssl:'+version]:raise RuntimeError('Endpoint image changed: '+ep)
        endpoints[ep]={'image_id':info['Image'],'container_id':info['Id']}
    out=ROOT/'runs'/RUN_ID;out.mkdir(parents=True,exist_ok=False)
    meta={'run_id':RUN_ID,'started':datetime.datetime.now(datetime.timezone.utc).isoformat(),
          'git_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
          'clean_tree':True,'git_status':status,'frozen_inputs':lock,'images':images,'capture_image':capture,
          'endpoints':endpoints,'targets':HOSTS,'repetitions':3,'timeout_seconds':cal.TIMEOUT_SECONDS,'retries':0}
    (out/'run_meta.json').write_text(json.dumps(meta,indent=2)+'\n')
    for tool in SCANNERS:
        for endpoint,(target,_) in HOSTS.items():
            for rep in (1,2,3):
                result=attempt(tool,endpoint,target,rep,out,capture)
                folder=out/'raw'/f'{tool}@{SCANNERS[tool][0]}'/endpoint/f'rep{rep}'
                reason=failure_reason(result,(folder/'stdout.txt').read_text(),(folder/'stderr.txt').read_text())
                if reason:
                    (out/'STOP.json').write_text(json.dumps({'reason':reason,'tool':tool,'endpoint':endpoint,'rep':rep},indent=2)+'\n')
                    raise RuntimeError(reason)
    (out/'COMPLETE').write_text('108 default invocations; no retries\n')

if __name__=='__main__':run_all()
