"""[X] Start separate primary-image endpoints; preserve stopped currency containers."""
import hashlib,json,subprocess
from pathlib import Path
from tools.run_newer_scanners import ROOT,PRIMARY_HOSTS,HOSTS,check_freeze,inspect

def checked_mounts(mounts):
    if {m['Destination'] for m in mounts}!={'/certs','/etc/nginx/nginx.conf'}:raise ValueError('Unexpected server mounts')
    for m in mounts:
        if m['Type']!='bind' or m['RW'] or not Path(m['Source']).resolve().is_relative_to(ROOT/'lab'):raise ValueError('Only read-only lab mounts')
    return mounts

def version_command(name,info):
    command=info['Config']['Cmd']
    if not command or command[0]!='/opt/nginx/sbin/nginx':raise ValueError('Unexpected server executable')
    return ['docker','exec',name,command[0],'-V']

def main():
    lock=check_freeze()
    if not inspect('network','pqclab-net')['Internal']:raise RuntimeError('Network not isolated')
    # Check every original before creating anything; no old container is stopped/replaced.
    originals={ep:inspect('container',name) for ep,(_,name) in PRIMARY_HOSTS.items()}
    for d in originals.values():
        if d['State']['Running']:raise RuntimeError('Original endpoint running; refuse DNS alias collision')
        checked_mounts(d['Mounts'])
    records={}
    out=ROOT/'runs/newer_versions_20261118/server_start';out.mkdir(exist_ok=True)
    for ep,(target,name) in HOSTS.items():
        version='3.5.5' if ep=='RT-03-cve' else '3.5.7';image=lock['server_images'][version]
        if inspect('image',image)['Id']!=image:raise RuntimeError('Primary image missing')
        args=['docker','run','-d','--name',name,'--network','pqclab-net','--network-alias',target.split(':')[0]]
        hashes={}
        for m in originals[ep]['Mounts']:
            args+=['--mount',f"type=bind,src={m['Source']},dst={m['Destination']},readonly"]
            p=Path(m['Source'])
            for f in ([p] if p.is_file() else sorted(p.rglob('*'))):
                if f.is_file():hashes[f.relative_to(ROOT).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
        args.append(image)
        present=subprocess.run(['docker','container','inspect',name],capture_output=True,text=True)
        if present.returncode:
            subprocess.run(args,check=True,capture_output=True,text=True)
        else:
            existing=json.loads(present.stdout)[0]
            expected_mounts={(m['Source'],m['Destination'],m['RW']) for m in originals[ep]['Mounts']}
            actual_mounts={(m['Source'],m['Destination'],m['RW']) for m in existing['Mounts']}
            if expected_mounts!=actual_mounts or not existing['State']['Running']:raise RuntimeError('Existing supplementary endpoint differs')
        d=inspect('container',name)
        if d['Image']!=image or set(d['NetworkSettings']['Networks'])!={'pqclab-net'}:raise RuntimeError('Image/network differs')
        p=subprocess.run(version_command(name,d),capture_output=True,text=True,check=True)
        text=p.stdout+p.stderr;(out/(ep+'-nginx-version.txt')).write_text(text)
        if 'nginx/1.30.4' not in text or 'OpenSSL '+version not in text:raise RuntimeError('Server runtime differs')
        records[ep]={'image_id':image,'container_id':d['Id'],'mount_hashes':hashes,'argv':args}
        (out/'records.json').write_text(json.dumps(records,indent=2)+'\n')
        print(ep,image,flush=True)
if __name__=='__main__':main()
