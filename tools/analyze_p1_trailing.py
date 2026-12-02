"""Descriptive P1-prefix offer analysis; not a scoring equivalence rule."""
import argparse,hashlib,json,re
from pathlib import Path
from tools.evidence import verified_run
from tools.scanner_connections import P1
from tools.scanner_adapters.common import clean

def trailing_groups_only(c):
    hs=c.get('client_hellos',[])
    if not hs or c.get('parse_error') or c.get('tcp_gap') or not c.get('syn_seen'):return False
    h=hs[0];g=h.get('supported_groups',[])
    return (len(g)>3 and g[:3]==P1['supported_groups'] and h.get('key_share_groups')==P1['key_share_groups'] and h.get('supported_versions')==P1['supported_versions'])

def analyze(root):
    try:run=verified_run(root,'s2b-final.tar.gz')
    except FileNotFoundError as error:raise ValueError('Expected twelve relevant captures; archive inputs missing') from error
    rows=[];inputs={}
    for tool in ['sslscan@2.2.3','testssl.sh@3.2.5']:
        for ep in ['KX-03','RT-02']:
            for p in sorted((run/'raw'/tool/ep).glob('rep*/connections.json')):
                inputs[p.relative_to(root).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
                d=json.loads(p.read_text());assert hashlib.sha256((p.parent/'traffic.pcap').read_bytes()).hexdigest()==d['pcap_sha256']
                raw=clean((p.parent/'stdout.txt').read_text())
                for c in d['connections']:
                    if not trailing_groups_only(c):continue
                    socket_lines=[l for l in raw.splitlines() if c['client'] in l and c['server'] in l]
                    rows.append(dict(tool=tool,endpoint=ep,rep=p.parent.name,connection_id=c['connection_id'],groups=c['client_hellos'][0]['supported_groups'],group=c.get('negotiated_group'),hrr=c.get('hrr_seen'),outcome=c.get('outcome'),output_reports_this_connection='not_linkable' if not socket_lines else 'requires_review',socket_lines=socket_lines,evidence=str(p.relative_to(root))))
    if len(inputs)!=12:raise ValueError('Expected twelve relevant captures')
    return dict(schema_version='trailing-groups.1',inputs=inputs,rows=rows)

def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();rows=analyze(Path.cwd())
    with a.output.open('x') as f:json.dump(rows,f,indent=2);f.write('\n')
    print(len(rows['rows']))
if __name__=='__main__':main()
