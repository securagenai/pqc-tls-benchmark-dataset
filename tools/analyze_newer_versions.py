"""[X] Supplementary offline diagnostics; no scanner invocation or score mutation."""
import collections,hashlib,json,struct,subprocess,sys,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from tools import tlsparse
from tools.scanner_adapters.common import clean
from tools.scanner_connections import P1
from tools.analyze_sslscan_malformed import describe
RUN=(ROOT/'runs/newer_versions_scored_20261118/run_meta.json').parent
OUT=(ROOT/'runs/newer_versions_diagnostics_20261118/diagnostics.json').parent
CCS=bytes.fromhex('53435b909d9b720bbc0cbc2b92a84897cfbd3904cc160b8503909f770433d4de')
def streams(path):
    active={};epochs=collections.Counter();result={}
    for src,sp,dst,dp,seq,flags,b in tlsparse.tcp_segments(path):
        if dp!=443:continue
        key=(src,sp,dst,dp)
        if key not in active or (flags&2 and not flags&16 and result[active[key]]['syn']!=seq):
            epochs[key]+=1;active[key]=(key,epochs[key]);result[active[key]]={'syn':seq if flags&2 else None,'segments':[]}
        result[active[key]]['segments'].append((seq,flags,b))
    return [(str(k),tlsparse.reassemble(v['segments'])) for k,v in result.items()]
def sidecar(path):
    counts=collections.Counter();bad=0
    for ts,lt,frame in tlsparse.read_pcap(path):
        net=tlsparse.l3_payload(lt,frame)
        if not net:continue
        typ,ip=net
        if typ!=0x800:counts['non_ipv4']+=1;continue
        if len(ip)<20:continue
        if ip[12:15]!=bytes([10,211,0]) or ip[16:19]!=bytes([10,211,0]):bad+=1
        proto=ip[9];p=(ip[0]&15)*4
        if proto not in (6,17) or len(ip)<p+4:continue
        sp,dp=struct.unpack('!HH',ip[p:p+4]);counts[f'{"TCP" if proto==6 else "UDP"}/{sp if sp in (80,443) else dp}']+=1
    return dict(packet_counts=dict(counts),outside_lab_ipv4_packets=bad)
def main():
    if not (RUN/'COMPLETE').exists():raise RuntimeError('Run incomplete')
    OUT.mkdir(exist_ok=False);totals=collections.defaultdict(collections.Counter);variants=collections.defaultdict(collections.Counter);rows=[];details=[]
    for inv in sorted((RUN/'raw').glob('*/*/rep*/invocation.json')):
        m=json.loads(inv.read_text());tool=m['scanner'];path=inv.parent/'traffic.pcap';cap=json.loads((inv.parent/'connections.json').read_text());z=totals[tool];local=collections.Counter()
        for c in cap['connections']:
            z['total']+=1;hs=c.get('client_hellos',[])
            if c.get('parse_error'):z['parse_error']+=1;local['parse_error']+=1;details.append(dict(file=str(path.relative_to(ROOT)),connection_id=c['connection_id'],parse_error=c['parse_error']));continue
            if not hs:z['no_parsed_clienthello']+=1;continue
            z['listed']+=1;h=hs[0]
            z['listed_without_TLS13_offer']+=int('TLSv1.3' not in h['supported_versions'])
            exact=all(h.get(k)==v for k,v in P1.items());z['exact_three_field_P1']+=int(exact);z['eligible_P1']+=int(c['p1_conformant'])
            variants[tool][json.dumps([h[k] for k in ('supported_groups','key_share_groups','supported_versions','legacy_version')])]+=1
        frames=[]
        for key,(data,n,gap) in streams(path):
            if CCS in data:
                pos=data.index(CCS);local['CCS_template_connections']+=1
                frames.append(dict(connection=key,check='CCS',random_offset=pos,legacy_version_bytes=data[pos-2:pos].hex(),gap=gap))
            try:d=describe(data)
            except (ValueError,IndexError):continue
            if d['known_length_defect']:local['old_sslscan_length_defect']+=1
            group=d['groups']
            if tool=='sslscan' and group and group['declared_groups']==[23,25,24,29,30,256,257,258,259,260,4588,25497]:
                local['twelve_group_probe']+=1
                local['fixed_twelve_group_probe']+=int(group['declared_length']==26 and group['list_length']==24 and d['record_complete'] and d['outer_lengths_consistent'] and not any(x.get('overrun') for x in d['extensions']))
                frames.append(dict(connection=key,check='sslscan_supported_groups',**d))
        cmd=['tshark','-n','-r',str(path),'-T','fields','-e','tcp.stream','-e','tls.handshake.type','-e','_ws.malformed','-e','_ws.expert.message']
        p=subprocess.run(cmd,capture_output=True,text=True,check=True)
        dest=OUT/'tshark'/inv.parent.relative_to(RUN/'raw');dest.mkdir(parents=True);(dest/'decode.tsv').write_text(p.stdout);(dest/'stderr.txt').write_text(p.stderr)
        tshstreams=set();malformed=[]
        for line in p.stdout.splitlines():
            cells=line.split('\t');tshstreams.add(cells[0]);
            if len(cells)>2 and cells[2]:malformed.append(line)
        raw=clean((inv.parent/'stdout.txt').read_text());warnings=[dict(line=i,text=l) for i,l in enumerate(raw.splitlines(),1) if 'resumption test failed' in l]
        skip=[dict(line=i,text=l) for i,l in enumerate(raw.splitlines(),1) if 'CCS' in l or ('TLS 1.3-only host' in l)] if tool=='testssl.sh' else []
        rows.append(dict(scanner=tool,endpoint=m['endpoint'],rep=m['rep'],invocation=str(inv.relative_to(ROOT)),exit_code=m['exit_code'],status=m['status'],elapsed_seconds=m['elapsed_seconds'],connection_count=len(cap['connections']),tshark_stream_count=len(tshstreams),tshark_malformed_packets=malformed,checks=dict(local),framing=frames,resumption_warnings=warnings,resumption_lines=[dict(line=i,text=l) for i,l in enumerate(raw.splitlines(),1) if 'resumption' in l.lower()],ccs_output=skip,output_diagnostics=[dict(line=i,text=l) for i,l in enumerate(raw.splitlines(),1) if re.search(r'failed|could not|error',l,re.I)],capture_kernel_drops={str(p.relative_to(inv.parent)):re.findall(r'(\d+) packets dropped by kernel',p.read_text()) for p in inv.parent.rglob('capture.log')},cleanup_confirmed=all(x.get('remove_exit')==0 and x.get('inspect_exit')==1 for x in [m['cleanup'],m['capture_cleanup'],m['all_traffic_capture']['capture_cleanup'],m['offline_cleanup']]),sidecar=sidecar(inv.parent/'all_traffic/traffic.pcap')))
    result=dict(classification='author self-check',scope='TCP/443 connection categories are frozen-parser categories; full TCP/UDP sidecar counts separate',totals={t:dict(c,variants=len(variants[t])) for t,c in totals.items()},variants={t:[dict(offer=json.loads(k),count=n) for k,n in v.items()] for t,v in variants.items()},captures=rows,parse_errors=details)
    (OUT/'diagnostics.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result['totals'],indent=2))
if __name__=='__main__':main()
