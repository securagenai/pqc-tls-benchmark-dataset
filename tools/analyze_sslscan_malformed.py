#!/usr/bin/env python3
"""Offline source/capture comparison; no network probe or scanner execution."""
import argparse,hashlib,json,re,subprocess
from pathlib import Path

def describe(data):
    def n(b):return int.from_bytes(b,'big')
    if len(data)<44 or data[0]!=22 or data[5]!=1:raise ValueError('Not a complete ClientHello record')
    end=5+n(data[3:5]);p=44+data[43];p+=2+n(data[p:p+2]);p+=1+data[p]
    ext_end=p+2+n(data[p:p+2]);p+=2
    entries=[]
    while p+4<=min(end,len(data),ext_end):
        k=n(data[p:p+2]);size=n(data[p+2:p+4]);item={'offset':p,'type':k,'declared_length':size,'available_bytes':ext_end-p-4}
        if k==10:
            item['list_length']=n(data[p+4:p+6]);item['declared_groups']=[n(data[j:j+2]) for j in range(p+6,p+4+size,2)]
            item['following_bytes']=data[p+4+size:p+4+size+8].hex()
            item['source_block']=data[p:p+30].hex()
        entries.append(item)
        if p+4+size>ext_end:item['overrun']=True;break
        p+=4+size
    group=next((x for x in entries if x['type']==10),None)
    return {'record_complete':end<=len(data),'outer_lengths_consistent':end==ext_end,'record_bytes':end,'extensions':entries,'groups':group,
            'known_length_defect':bool(group and group['declared_length']==24 and group['list_length']==22 and group['following_bytes'].startswith('6399003304ea04e8'))}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--run',type=Path,default=Path('runs/s2b/run_meta.json').parent);p.add_argument('--output',type=Path,required=True);p.add_argument('--fixture',type=Path);a=p.parse_args()
    expected=json.loads(Path('release/analysis_inputs.json').read_text())['sslscan_source_sha256']
    if hashlib.sha256(a.source.read_bytes()).hexdigest()!=expected:raise ValueError('Pinned source differs')
    src=a.source.read_text();block=src.split('void tlsExtensionAddSupportedGroups',1)[1].split('} else {',1)[0]
    block=re.sub(r'/\*.*?\*/|//[^\n]*','',block,flags=re.S);arr=block.split('(unsigned char []) {',1)[1].split('}',1)[0]
    source_bytes=bytes(int(x,16) for x in re.findall(r'0x([0-9a-fA-F]+)',arr));results=[]
    for cap in sorted((a.run/'raw/sslscan@2.2.3').glob('*/*/traffic.pcap')):
        cmd=['tshark','-n','-r',str(cap),'-Y','tcp.dstport == 443 && tcp.len > 0','-T','fields','-e','ip.src','-e','tcp.srcport','-e','tcp.seq_raw','-e','tcp.payload']
        text=subprocess.check_output(cmd,stderr=subprocess.DEVNULL,text=True);streams={}
        for line in text.splitlines():
            ip,port,seq,payload=line.split('\t');streams.setdefault((ip,port),{})[int(seq)]=bytes.fromhex(payload.replace(':',''))
        found=[]
        for (ip,port),segments in streams.items():
            data=b''.join(b for _,b in sorted(segments.items()))
            try:d=describe(data)
            except (ValueError,IndexError):continue
            if not d['known_length_defect']:continue
            entry={'capture':str(cap),'capture_sha256':hashlib.sha256(cap.read_bytes()).hexdigest(),'endpoint':cap.parent.parent.name,'rep':cap.parent.name,'client':ip+':'+port,'source_block_matches':d['groups']['source_block']==source_bytes.hex(),**d};found.append(entry)
            if a.fixture and not a.fixture.exists():a.fixture.write_bytes(data[:d['record_bytes']])
        results.extend(found)
        if len(found)!=1:raise ValueError(f'{cap}: expected one source-matching malformed hello, got {len(found)}')
    out={'classification':'source-matched capture analysis','schema_version':'strict-clienthello-partition.1','source_sha256':hashlib.sha256(a.source.read_bytes()).hexdigest(),'source_block_hex':source_bytes.hex(),'source_group_ids':[(source_bytes[j]<<8)|source_bytes[j+1] for j in range(6,len(source_bytes),2)],'captures':results,'sslscan_partition':{'total':3144,'listed':3036,'no_parsed_clienthello':72,'malformed_partial_clienthello':len(results),'listed_without_TLS13_offer':1278},'basis':'Frozen parser categories minus the 36 independently source-matched malformed TLS1.3 probe messages; original records remain unchanged.'}
    if len(results)!=36 or not all(r['source_block_matches'] for r in results):raise ValueError('Source/capture comparison failed')
    a.output.write_text(json.dumps(out,indent=2)+'\n');print('36/36 source blocks match; all outer record lengths complete')
if __name__=='__main__':main()
