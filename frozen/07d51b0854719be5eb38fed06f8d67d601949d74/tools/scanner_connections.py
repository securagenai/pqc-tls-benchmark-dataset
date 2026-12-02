"""Connection evidence and the preregistered exact-P1 claim gate; no truth access."""
import hashlib
import struct
import re
from collections import defaultdict
from tools import tlsparse

P1={'supported_groups':[4588,29,23], 'key_share_groups':[4588,29], 'supported_versions':['TLSv1.3']}


def p1_conformance(connection):
    hellos=connection.get("client_hellos",[])
    return bool(hellos and connection.get("syn_seen") and not connection.get("tcp_gap") and not connection.get("parse_error")
                and all(hellos[0].get(k)==v for k,v in P1.items()))


def parse_capture(path):
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    streams={}; active={}; epochs=defaultdict(int)
    for src,sp,dst,dp,seq,flags,data in tlsparse.tcp_segments(path):
        if dp==443: key=(src,sp,dst,dp);direction=0
        elif sp==443: key=(dst,dp,src,sp);direction=1
        else: continue
        if direction==0 and flags&2 and not flags&16:
            if key not in active or streams[active[key]]['syn']!=seq:
                epochs[key]+=1;active[key]=(key,epochs[key])
                streams[active[key]]={'syn':seq,'sides':[[],[]]}
        if key not in active:
            epochs[key]+=1;active[key]=(key,epochs[key])
            streams[active[key]]={'syn':None,'sides':[[],[]]}
        streams[active[key]]['sides'][direction].append((seq,flags,data))
    result=[]
    for (key,epoch),stream in streams.items():
        src,sp,dst,dp=key
        cid=f'{digest[:16]}:{src}:{sp}>{dst}:{dp}#{epoch}'
        c,_,cg=tlsparse.reassemble(stream['sides'][0]);s,_,sg=tlsparse.reassemble(stream['sides'][1])
        item={'connection_id':cid,'client':f'{src}:{sp}','server':f'{dst}:{dp}','epoch':epoch,'tcp_gap':cg or sg,'syn_seen':stream['syn'] is not None}
        try:item.update(tlsparse.parse_connection(c,s))
        except (IndexError,ValueError,struct.error) as exc:item['parse_error']=str(exc)
        item['p1_conformant']=p1_conformance(item)
        result.append(item)
    return {'pcap_sha256':digest,'connections':result}


def claim_gate(answer,raw,capture):
    # [P] v3.1 policy: require an explicit client/server socket pair in the claim's own quote.
    evidence=answer.get('evidence',[])
    candidates=[]
    for c in capture['connections']:
        for quote in evidence:
            if quote and quote in raw and all(re.search(r'(?<![0-9a-fA-F:.])'+re.escape(c[k])+r'(?![0-9])',quote) for k in ('client','server')):
                candidates.append(c);break
    if len(candidates)!=1:
        return {'eligible':False,'connection_id':None,'reason':'unlinked' if not candidates else 'ambiguous_link'}
    c=candidates[0]
    return {'eligible':p1_conformance(c),'connection_id':c['connection_id'],
            'reason':'same_connection_exact_P1' if p1_conformance(c) else 'same_connection_nonconformant',
            'pcap_sha256':capture['pcap_sha256']}
