#!/usr/bin/env python3
"""Additional release invariants; does not change historical verifier/labels."""
import argparse
from collections import Counter,defaultdict
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools import tlsparse, verify, client_obs
from tools.evidence import ROOT, catalogue, digest, verify_files


def require(condition,message):
    if not condition:raise ValueError(message)


def complete_pcap(path):
    raw=path.read_bytes();require(len(raw)>=24,'Truncated pcap header')
    require(raw[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4'), 'Unsupported pcap format')
    endian='<' if raw[:4]==b'\xd4\xc3\xb2\xa1' else '>'
    offset=24
    while offset<len(raw):
        require(len(raw)-offset>=16,'Truncated packet header')
        incl,orig=struct.unpack(endian+'II',raw[offset+8:offset+16]);offset+=16
        require(incl==orig and len(raw)-offset>=incl,'Truncated packet data')
        offset+=incl


def tls_records(stream):
    out=[];offset=0
    while offset<len(stream):
        require(len(stream)-offset>=5,'Truncated TLS record header')
        ct,version,n=struct.unpack('!BHH',stream[offset:offset+5]);offset+=5
        require(ct in (20,21,22,23,24) and len(stream)-offset>=n,'Truncated/invalid TLS record')
        out.append((ct,version,stream[offset:offset+n]));offset+=n
    return out


def checked_reassemble(segs):
    stream, count, gap = tlsparse.reassemble(segs)
    if gap:
        return stream, count, gap
    data = [(seq, payload) for seq, flags, payload in segs if payload]
    if not data:
        return stream, count, gap
    syn = [seq + 1 for seq, flags, payload in segs if flags & 0x02]
    start = syn[-1] if syn else min(seq for seq, payload in data)
    for seq, payload in data:
        offset = (seq - start) & 0xFFFFFFFF
        require(stream[offset:offset + len(payload)] == payload,
                'Conflicting TCP overlap')
    return stream, count, gap


def capture_facts(path):
    complete_pcap(path)
    parsed=tlsparse.parse_pcap(path)
    require(len(parsed)==1,'Cross-connection mixing or missing connection')
    require(not parsed[0]['tcp_gap'],'TCP gap')
    flows=defaultdict(list)
    for src,sp,dst,dp,seq,flags,payload in tlsparse.tcp_segments(path):
        flows[(src,sp,dst,dp)].append((seq,flags,payload))
    keys=[k for k in flows if k[3]==443]
    require(len(keys)==1,'Cross-connection mixing')
    src,sp,dst,dp=keys[0]
    cs,_,cg=checked_reassemble(flows[keys[0]])
    ss,_,sg=checked_reassemble(flows.get((dst,dp,src,sp),[]))
    require(not cg and not sg,'TCP gap')
    return parsed[0],tls_records(cs),tls_records(ss)


def completed_evidence(version,client_records,server_records,client_raw,implementation):
    if version=='TLSv1.3':
        require(any(x[0]==23 for x in client_records) and any(x[0]==23 for x in server_records),
                'ServerHello-only: no bidirectional encrypted flight')
    else:
        for records in (client_records,server_records):
            ccs=next((i for i,r in enumerate(records) if r[0]==20),None)
            require(ccs is not None and any(r[0]==22 for r in records[ccs+1:]),
                    'ServerHello-only: no encrypted Finished flights')
    if implementation=='openssl':
        require(any('>>>' in l and ', Finished' in l for l in client_raw.splitlines()) and
                any('<<<' in l and ', Finished' in l for l in client_raw.splitlines()),
                'No client-reported bilateral Finished')
    else:
        result=json.loads(client_raw.split('\n--- stderr ---\n')[0])
        require(result.get('outcome')=='complete','No client-reported completed handshake')


def validate(records,labels,manifest,profiles,base):
    expected={(e['id'],p) for e in manifest['endpoints'] for p in e['expected']}
    groups=defaultdict(list);ids=set();hashes=set()
    accepted={}
    for label in labels:
        key=(label['endpoint_id'],label['profile'])
        require(key not in accepted,'Duplicate label cell')
        require(label['status'] in ('confirmed','confirmed_single_client'),'Unaccepted released label')
        accepted[key]=label
    require(set(accepted)==expected,'Missing/unexpected label cell')
    for r in records:
        key=(r['endpoint_id'],r['profile']);require(key in expected,'Unexpected record cell')
        require(r['handshake_id'] not in ids,'Repeated handshake identifier');ids.add(r['handshake_id'])
        path=(base/r['pcap']['file']).resolve();require(path.is_relative_to(base.resolve()),'Capture path traversal')
        h=digest(path);require(h==r['pcap']['sha256'],'Capture hash differs')
        require(h not in hashes,'Repeated pcap hash');hashes.add(h)
        ours,tsh=r['pcap']['ours'],r['pcap'].get('tshark')
        require(ours is not None and tsh is not None,'Missing parser observation')
        require(all('error' not in obs and obs.get('outcome') in ('ok','failed') for obs in (ours,tsh)), 'Invalid parser observation')
        require(verify.norm(ours)==verify.norm(tsh),'Parser disagreement')
        actual,cs,ss=capture_facts(path)
        require(verify.norm(actual)==verify.norm(ours),'Stale observation/capture mismatch')
        for field in ('client','server','client_hellos'):
            require(actual.get(field)==ours.get(field),'Connection/offer identity differs: '+field)
        require(verify.conformance(profiles['profiles'][r['profile']]['offer'],actual['client_hellos'])[0], 'Nonconformant offer')
        raw=(base/'client'/(r['handshake_id']+'.txt')).read_text()
        client=client_obs.parse_openssl(raw) if r['client']['impl']=='openssl' else client_obs.parse_go(raw.split('\n--- stderr ---\n')[0])
        require(verify.client_matches_pcap(client,actual),'Raw client/capture mismatch')
        require(verify.client_matches_pcap(r['client'],actual),'Stored client/capture mismatch')
        require(tuple(accepted[key]['observed'])==verify.norm(actual),'Label observation differs')
        if actual['outcome']=='ok':
            completed_evidence(actual['negotiated_version'],cs,ss,raw,r['client']['impl'])
        else:
            require(actual['client_hellos'] and any(a['level']==2 for a in actual['alerts_server']),
                    'Failure lacks complete ClientHello and fatal server alert')
        groups[key].append(r)
    require(set(groups)==expected,'Missing expected record cell')
    for key,rr in groups.items():
        prof=profiles['profiles'][key[1]]
        impls={'openssl'} if prof.get('go') is None else {'openssl','go'}
        require({r['client']['impl'] for r in rr}==impls,'Client coverage differs')
        for impl in impls:
            reps=[r['rep'] for r in rr if r['client']['impl']==impl]
            require(len(reps)>=3 and len(reps)==len(set(reps)),'Repetition count/identity differs')
        require(len(rr)==accepted[key]['n_handshakes'],'Label record count differs')
    return {'cells':len(expected),'handshakes':len(records),'unique_capture_hashes':len(hashes)}


def require_evidence(root, cat):
    missing = [name for name in cat['archives'] if not (root/'runs'/name).is_file()]
    required_runs = ('m4','m7','m8b-1','m8b-2','m9-currency-1','m9-currency-2')
    missing += ['extracted '+name for name in required_runs
                if not (root/'runs'/name/'handshakes.jsonl').is_file()]
    require(not missing, 'Evidence not fetched or incomplete: '+', '.join(missing)+
            '. Run make fetch-evidence SOURCE=/path/to/archives before make release-check.')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path);args=p.parse_args()
    cat=catalogue()
    require_evidence(ROOT,cat)
    if (ROOT/'PUBLIC_SHA256SUMS').exists():
        verify_files(ROOT,ROOT/'PUBLIC_SHA256SUMS')
        print('PASS public snapshot SHA256SUMS',flush=True)
    result={}
    for name in ('m4','m7','m8b-1','m8b-2','m9-currency-1','m9-currency-2'):
        entry=cat['archives'][name+'.tar.gz'];base=ROOT/'runs'/name
        require(digest(ROOT/'runs'/(name+'.tar.gz'))==entry['sha256'],'Archive changed')
        verify_files(base,ROOT/entry['manifest'])
        suffix='.renormalized' if name=='m8b-1' else ''
        records=[json.loads(x) for x in (base/f'handshakes{suffix}.jsonl').read_text().splitlines()]
        labels=[json.loads(x) for x in (base/f'labels{suffix}.jsonl').read_text().splitlines()]
        manifest=json.loads((base/'manifest.json' if (base/'manifest.json').exists() else ROOT/'manifests/endpoints.json').read_text())
        profiles=json.loads((base/'profiles.json' if (base/'profiles.json').exists() else ROOT/'profiles/profiles.json').read_text())
        result[name]=validate(records,labels,manifest,profiles,base)
        print('PASS release-check',name,result[name],flush=True)
    if args.out:
        with args.out.open('x') as f:f.write(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:print('FAIL release-check:',e,file=sys.stderr);sys.exit(1)
