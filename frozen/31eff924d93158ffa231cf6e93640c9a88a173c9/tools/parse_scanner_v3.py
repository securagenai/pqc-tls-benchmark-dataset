#!/usr/bin/env python3
import argparse
import copy
import json
from pathlib import Path
import re
from tools.parse_scanner import normalize as normalize_s1
from tools.scanner_adapters.common import clean

QUESTIONS=('hybrid_supported','pq_pure_supported','browser_like_outcome','classical_forced_by_hrr',
           'retry_behaviour','tls12_handshake_succeeds','tls13_handshake_succeeds')
PURE=re.compile(r'\bMLKEM(?:512|768|1024)\b',re.I)


def answer(value='unknown',kind='absent',evidence=None):
    return {'value':value,'status':'abstained' if value=='unknown' else 'claimed','kind':kind,'evidence':evidence or []}


def inventory(tool,text):
    patterns={
        'sslscan':r'Server Key Exchange Group\(s\):\s*\n(.*?)(?=\n\s*SSL Certificate:|\Z)',
        'sslyze':r'^\s*Supported curves:\s*([^\n]+)',
        'testssl.sh':r'^\s*KEMs offered[^\S\n]+([^\n]+(?:\n {20,}\S[^\n]*)*)',
    }
    if tool not in patterns:return None
    match=re.search(patterns[tool],text,re.M|re.S if tool=='sslscan' else re.M)
    if match and (tool!='sslscan' or re.search(r'^TLSv',match[1],re.M)):return match[1].strip()
    return None


def target_json(tool,raw):
    if tool!='pqaudit':return None
    try:
        data=json.loads(raw)
        if isinstance(data,dict) and data.get('schema_version')=='1.0' and isinstance(data.get('targets'),list) and len(data['targets'])==1 and isinstance(data['targets'][0],dict):
            return data['targets'][0]
    except (ValueError,TypeError):pass
    return None


def derived(a,reason):
    a=copy.deepcopy(a);a['origin_kind']=a['kind'];a['kind']='derived';a['status']='derived';a['derivation']=reason
    return a


def normalize(scanner,raw,execution_status):
    legacy=normalize_s1(scanner,raw,execution_status)
    text=clean(raw);out={}
    for policy,old in legacy['interpretations'].items():
        answers={q:answer() for q in QUESTIONS}
        for new,previous in (('hybrid_supported','hybrid_supported'),('retry_behaviour','retry_behaviour'),
                             ('tls12_handshake_succeeds','tls12_supported'),('tls13_handshake_succeeds','tls13_supported')):
            answers[new]=copy.deepcopy(old[previous])
        failed=old['hybrid_supported']['kind']=='execution_failure'
        target=target_json(scanner,raw)
        if failed:
            answers={q:answer(kind='execution_failure',evidence=[execution_status]) for q in QUESTIONS}
        else:
            inv=inventory(scanner,text)
            if inv is not None:
                if PURE.search(inv):answers['pq_pure_supported']=answer('yes','explicit',[inv])
                elif inv.lower() in ('none','no kems offered'):
                    answers['pq_pure_supported']=answer('no','explicit',[inv])
                else:answers['pq_pure_supported']=answer('no' if policy=='strict' else 'unknown','inventory_omission',[inv])
            if target is not None:
                group=target.get('negotiated_group')
                if isinstance(group,dict) and type(group.get('code_point')) is int and group['code_point'] in (512,513,514):
                    answers['pq_pure_supported']=answer('yes','explicit',[json.dumps(group)])
                    answers['tls13_handshake_succeeds']=answer('yes','explicit',[json.dumps(group)])
            if scanner=='sslscan' and answers['pq_pure_supported']['kind']=='absent':
                m=re.search(r'^(?:Preferred|Accepted).*\bGroup\s+(MLKEM(?:512|768|1024))\b',text,re.M)
                if m:answers['pq_pure_supported']=answer('yes','explicit',[m[0]])
            for line in text.splitlines():
                if re.search(r'(?:pure|ML.?KEM|post.quantum)',line,re.I) and re.search(r'(?:cannot|unable to|does not)\s+(?:test|scan|probe)|testing.*not supported',line,re.I):
                    answers['pq_pure_supported']=answer(kind='unsupported',evidence=[line.strip()])
            group_name=None;evidence=None
            if scanner=='sslscan':
                m=re.search(r'^Preferred\s+TLSv1\.3.*\bGroup\s+(\S+)',text,re.M)
                if m:group_name=m[1];evidence=m[0]
            elif scanner=='sslyze':
                m=re.search(r'^\s*TLS_(?:AES|CHACHA20)_[^\n]+\bECDH:\s*([A-Za-z0-9_-]+)',text,re.M)
                if m:group_name=m[1];evidence=m[0]
            elif scanner=='testssl.sh':
                m=re.search(r'^\s*ECDH curve\s+([A-Za-z0-9_-]+)',text,re.M)
                if m:group_name=m[1];evidence=m[0]
                else:
                    m=re.search(r'^\s*x130[123]\s+TLS_[^\n]+\bECDH\s+\d+',text,re.M)
                    if m:group_name='classical_ecdhe';evidence=m[0]
            elif target is not None:
                group=target.get('negotiated_group')
                if isinstance(group,dict):
                    group_name={4588:'X25519MLKEM768',23:'secp256r1',29:'X25519'}.get(group.get('code_point'))
                    evidence=json.dumps(group)
            group_class='hybrid' if group_name=='X25519MLKEM768' else 'classical' if group_name and group_name.lower() in ('classical_ecdhe','x25519','secp256r1','prime256v1','secp384r1','secp521r1','x448') else None
            if group_class:
                answers['browser_like_outcome']=derived(answer(group_class,'explicit',[evidence]),'Scanner negotiation/preference is not tied to the P1 offer.')
            elif old['tls13_supported']['value']=='no':
                answers['browser_like_outcome']=derived(answer('fail','conditional',old['tls13_supported']['evidence']),'Inherited from TLS1.3 answer; no direct P1 result.')
        if not failed:
            subjects={'browser_like_outcome':r'browser.like|P1 outcome', 'classical_forced_by_hrr':r'classical.*HRR', 'retry_behaviour':r'HRR|retry'}
            for question,subject in subjects.items():
                for line in text.splitlines():
                    if re.search(subject,line,re.I) and re.search(r'(?:cannot|unable to|does not)\s+(?:test|scan|probe)',line,re.I):
                        answers[question]=answer(kind='unsupported',evidence=[line.strip()])
        retry=answers['retry_behaviour']
        if not (retry['kind']=='explicit' and retry['status']=='claimed' and retry['evidence']):
            answers['retry_behaviour']=derived(retry,'No direct retry evidence; inherited/absent retry is not scored.')
        out[policy]=answers
    return {'schema_version':'S2-adapter.3','execution_status':execution_status,'s1':legacy,'interpretations':out,
            'interpretation_sensitive_questions':[q for q in QUESTIONS if out['strict'][q]['value']!=out['lenient'][q]['value']]}


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('scanner');ap.add_argument('raw',type=Path);ap.add_argument('--execution',type=Path,required=True)
    args=ap.parse_args();print(json.dumps(normalize(args.scanner,args.raw.read_text(),json.loads(args.execution.read_text())['status']),indent=2))
