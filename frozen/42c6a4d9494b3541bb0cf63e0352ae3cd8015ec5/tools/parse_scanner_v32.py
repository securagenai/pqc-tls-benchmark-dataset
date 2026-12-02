"""S2 v3.2 section-completion gate; preserved v3.1/S1 normalization, no truth access."""
import copy
import json
import re
from tools.parse_scanner_v3 import normalize as previous, QUESTIONS, answer, derived, target_json
from tools.scanner_adapters.common import clean

ERROR=re.compile(r'\bERROR\b|\bINCOMPLETE\b|\bABORTED\b|Traceback|(?:test|scan|check) failed|Could not|could not',re.I)


def sections(scanner,text):
    patterns={
        'sslscan':r'^\s{2}([^\n]+):\s*$',
        'sslyze':r'^\s*\* ([^\n]+):\s*$|^ SCANS COMPLETED[^\n]*$',
        'testssl.sh':r'^\s*(?:Testing |Running |Done )[^\n]*$',
    }
    found=list(re.finditer(patterns[scanner],text,re.M));out=[]
    for i,m in enumerate(found):
        end=found[i+1].start() if i+1<len(found) else len(text)
        body=text[m.start():end]
        state='errored' if ERROR.search(body) else 'completed' if i+1<len(found) else 'unknown'
        out.append({'header':m[0].strip(),'state':state,'body':body,'start':m.start(),'end':end})
    return out


def completion(scanner,raw):
    text=clean(raw);states={q:{'state':'unknown','section':None} for q in QUESTIONS}
    if scanner=='pqaudit':
        target=target_json(scanner,raw)
        if target is None:return states
        primary='errored' if target.get('error') else 'completed' if target.get('negotiated_group') or target.get('findings') else 'unknown'
        for q in ('hybrid_supported','pq_pure_supported','browser_like_outcome','retry_behaviour','tls13_handshake_succeeds'):
            states[q]={'state':primary,'section':'primary probe','evidence':target.get('error') or 'negotiated_group/findings terminal record'}
        downgrade=target.get('downgrade')
        state='completed' if downgrade=='Rejected' or isinstance(downgrade,dict) and 'Accepted' in downgrade else 'errored' if downgrade=='Timeout' or isinstance(downgrade,dict) and 'Error' in downgrade else 'unknown'
        states['tls12_handshake_succeeds']={'state':state,'section':'downgrade','evidence':downgrade}
        return states
    ss=sections(scanner,text)
    names={
        'sslscan':{'hybrid_supported':'Server Key Exchange Group(s):','pq_pure_supported':'Server Key Exchange Group(s):','browser_like_outcome':'Supported Server Cipher(s):','tls12_handshake_succeeds':'SSL/TLS Protocols:','tls13_handshake_succeeds':'SSL/TLS Protocols:'},
        'sslyze':{'hybrid_supported':'* Elliptic Curve Key Exchange:','pq_pure_supported':'* Elliptic Curve Key Exchange:','browser_like_outcome':'* TLS 1.3 Cipher Suites:','tls12_handshake_succeeds':'* TLS 1.2 Cipher Suites:','tls13_handshake_succeeds':'* TLS 1.3 Cipher Suites:'},
        'testssl.sh':{'hybrid_supported':'forward secrecy','pq_pure_supported':'forward secrecy','browser_like_outcome':"Testing server's cipher preferences",'tls12_handshake_succeeds':'Testing protocols','tls13_handshake_succeeds':'Testing protocols'},
    }[scanner]
    for q,name in names.items():
        matches=[s for s in ss if name in s['header']]
        if len(matches)==1:
            s=matches[0];states[q]={'state':s['state'],'section':s['header'],'start':s['start'],'end':s['end']}
    return states


def normalize(scanner,raw,execution_status):
    old=previous(scanner,raw,execution_status)
    result=copy.deepcopy(old);result['schema_version']='S2-adapter.3.2'
    result['section_completion']=completion(scanner,raw)
    if execution_status not in ('completed','scanner_nonzero'):return result
    candidate=previous(scanner,raw,'completed')
    # [P] Independent terminal downgrade result is not invalidated by a primary-probe error.
    if scanner=='pqaudit' and result['section_completion']['tls12_handshake_succeeds']['state']=='completed':
        target=target_json(scanner,raw);downgrade=target['downgrade']
        value='no' if downgrade=='Rejected' else 'yes' if downgrade['Accepted'].get('negotiated_version')=='Tls12' else 'unknown'
        for aa in candidate['interpretations'].values():
            aa['tls12_handshake_succeeds']=answer(value,'explicit',[json.dumps(downgrade)] if value=='yes' else ['TLS 1.2 downgrade probe: Rejected'])
    for policy,aa in candidate['interpretations'].items():
        out=result['interpretations'][policy]
        for q in QUESTIONS:
            state=result['section_completion'][q]
            a=aa[q]
            if a.get('kind')=='derived':continue
            if state['state']=='completed':out[q]=copy.deepcopy(a)
            elif (a['value']!='unknown' or state['state']=='errored') and out[q]['kind']!='execution_failure':
                out[q]=answer(kind='execution_failure',evidence=[f"{state['section']}: {state['state']}"])
        # [P] Derived answers follow retained dependencies; they never become direct evidence.
        for q,dep in (('retry_behaviour','hybrid_supported'),('browser_like_outcome','tls13_handshake_succeeds')):
            a=aa[q]
            if a['kind']!='derived':continue
            if a.get('origin_kind')=='explicit':valid=result['section_completion'][q]['state']=='completed'
            else:valid=result['section_completion'][dep]['state']=='completed'
            if valid:out[q]=copy.deepcopy(a)
            elif (a['value']!='unknown' or out[dep]['kind']=='execution_failure') and out[q].get('origin_kind')!='execution_failure':
                out[q]=derived(answer(kind='execution_failure',evidence=['Required section incomplete or errored']),'No usable section evidence; derived answer is not scored.')
    result['interpretation_sensitive_questions']=[q for q in QUESTIONS if result['interpretations']['strict'][q]['value']!=result['interpretations']['lenient'][q]['value']]
    # [P] Historical S1 interface is immutable; S2 rules are a separately versioned interpretation.
    result['s1']=old['s1']
    return result
