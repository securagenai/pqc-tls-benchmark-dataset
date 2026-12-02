#!/usr/bin/env python3
import copy
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = 'X25519MLKEM768/X25519:prime256v1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072'


def combined():
    base = json.loads((ROOT/'manifests/endpoints.json').read_text())
    extra = json.loads((ROOT/'manifests/endpoints_batch2.json').read_text())
    result = copy.deepcopy(base)
    result['_note'] = '[P] Combined design hypotheses only. Batch-1 overlays do not modify historical data.'
    for e in result['endpoints']:
        e['labels_by_construction'].update(extra['batch1_design_overlays'][e['id']])
        e['expected']['P4'] = {'outcome':'failed', '_tag':'[V]', '_source':'OpenSSL 3.5.7 ssl/t1_lib.c DEFAULT list; explicit lists exclude 513; group-selection pseudocode in SSL_CTX_set1_curves.pod DESCRIPTION. Protocol-only PV-01 failure remains a design hypothesis.'}
    result['endpoints'].extend(copy.deepcopy(extra['endpoints']))
    for e in result['endpoints']:
        props=e['labels_by_construction']; obs=e['expected']
        props['configured_protocols']=props.pop('version_capability', e['construction']['ssl_protocols'].split())
        props['tls12_handshake_succeeds']='yes' if obs['P5']['outcome']=='ok' else 'no'
        props['tls13_handshake_succeeds']='yes' if any(obs[p]['outcome']=='ok' for p in ('P0','P1','P2','P3','P4')) else 'no'
        props['hybrid_supported']='yes' if any(x.get('group')==4588 and x['outcome']=='ok' for x in obs.values()) else 'no'
        props['pq_pure_supported']='yes' if obs['P4'].get('group')==513 and obs['P4']['outcome']=='ok' else 'no'
        p1=obs['P1']
        props['browser_like_outcome']='fail' if p1['outcome']!='ok' else 'hybrid' if p1.get('group')==4588 else 'classical'
        props['classical_forced_by_hrr']='yes' if p1.get('hrr') and p1.get('group') in (23,29) else 'no'
    return result


def factors(e):
    groups=e['construction']['ssl_ecdh_curve']
    expanded=DEFAULT if groups=='DEFAULT' else groups
    tuples=[x.split(':') for x in expanded.split('/')]
    # [V] DEFAULT flattening in 3.5.5: OpenSSL 3.5.7 CHANGES.md, 3.5.6 fix; docs/syntax_M1.md.
    if groups=='DEFAULT' and e['openssl']=='3.5.5': tuples=[sum(tuples, [])]
    return tuples


def differences(a,b):
    ta,tb=factors(a),factors(b);fa,fb=sum(ta,[]),sum(tb,[])
    common=set(fa)&set(fb);diff=[]
    if set(fa)!=set(fb):diff.append('group membership')
    if [x for x in fa if x in common]!=[x for x in fb if x in common]:diff.append('common-group order')
    same=lambda ts,x,y:any(x in t and y in t for t in ts)
    if any(same(ta,x,y)!=same(tb,x,y) for x,y in itertools.combinations(sorted(common),2)):
        diff.append('effective tuple partition')
    if a['construction']['ssl_protocols']!=b['construction']['ssl_protocols']:diff.append('enabled protocols')
    if a['openssl']!=b['openssl']:diff.append('OpenSSL build')
    if a['server_preference']['ssl_prefer_server_ciphers']!=b['server_preference']['ssl_prefer_server_ciphers']:
        diff.append('effective server preference')
    if (a['construction']['ssl_ecdh_curve']=='DEFAULT') != (b['construction']['ssl_ecdh_curve']=='DEFAULT'):
        diff.append('DEFAULT expansion syntax')
    return diff


if __name__=='__main__':
    destination=ROOT/'docs/batch2_design'
    destination.mkdir(exist_ok=True)
    data=combined()
    (destination/'combined_hypotheses.json').write_text(json.dumps(data,indent=2)+'\n')
    pairs=[{'a':a['id'],'b':b['id'],'differing_factors':differences(a,b),
            'effective_server_preference':{'a':a['server_preference']['ssl_prefer_server_ciphers'],
                                           'b':b['server_preference']['ssl_prefer_server_ciphers']}}
           for a,b in itertools.combinations(data['endpoints'],2)]
    (destination/'pair_audit.json').write_text(json.dumps(pairs,indent=2)+'\n')
