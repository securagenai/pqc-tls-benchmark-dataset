"""Generate public inventory tables from pinned repository inputs (no acquisition)."""
import json

ENDPOINT_DESCRIPTIONS={
'KX-01':'Classical key exchange control.',
'KX-02':'Hybrid and classical groups in one preference tier.',
'KX-03':'Hybrid supported, but X25519 preferred in a higher tier.',
'KX-03a':'Hybrid/classical control with group order changed within the same tier.',
'KX-04':'Hybrid-only key exchange.',
'KX-05':'Pure MLKEM768 plus classical groups; no hybrid group.',
'KX-02-t13':'Hybrid/classical control restricted to TLS 1.3.',
'PV-01':'Classical key exchange restricted to TLS 1.2.',
'RT-01':'Prefers hybrid and requests a hybrid share when needed.',
'RT-02':'Prefers P-256 and can request it through a retry.',
'RT-03-fixed':'Default groups on the fixed build; retries to hybrid under the delayed-hybrid-share offer.',
'RT-03-cve':'Default groups on the pre-fix build; accepts X25519 without retry when hybrid support is advertised but only an X25519 share is supplied.',
}
GROUPS={23:'P-256',29:'X25519',4588:'X25519MLKEM768',513:'MLKEM768'}

def tables(source):
    endpoints=[];profiles={}
    for name in ('endpoints.json','endpoints_batch2.json'):
        endpoints+=json.loads((source/'manifests'/name).read_text())['endpoints']
    for name in ('profiles.json','profiles_batch2.json'):
        profiles.update(json.loads((source/'profiles'/name).read_text())['profiles'])
    if {e['id'] for e in endpoints}!=set(ENDPOINT_DESCRIPTIONS):raise ValueError('Endpoint inventory changed; review descriptions')
    if set(profiles)!={f'P{i}' for i in range(6)}:raise ValueError('Profile inventory changed')
    ep=['| Endpoint ID | Description | Original OpenSSL | Currency OpenSSL |','|---|---|---|---|']
    for e in sorted(endpoints,key=lambda e:e['id']):ep.append(f"| {e['id']} | {ENDPOINT_DESCRIPTIONS[e['id']]} | {e['openssl']} | {'3.5.5' if e['id']=='RT-03-cve' else '3.5.9'} |")
    pp=['| Profile | Offer (groups in order; initial shares; versions) | Clients |','|---|---|---|']
    for id,p in sorted(profiles.items()):
        o=p['offer'];groups=', '.join(GROUPS[g] for g in o['supported_groups']);shares=', '.join(GROUPS[g] for g in o['key_share_groups']) or 'none (TLS 1.2 has no key_share extension)'
        clients='OpenSSL s_client + Go crypto/tls' if p.get('go') is not None else 'OpenSSL s_client only'
        pp.append(f"| {id} | {groups}; shares: {shares}; {', '.join(o['versions'])} | {clients} |")
    catalogue=json.loads((source/'eval/evidence_archives.json').read_text())['archives']
    inventory=json.loads((source/'release/archive_inventory.json').read_text())
    if set(catalogue)!=set(inventory):raise ValueError('Archive inventory differs')
    aa=['| Archive | Bytes | SHA-256 |','|---|---:|---|']
    for name,item in catalogue.items():
        record=inventory[name]
        if item['sha256']!=record['sha256'] or not isinstance(record['bytes'],int) or record['bytes']<=0:raise ValueError('Archive metadata differs')
        aa.append(f"| {name} | {record['bytes']} | `{item['sha256']}` |")
    return {'{{ENDPOINT_TABLE}}':'\n'.join(ep),'{{PROFILE_TABLE}}':'\n'.join(pp),'{{ARCHIVE_TABLE}}':'\n'.join(aa)}
