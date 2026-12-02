"""Reconcile all archived scanner TCP connections and first-ClientHello variants."""
import json,hashlib,argparse
from pathlib import Path
from tools.evidence import verified_run
from collections import Counter

def audit(root):
    run=verified_run(root,'s2b-final.tar.gz')
    historical=json.loads((root/'runs/s2b/offers.json').read_text());out={}
    if set(historical)!={'sslscan','sslyze','testssl.sh','pqaudit'}:raise ValueError('Expected four scanners')
    for tool,old in historical.items():
        counts=Counter();variants=Counter();unlisted=[]
        captures=sorted((run/'raw').glob(tool+'@*/*/rep*/connections.json'))
        if len(captures)!=36:raise ValueError('Expected 36 captures per scanner')
        for p in captures:
            data=json.loads(p.read_text());assert hashlib.sha256((p.parent/'traffic.pcap').read_bytes()).hexdigest()==data['pcap_sha256']
            for c in data['connections']:
                counts['total']+=1;hs=c.get('client_hellos',[])
                reason='parse_error' if c.get('parse_error') else 'no_parsed_clienthello' if not hs else None
                if reason:
                    counts[reason]+=1;unlisted.append(dict(connection_id=c['connection_id'],reason=reason,evidence=str(p.relative_to(root))));continue
                counts['listed']+=1;h=hs[0]
                if 'TLSv1.3' not in h.get('supported_versions',[]):counts['listed_without_TLS13_offer']+=1
                key=json.dumps([h.get('supported_groups',[]),h.get('key_share_groups',[]),h.get('supported_versions',[]),h.get('legacy_version')])
                variants[key]+=1
        expected=Counter({json.dumps([v['groups'],v['shares'],v['versions'],v['legacy_version']]):v['count'] for v in old['variants']})
        assert variants==expected and counts['total']==old['connections']
        assert counts['total']==counts['listed']+len(unlisted)
        out[tool]=dict(counts=dict(counts),historical_variants_identical=True,variants=[dict(offer=json.loads(k),count=v) for k,v in sorted(variants.items())],unlisted=unlisted)
    if sum(r['counts']['total'] for r in out.values())!=27387:raise ValueError('Connection count differs')
    return out

def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    with a.output.open('x') as f:json.dump(audit(Path.cwd()),f,indent=2);f.write('\n')
if __name__=='__main__':main()
