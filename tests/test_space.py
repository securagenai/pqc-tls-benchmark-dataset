from collections import Counter
import json
from pathlib import Path
import re
import tempfile
import unittest

from tools.build_space import generate

ROOT=Path(__file__).resolve().parents[1]
ACCURACY={'hybrid_supported','pq_pure_supported','tls12_handshake_succeeds','tls13_handshake_succeeds'}


class SpaceTest(unittest.TestCase):
    def test_regeneration_and_every_displayed_total(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            generate(out)
            for name in ('index.html','README.md'):
                self.assertEqual((out/name).read_bytes(),(ROOT/'space'/name).read_bytes())
        page=(ROOT/'space/index.html').read_text()
        data=json.loads(re.search(r'<script id="data" type="application/json">(.*?)</script>',page,re.S)[1])
        def read(name):return json.loads((ROOT/name).read_bytes())
        inputs=[
            ('primary',read('eval/scores_B1/scores_v31_B1.json')['rows']+read('eval/analyses/exit_sensitivity.json')['rows']),
            ('newer',read('eval/newer_versions_20261118/supplementary_result.json')['rows']),
            ('november',read('eval/pqaudit_030/results.json')['rows']),
            ('december',read('eval/release_versions_202612/supplementary_result.json')['rows'])]
        for record in read('docs/supplements/currency_results.json'):
            path=ROOT/record['source']
            rows=read(record['source'])['rows'] if path.exists() else record['rows']
            inputs.append(('currency-sslyze' if 'sslyze631' in record['source'] else 'currency',rows))
        expected={}
        totals={}
        for study,rows in inputs:
            for r in rows:
                tool=r.get('scanner','pqaudit')
                ident='/'.join([study,tool,r.get('configuration','default')])
                key='|'.join([r.get('rule','primary'),ident,r['policy']])
                slot=(r['endpoint'],r['question'])
                grid=expected.setdefault(key,{})
                self.assertNotIn(slot,grid)
                grid[slot]=[r['answer'],r['status']]
                if r['question'] in ACCURACY:
                    totals.setdefault(key,Counter())[r['status']]+=1
        strict_retained = {key.split('|')[1]: counts['correct'] for key, counts in totals.items()
                           if key.startswith('retain_completed|') and key.endswith('|strict')}
        self.assertEqual(data['strict_retained'], strict_retained)
        from tools.results_overview import RETAIN_COLUMN, TABLE_NOTE, TESTSSL_NOTE
        self.assertIn(RETAIN_COLUMN, page)
        self.assertIn(TABLE_NOTE, page)
        self.assertIn(TESTSSL_NOTE, page.split('<h2 id="h-scope">')[1].split('</section>')[0])
        self.assertEqual(set(expected),set(data['cells']))
        addresses=[(e,q) for e in data['endpoints'] for q in data['questions']]
        for key,cells in data['cells'].items():
            self.assertEqual([expected[key][address] for address in addresses],cells)
            counts=Counter(c[1] for (_,q),c in zip(addresses,cells) if q in ACCURACY)
            self.assertEqual((counts,counts.total()),(totals[key],48))
        self.assertEqual(set(data['studies']['latest']['configs']),{
            'newer/sslscan/default','december/sslyze/default','december/testssl.sh/default',
            'december/pqaudit/default','december/pqaudit/ca-file'})
        self.assertEqual(set(data['studies']),{'latest',*(study for study,_ in inputs)})
