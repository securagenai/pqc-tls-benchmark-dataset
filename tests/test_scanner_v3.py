from tools.evidence import verified_run
import ast
import json
from pathlib import Path
import unittest
from tools.parse_scanner_v3 import normalize,QUESTIONS
from tools.run_scanners import check_freeze
from tools.run_calibration import SCANNERS

class TestV3States(unittest.TestCase):
    def check(self,fixture):
        result=normalize(fixture['tool'],fixture['raw'],fixture['execution_status'])
        for policy in ('strict','lenient'):
            answer=result['interpretations'][policy][fixture['question']]
            self.assertEqual(answer['value'],fixture['expected_value'])
            self.assertEqual(answer['kind'],fixture['expected_kind'])
            if answer['kind']=='derived':self.assertEqual(answer['status'],'derived')

    def test_all_s1_archived_answers_unchanged(self):
        if not all(Path(p).exists() for p in ['runs/s1c/scores.json']):
            self.skipTest("Archived evidence absent; run make fetch-evidence SOURCE=<archive directory>")
        self.assertTrue(check_freeze())
        stored=json.loads(Path('runs/s1c/scores.json').read_text())['runs']
        self.assertEqual(len(stored),72)
        for r in stored:
            path=Path(r['evidence']);meta=json.loads(path.read_text())
            current=normalize(r['scanner'],(path.parent/'stdout.txt').read_text(),meta['status'])
            self.assertEqual(current['s1'],r['normalized'])
        for path in (verified_run(Path.cwd(),'s1c_rescore.tar.gz')/'calibration_rescore').glob('*.json'):
            old=json.loads(path.read_text());source=Path(old['source']);meta=json.loads(source.read_text());tool=source.parent.parent.name.split('@')[0]
            status=meta.get('status','completed' if meta.get('exit_code')==0 else 'scanner_nonzero')
            new=normalize(tool,(source.parent/'stdout.txt').read_text(),status)['s1']
            self.assertEqual(new['interpretations'],old['interpretations'])

    def test_inventory_does_not_claim_preference_hrr_or_pure_from_hybrid(self):
        raw=' KEMs offered X25519MLKEM768'
        r=normalize('testssl.sh',raw,'completed')
        self.assertEqual(r['interpretations']['strict']['pq_pure_supported']['value'],'no')
        self.assertEqual(r['interpretations']['lenient']['pq_pure_supported']['value'],'unknown')
        for out in r['interpretations'].values():
            self.assertEqual(out['browser_like_outcome']['kind'],'absent')
            self.assertEqual(out['classical_forced_by_hrr']['kind'],'absent')
            self.assertEqual(out['retry_behaviour']['kind'],'derived')

    def test_adapter_normalization_has_no_truth_or_file_access(self):
        from tools import parse_scanner_v3 as v3
        import inspect
        body='\n'.join(inspect.getsource(getattr(v3,n)) for n in ('normalize','inventory','target_json','answer','derived'))
        for forbidden in ('open(','.read_text','ground_truth','manifest','labels.jsonl','cal01','cal02'):
            self.assertNotIn(forbidden,body)

for tool in SCANNERS:
    fixtures=json.loads((Path('tests/fixtures/scanners_v3')/(tool+'.json')).read_text())
    for fixture in fixtures:
        def test(self,fixture=fixture):self.check(fixture)
        setattr(TestV3States,'test_'+tool.replace('.','_')+'_'+fixture['question']+'_'+fixture['state'],test)

class TestV3Calibration(unittest.TestCase):
    pass

for tool,(version,_) in SCANNERS.items():
    for cal in ('CAL-01','CAL-02'):
        def test(self,tool=tool,version=version,cal=cal):
            import hashlib
            path=Path('scanners')/(tool+'@'+version)/'s2-calibration'/cal
            meta=json.loads((path/'invocation.json').read_text())
            raw=(path/'stdout.txt').read_text()
            self.assertEqual(hashlib.sha256((path/'stdout.txt').read_bytes()).hexdigest(),meta['sha256']['stdout.txt'])
            self.assertEqual(meta['cleanup']['remove_exit'],0)
            self.assertNotEqual(meta['cleanup']['inspect_exit'],0)
            self.assertLess(meta['elapsed_seconds'],125)
            result=normalize(tool,raw,meta['status'])
            self.assertEqual(result,json.loads((path/'normalized_v3.json').read_text()))
            for policy,out in result['interpretations'].items():
                self.assertEqual(out['retry_behaviour']['kind'],'derived')
                self.assertIn(out['browser_like_outcome']['kind'],('derived','absent','execution_failure'))
                if tool=='pqaudit':
                    self.assertIn('UnknownIssuer',raw)
                    self.assertTrue(all(a['value']=='unknown' for a in out.values()))
                else:
                    self.assertEqual(out['tls12_handshake_succeeds']['value'],'yes')
                    self.assertEqual(out['tls13_handshake_succeeds']['value'],'yes')
                    self.assertEqual(out['classical_forced_by_hrr']['kind'],'absent')
                    if tool=='sslyze':
                        self.assertEqual(out['hybrid_supported']['value'],'no' if policy=='strict' else 'unknown')
                    else:
                        self.assertEqual(out['hybrid_supported']['value'],'yes')
                        self.assertEqual(out['pq_pure_supported']['value'],'yes' if cal=='CAL-02' else 'no' if policy=='strict' else 'unknown')
        setattr(TestV3Calibration,'test_'+tool.replace('.','_')+'_'+cal.replace('-','_'),test)
