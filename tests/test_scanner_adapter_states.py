import json
from pathlib import Path
import unittest
from tools.parse_scanner import normalize

ROOT = Path(__file__).resolve().parents[1]

class TestScannerFixtureStates(unittest.TestCase):
    def check_state(self, tool, state):
        rows = json.loads((ROOT / 'tests/fixtures/scanners_v2' / f'{tool}.json').read_text())
        f = next(row for row in rows if row['state'] == state)
        self.assertEqual(f['provenance'], 'synthetic')
        result = normalize(tool, f['raw'], f['execution_status'])
        strict, lenient = [result['interpretations'][p] for p in ('strict', 'lenient')]
        if state == 'hybrid_detected':
            for out in (strict, lenient): self.assertEqual(out['hybrid_supported']['value'], 'yes')
        elif state == 'explicit_negative':
            for out in (strict, lenient): self.assertEqual(out[f['question']]['value'], 'no')
        elif state in ('timeout', 'failed_execution'):
            for out in (strict, lenient):
                self.assertTrue(all(a['status'] == 'abstained' and a['kind'] == 'execution_failure' for a in out.values()))
        elif state in ('field_absent', 'unsupported'):
            for out in (strict, lenient):
                self.assertEqual(out['hybrid_supported']['status'], 'abstained')
                self.assertEqual(out['hybrid_supported']['kind'], 'absent' if state == 'field_absent' else 'unsupported')
        elif state == 'inventory_omission':
            if tool == 'pqaudit':
                self.assertEqual(strict['hybrid_supported']['status'], 'abstained')
                self.assertEqual(result['interpretation_sensitive_questions'], [])
            else:
                self.assertEqual(strict['hybrid_supported']['value'], 'no')
                self.assertEqual(lenient['hybrid_supported']['value'], 'unknown')
                self.assertEqual(strict['retry_behaviour']['value'], 'not_applicable')
                self.assertEqual(lenient['retry_behaviour']['value'], 'unknown')
                self.assertIn('hybrid_supported', result['interpretation_sensitive_questions'])

    def test_real_v2_outputs_under_both_interpretations(self):
        versions = {'sslscan':'2.2.3','sslyze':'6.1.0','testssl.sh':'3.2.5','pqaudit':'0.2.0'}
        for tool, version in versions.items():
            with self.subTest(tool=tool):
                folder = ROOT / 'scanners' / f'{tool}@{version}' / 'calibration-v2'
                meta = json.loads((folder/'invocation.json').read_text())
                raw = (folder/'stdout.txt').read_text()
                result = normalize(tool, raw, meta['status'])
                strict, lenient = [result['interpretations'][p] for p in ('strict','lenient')]
                if tool == 'pqaudit':
                    self.assertTrue(all(a['status']=='abstained' for a in strict.values()))
                    self.assertIn('UnknownIssuer', raw)
                elif tool == 'sslyze':
                    self.assertEqual(strict['hybrid_supported']['value'], 'no')
                    self.assertEqual(lenient['hybrid_supported']['value'], 'unknown')
                    self.assertEqual(strict['tls13_supported']['value'], 'yes')
                else:
                    self.assertEqual(strict['hybrid_supported']['value'], 'yes')
                    self.assertEqual(lenient['hybrid_supported']['value'], 'yes')

for tool in ('sslscan', 'sslyze', 'testssl.sh', 'pqaudit'):
    for state in ('hybrid_detected','explicit_negative','field_absent','unsupported','timeout','failed_execution','inventory_omission'):
        def test(self, tool=tool, state=state): self.check_state(tool, state)
        setattr(TestScannerFixtureStates, f'test_{tool.replace(".", "_")}_{state}', test)
