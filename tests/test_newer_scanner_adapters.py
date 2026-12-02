"""[X] Calibration-only checks for the supplementary adapters, before scored acquisition."""
import unittest
from pathlib import Path
from tools.newer_scanner_adapters import normalize, primary
from tools.parse_scanner_v3 import normalize as v31, QUESTIONS
ROOT=Path(__file__).resolve().parents[1]
VERSIONS={'sslscan':'2.2.4','testssl.sh':'3.3dev-3edc35192d98','sslyze':'dev-54016721bd60'}
def raw(tool,ep='CAL-01'):
    return (ROOT/'scanners'/f'{tool}@{VERSIONS[tool]}'/'calibration'/ep/'rep1/stdout.txt').read_text()
class NewerAdapters(unittest.TestCase):
    def test_unchanged_scanner_grammars(self):
        for tool in ('sslscan','testssl.sh'):
            for ep in ('CAL-01','CAL-02'):
                for status in ('completed','scanner_nonzero','harness_timeout'):
                    self.assertEqual(primary(tool,raw(tool,ep),status),v31(tool,raw(tool,ep),status))
    def test_sslyze_native_positive_and_explicit_rejections(self):
        for ep,pure in [('CAL-01','no'),('CAL-02','yes')]:
            n=normalize('sslyze',raw('sslyze',ep),'scanner_nonzero',1)
            for policy in ('strict','lenient'):
                a=n['interpretations'][policy]
                self.assertEqual(tuple(a),QUESTIONS)
                self.assertEqual(a['hybrid_supported']['value'],'yes')
                self.assertEqual(a['pq_pure_supported']['value'],pure)
                self.assertEqual(a['pq_pure_supported']['kind'],'explicit')
                self.assertEqual(a['tls12_handshake_succeeds']['value'],'yes')
                self.assertEqual(a['tls13_handshake_succeeds']['value'],'yes')
    def test_no_group_inference_from_certificate_or_other_section(self):
        source=raw('sslyze').replace('* Supported Groups:','* Unrelated information:')
        a=normalize('sslyze',source,'scanner_nonzero',1)['interpretations']['strict']
        self.assertEqual(a['hybrid_supported']['value'],'unknown')
        self.assertEqual(a['pq_pure_supported']['value'],'unknown')
    def test_footer_missing_and_timeouts_are_not_retained(self):
        source=raw('sslyze').replace('SCANS COMPLETED IN','NOT COMPLETED')
        for text,status in [(source,'scanner_nonzero'),(raw('sslyze'),'harness_timeout')]:
            a=normalize('sslyze',text,status,1)['interpretations']['strict']
            self.assertTrue(all(x['value']=='unknown' for x in a.values()))
    def test_symmetric_exit_rules_and_partial_sections(self):
        for tool in VERSIONS:
            a=normalize(tool,raw(tool),'scanner_nonzero',1,'discard_nonzero')['interpretations']['strict']
            self.assertTrue(all(x['value']=='unknown' for x in a.values()))
        for tool in ('testssl.sh','sslyze'):
            a=normalize(tool,raw(tool),'scanner_nonzero',1,'retain_completed')['interpretations']['strict']
            self.assertEqual(a['hybrid_supported']['value'],'yes')
        source=raw('sslyze').replace('Supported Post-Quantum groups:', 'ERROR Supported Post-Quantum groups:')
        a=normalize('sslyze',source,'scanner_nonzero',1,'retain_completed')['interpretations']['strict']
        self.assertEqual(a['hybrid_supported']['kind'],'execution_failure')
    def test_inventory_omission_still_differs_by_policy(self):
        source=raw('sslyze').replace('Rejected Post-Quantum groups:', 'Unmapped diagnostic:')
        n=normalize('sslyze',source,'scanner_nonzero',1)
        self.assertEqual(n['interpretations']['strict']['pq_pure_supported']['value'],'no')
        self.assertEqual(n['interpretations']['lenient']['pq_pure_supported']['value'],'unknown')
