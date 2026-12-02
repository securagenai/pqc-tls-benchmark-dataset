import hashlib
import json
from pathlib import Path
import unittest
from tools.parse_sslyze631 import normalize
from tools.parse_scanner_v3 import QUESTIONS
from tools.parse_scanner_v32 import normalize as old
from tools.scanner_connections import claim_gate,parse_capture

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/fixtures/sslyze631'
CAL=ROOT/'scanners/sslyze@6.3.1/calibration'

class Adapter631States(unittest.TestCase):
    def test_six_states_for_every_question(self):
        fixtures=json.loads((FIX/'states.json').read_text())
        self.assertEqual(len(fixtures),42)
        for q in QUESTIONS:
            self.assertEqual({f['state'] for f in fixtures if f['question']==q}, {'positive','negative','absent','unsupported','timeout','nonzero_completed_sections'})
    def test_completed_policy_heading_with_error_section(self):
        raw=(CAL/'CAL-01/rep1/stdout.txt').read_text()
        result=normalize(raw,'scanner_nonzero')
        self.assertTrue(result['completed_policy_marker'])
        self.assertEqual(result['execution_status'],'scanner_nonzero')
        self.assertEqual(result['interpretations']['strict']['classical_forced_by_hrr']['kind'],'absent')
        raw=raw.replace('Supported curves:','ERROR: curves scan incomplete\n Supported curves:')
        self.assertEqual(normalize(raw,'scanner_nonzero')['interpretations']['strict']['hybrid_supported']['kind'],'execution_failure')
    def test_absent_completion_and_harness_failures_cannot_be_rescued(self):
        raw=(CAL/'CAL-01/rep1/stdout.txt').read_text()
        for status in ('harness_timeout','harness_interrupted','harness_error'):
            r=normalize(raw,status)
            self.assertFalse(r['completed_policy_marker'])
            self.assertTrue(all(a['value']=='unknown' for a in r['interpretations']['strict'].values()))
        self.assertFalse(normalize(raw.replace('SCANS COMPLETED IN','NO COMPLETION'),'scanner_nonzero')['completed_policy_marker'])
    def test_grammar_and_connection_gate_have_no_truth_inputs(self):
        text=(ROOT/'tools/parse_sslyze631.py').read_text()
        for forbidden in ('open(','.read_text','ground_truth','cal01','cal02','endpoint_id'):
            self.assertNotIn(forbidden,text)
        raw=(CAL/'CAL-01/rep1/stdout.txt').read_text();capture=json.loads((CAL/'CAL-01/rep1/connections.json').read_text())
        result=normalize(raw,'scanner_nonzero')
        self.assertFalse(claim_gate(result['interpretations']['strict']['browser_like_outcome'],raw,capture)['eligible'])
    def test_only_compliance_heading_changes_question_interpretation(self):
        for p in CAL.glob('*/rep*/stdout.txt'):
            raw=p.read_text()
            # Synthetic old heading proves grammar equivalence; original evidence is not changed.
            expected=old('sslyze',raw.replace('COMPLIANCE AGAINST TLS CONFIGURATION','COMPLIANCE AGAINST MOZILLA'),'scanner_nonzero')
            self.assertEqual(normalize(raw,'scanner_nonzero')['interpretations'],expected['interpretations'])

for fixture in json.loads((FIX/'states.json').read_text()):
    def case(self,f=fixture):
        result=normalize(f['raw'],f['execution_status'])
        for policy in ('strict','lenient'):
            a=result['interpretations'][policy][f['question']]
            self.assertEqual((a['value'],a['kind']),(f['expected_value'],f['expected_kind']))
    setattr(Adapter631States,'test_'+fixture['question']+'_'+fixture['state'],case)

class Calibration631Tests(unittest.TestCase):
    def test_all_six_real_captures_hashes_and_cleanup(self):
        paths=list(CAL.glob('*/rep*/invocation.json'));self.assertEqual(len(paths),6)
        for p in paths:
            m=json.loads(p.read_text());folder=p.parent
            self.assertIn(m['target'],('cal01.lab.test:443','cal02.lab.test:443'))
            self.assertEqual(m['exit_code'],1);self.assertEqual(m['status'],'scanner_nonzero')
            self.assertEqual(m['retries'],0);self.assertLess(m['elapsed_seconds'],125)
            self.assertEqual(m['git_status'],'')
            for key in ('cleanup','capture_cleanup'):self.assertEqual(m[key]['remove_exit'],0);self.assertEqual(m[key]['inspect_exit'],1)
            for name,sha in m['sha256'].items():self.assertEqual(hashlib.sha256((folder/name).read_bytes()).hexdigest(),sha)
            raw=(folder/'stdout.txt').read_text();n=normalize(raw,m['status'])
            self.assertEqual(n,json.loads((folder/'normalized_frozen.json').read_text()))
            capture=parse_capture(folder/'traffic.pcap')
            self.assertEqual(capture,json.loads((folder/'connections.json').read_text()))
            self.assertTrue(capture['connections'])
            for policy,a in n['interpretations'].items():
                self.assertEqual(a['hybrid_supported']['value'],'no' if policy=='strict' else 'unknown')
                self.assertEqual(a['pq_pure_supported']['value'],'no' if policy=='strict' else 'unknown')
                for q in ('browser_like_outcome','classical_forced_by_hrr'):self.assertFalse(claim_gate(a[q],raw,capture)['eligible'])
    def test_curve_lines_match_historical_calibration_not_ground_truth(self):
        for cal in ('CAL-01','CAL-02'):
            oldraw=(ROOT/'scanners/sslyze@6.1.0/s2-calibration-v31'/cal/'stdout.txt').read_text()
            curve=lambda raw:next(l.strip() for l in raw.splitlines() if 'Supported curves:' in l)
            for rep in (1,2,3):self.assertEqual(curve((CAL/cal/f'rep{rep}/stdout.txt').read_text()),curve(oldraw))

class Freeze631Tests(unittest.TestCase):
    def test_frozen_source_and_followup_record_hashes(self):
        from tools.frozen import blob
        from unittest.mock import patch
        inputs=json.loads((ROOT/'eval/sslyze631_frozen_inputs.json').read_text())
        self.assertFalse(inputs['scoring_authorized'])
        with patch('tools.frozen.subprocess.check_output',side_effect=AssertionError('No Git needed')):
            for line in (ROOT/inputs['adapter_manifest']).read_text().splitlines():
                sha,name=line.split('  ',1)
                self.assertEqual(hashlib.sha256(blob(inputs['freeze_commit'],name)).hexdigest(),sha)
                if name!='docs/preregistration_S2.md':self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),sha)
        p=inputs['preregistration']
        self.assertEqual(hashlib.sha256((ROOT/p['file']).read_bytes()).hexdigest(),p['sha256'])
