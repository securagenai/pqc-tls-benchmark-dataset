import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tools import run_sslyze631 as runner
from tools.score_sslyze631 import compare
from tools.parse_scanner_v3 import QUESTIONS

class Scoring631Tests(unittest.TestCase):
    def test_only_twelve_exact_hosts_before_docker(self):
        self.assertEqual(len(runner.HOSTS),12)
        for target in ('cal01.lab.test:443','cal02.lab.test:443','example.org:443','kx01.lab.test:444'):
            with patch.object(runner.subprocess,'run',side_effect=AssertionError('Docker invoked')):
                with self.assertRaises(ValueError):runner.attempt('sslyze','KX-01',target,1,Path('/tmp/no'),runner.CAPTURE)
        for ep,(target,_) in runner.HOSTS.items():runner.validate(ep,target)
    def test_separate_registry_and_explicit_networks(self):
        from tools.run_calibration import SCANNERS
        self.assertEqual(SCANNERS['sslyze'][0],'6.1.0')
        self.assertEqual(runner.SCANNERS['sslyze'][0],'6.3.1')
        a,b,c=runner.commands('sslyze','KX-01','kx01.lab.test:443','test',Path('/tmp/test'),runner.CAPTURE)
        self.assertEqual(a[a.index('--network')+1],'pqclab-net')
        self.assertEqual(b[b.index('--net')+1],'container:ep-kx01')
        self.assertEqual(c[c.index('--network')+1],'none')
        with self.assertRaises(ValueError):runner.commands('sslscan','KX-01','kx01.lab.test:443','test',Path('/tmp/test'),runner.CAPTURE)
    def test_freeze_and_tamper_rejection(self):
        runner.check_freeze()
        with patch.object(runner,'digest',return_value='wrong'):
            with self.assertRaises(RuntimeError):runner.check_freeze()
    def test_dirty_tree_rejected_before_docker(self):
        with patch.object(runner.subprocess,'check_output',return_value=' M test') as proc:
            with self.assertRaisesRegex(RuntimeError,'Clean tree'):runner.run_all()
            self.assertEqual(proc.call_count,1)
    def test_comparison_catches_answer_status_and_missing_cells(self):
        rows=[{'scanner':'sslyze','endpoint':ep,'question':q,'policy':p,'answer':'unknown','status':'abstained'} for ep in runner.HOSTS for q in QUESTIONS for p in ('strict','lenient')]
        self.assertEqual(len(compare(rows,rows)),168)
        for field,value in (('answer','no'),('status','derived')):
            changed=copy.deepcopy(rows);changed[0][field]=value
            self.assertEqual(sum(not r['identical'] for r in compare(changed,rows)),1)
        with self.assertRaises(RuntimeError):compare(rows[:-1],rows)
    def test_shared_timeout_cleanup_and_connection_assessment(self):
        from tools import run_calibration
        from tools.score_sslyze631 import assess
        from tools.score_scanners_s2 import assess as frozen_assess
        self.assertIs(runner.cal.execute,run_calibration.execute)
        self.assertEqual(runner.cal.TIMEOUT_SECONDS,125)
        self.assertIs(assess,frozen_assess)
