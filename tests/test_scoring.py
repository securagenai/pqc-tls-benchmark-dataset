import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from tools import run_scanners as runner
from tools.score_scanners import aggregate, grade, attribution

class TestScoringRunner(unittest.TestCase):
    def test_allowlist_before_docker_or_files(self):
        with patch.object(runner.cal, 'execute') as execute, patch.object(Path,'mkdir') as mkdir:
            for host in ('cal01.lab.test:443','example.com:443','10.211.0.2:443','kx01.lab.test:444',
                         'https://kx01.lab.test','kx01.lab.test:443 extra','KX01.lab.test:443'):
                with self.assertRaises(ValueError):runner.attempt('sslscan','KX-01',host,1,Path('/invalid'))
            execute.assert_not_called();mkdir.assert_not_called()

    def test_exact_targets_network_and_defaults(self):
        self.assertEqual(len(runner.HOSTS),6)
        for target in runner.HOSTS.values():
            for tool in runner.cal.SCANNERS:
                cmd=runner.command(tool,target,'test')
                self.assertEqual(cmd[:6],['docker','create','--network','pqclab-net','--name','test'])
                self.assertRegex(cmd[6],r'^sha256:[a-f0-9]{64}$')
                self.assertEqual(cmd[7:],[target])

    def test_reuses_tested_timeout_cleanup_and_retains_failures(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(runner.cal,'execute') as execute:
            execute.return_value={'status':'harness_timeout','elapsed_seconds':125,'timeout_seconds':125,'retries':0,'cleanup':{'inspect_exit':1}}
            result=runner.attempt('sslscan','KX-01',runner.HOSTS['KX-01'],1,Path(tmp))
            self.assertEqual(result['status'],'harness_timeout')
            self.assertEqual(execute.call_count,1)
            with self.assertRaises(FileExistsError):runner.attempt('sslscan','KX-01',runner.HOSTS['KX-01'],1,Path(tmp))
            self.assertEqual(execute.call_count,1)

    def test_cleanup_error_stops(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(runner.cal,'execute',return_value={'status':'harness_error','elapsed_seconds':0}):
            with self.assertRaises(RuntimeError):runner.attempt('sslscan','KX-01',runner.HOSTS['KX-01'],1,Path(tmp))

    def test_invalid_endpoint_or_repetition(self):
        with self.assertRaises(ValueError):runner.attempt('sslscan','RT-01',runner.HOSTS['KX-01'],1,Path('/invalid'))
        for rep in (0,4,True):
            with self.assertRaises(ValueError):runner.attempt('sslscan','KX-01',runner.HOSTS['KX-01'],rep,Path('/invalid'))

    def test_frozen_adapters_identical(self):
        self.assertTrue(runner.check_freeze())
        with patch.object(runner,'frozen_blob',return_value=b'not frozen'):
            with self.assertRaises(RuntimeError):runner.check_freeze()

    def test_dirty_tree_blocks_before_docker(self):
        with patch.object(runner.subprocess,'check_output',return_value=' M code.py\n') as command:
            with self.assertRaises(RuntimeError):runner.run_all()
            self.assertEqual(command.call_count,1)

class TestScoringRules(unittest.TestCase):
    def answer(self,value):return {'value':value,'status':'abstained' if value=='unknown' else 'claimed'}
    def test_each_grade_and_unknown_truth(self):
        self.assertEqual(grade(self.answer('yes'),'yes'),'correct')
        self.assertEqual(grade(self.answer('yes'),'no'),'wrong')
        self.assertEqual(grade(self.answer('unknown'),'no'),'abstained')
        self.assertEqual(grade(self.answer('yes'),'unknown'),'excluded')

    def test_unstable_has_no_majority_vote(self):
        result=aggregate([self.answer(x) for x in ('yes','yes','no')],'yes')
        self.assertEqual(result['status'],'unstable')
        self.assertEqual(result['repetition_scores'],['correct','correct','wrong'])
        self.assertEqual(result['answer'],['yes','yes','no'])

    def test_stable_abstention_and_evidence_noise(self):
        answers=[{**self.answer('unknown'),'evidence':[str(i)]} for i in range(3)]
        self.assertEqual(aggregate(answers,'yes')['status'],'abstained')

    def test_attribution_does_not_assume_scanner_fault(self):
        self.assertEqual(attribution({'kind':'explicit'},'', 'wrong'),'unattributed')
        self.assertEqual(attribution({'kind':'inventory_omission'},'', 'wrong'),'interpretation')
        self.assertEqual(attribution({'kind':'execution_failure'},'certificate UnknownIssuer','abstained'),'environment')
