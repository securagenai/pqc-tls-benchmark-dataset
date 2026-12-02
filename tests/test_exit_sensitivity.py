import unittest
from tools.analyze_exit_sensitivity import interpret
class ExitSensitivityTests(unittest.TestCase):
    def test_discard_nonzero_for_every_tool(self):
        for tool in ('sslscan','sslyze','testssl.sh','pqaudit'):
            a=interpret(tool,'Supported curves: X25519\n','scanner_nonzero',1,'discard_nonzero')
            for answers in a['interpretations'].values():
                self.assertEqual(answers['hybrid_supported']['kind'],'execution_failure')
    def test_zero_exit_not_automatically_success(self):
        a=interpret('sslyze','ERROR: discarding scan.','completed',0,'retain_completed')
        self.assertEqual(a['interpretations']['strict']['hybrid_supported']['value'],'unknown')
    def test_invalid_rule_rejected(self):
        with self.assertRaises(ValueError):interpret('sslscan','','completed',0,'unknown')
