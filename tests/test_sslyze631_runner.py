from pathlib import Path
import unittest
from unittest.mock import patch
from tools import run_calibration_631 as runner
from tools.run_matrix import TARGETS

class Runner631Tests(unittest.TestCase):
    def test_only_two_calibration_hosts_before_any_side_effect(self):
        with patch.object(runner.subprocess,'run') as docker,patch.object(Path,'mkdir') as mkdir:
            for host in [v[1]+':443' for v in TARGETS.values()]+['example.com:443','cal01.lab.test:444','10.211.0.8:443']:
                with self.assertRaises(ValueError):runner.run('sslyze@6.3.1',host,1)
            docker.assert_not_called();mkdir.assert_not_called()
    def test_explicit_network_and_default_invocation(self):
        for target in runner.TARGETS.values():
            cmd=runner.command('sslyze@6.3.1',target,'name')
            self.assertEqual(cmd[:6],['docker','create','--network','pqclab-net','--name','name'])
            self.assertEqual(cmd[7:],[target])
            cap=runner.capture_command(target,'cap',Path('/tmp'))
            self.assertIn('container:ep-cal01' if target.startswith('cal01') else 'container:ep-cal02',cap)
        offline=runner.offline_command(Path('/tmp'))
        self.assertEqual(offline[offline.index('--network')+1],'none')
    def test_version_is_not_in_scoring_registry(self):
        from tools.run_calibration import SCANNERS
        self.assertNotIn('sslyze@6.3.1',SCANNERS)
        self.assertEqual(SCANNERS['sslyze'][0],'6.1.0')
        self.assertEqual(runner.cal.TIMEOUT_SECONDS,125)
    def test_invalid_version_or_repetition_rejected(self):
        with self.assertRaises(ValueError):runner.command('sslyze','cal01.lab.test:443','x')
        for rep in (0,4,True):
            with self.assertRaises(ValueError):runner.run('sslyze@6.3.1','cal01.lab.test:443',rep)
    def test_capture_cleanup_on_interruption(self):
        import tempfile,subprocess
        with tempfile.TemporaryDirectory() as d,patch.object(runner.cal,'ROOT',Path(d)),patch.object(runner.subprocess,'check_output',return_value='test'),patch.object(runner.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','listening on eth0')),patch.object(runner.cal,'execute',side_effect=KeyboardInterrupt),patch.object(runner.cal,'cleanup',return_value={'removed':True}) as cleanup:
            with self.assertRaises(KeyboardInterrupt):runner.run('sslyze@6.3.1','cal01.lab.test:443',1)
            cleanup.assert_called_once()
