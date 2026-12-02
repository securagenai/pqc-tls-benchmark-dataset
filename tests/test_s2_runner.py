import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from tools import run_scanners_s2 as runner

class S2RunnerTests(unittest.TestCase):
    def test_allowlist_exact_and_checked_before_side_effects(self):
        from tools.run_matrix import TARGETS
        self.assertEqual(runner.HOSTS,{k:(host+':443',container) for k,(container,host) in TARGETS.items()})
        self.assertEqual(len(runner.HOSTS),12)
        with patch.object(runner.subprocess,'run') as docker,patch.object(Path,'mkdir') as mkdir,patch.object(runner,'check_freeze') as freeze:
            for target in ('cal01.lab.test:443','cal02.lab.test:443','example.com:443','kx01.lab.test:444','https://kx01.lab.test:443','10.211.0.2:443'):
                with self.assertRaises(ValueError):runner.attempt('sslscan','KX-01',target,1,Path('/tmp'),'image')
            docker.assert_not_called();mkdir.assert_not_called();freeze.assert_not_called()

    def test_all_commands_have_explicit_scoped_networks(self):
        for ep,(target,container) in runner.HOSTS.items():
            for tool in runner.cal.SCANNERS:
                scanner,capture,offline=runner.commands(tool,ep,target,'test',Path('/tmp'),'captureid')
                self.assertEqual(scanner[scanner.index('--network')+1],'pqclab-net')
                self.assertEqual(capture[capture.index('--net')+1],'container:'+container)
                self.assertEqual(offline[offline.index('--network')+1],'none')
                self.assertEqual(scanner[-1],target)
                self.assertEqual(scanner[-2],runner.cal.SCANNERS[tool][1])

    def test_freeze_hashes_and_byte_comparison(self):
        # [P] Superseded acquisition guard must reject the authorized newer preregistration.
        with self.assertRaisesRegex(RuntimeError,'tools/score_scanners.py'):
            runner.check_freeze()
        with patch.object(Path,'read_bytes',return_value=b'changed'):
            with self.assertRaisesRegex(RuntimeError,'Frozen (input|snapshot hash) differs'):runner.check_freeze()

    def test_dirty_tree_rejected_before_docker(self):
        with patch.object(runner,'check_freeze'),patch.object(runner.subprocess,'check_output',return_value='dirty') as call:
            with self.assertRaisesRegex(RuntimeError,'Clean tree'):runner.run_all()
            self.assertEqual(call.call_count,1)

    def test_capture_cleanup_even_if_stop_times_out(self):
        with tempfile.TemporaryDirectory() as d,patch.object(runner.subprocess,'run',side_effect=subprocess.TimeoutExpired('stop',15)),patch.object(runner.cal,'cleanup',return_value={'removed':True}) as cleanup:
            with self.assertRaises(subprocess.TimeoutExpired):runner.finish_capture('cap',Path(d),{})
            cleanup.assert_called_once_with('cap')

    def test_timeout_remains_harness_result_and_all_containers_removed(self):
        def run(argv,**kwargs):return subprocess.CompletedProcess(argv,0,'','listening on eth0')
        with tempfile.TemporaryDirectory() as d,patch.object(runner,'check_freeze'),patch.object(runner.subprocess,'run',side_effect=run),patch.object(runner.cal,'execute',return_value={'status':'harness_timeout','elapsed_seconds':125,'cleanup':{'remove_exit':0}}),patch.object(runner.cal,'cleanup',return_value={'remove_exit':0}) as cleanup,patch.object(runner,'parse_capture',return_value={'connections':[]}),patch.object(runner.time,'sleep'):
            # Synthetic execution helper preserves partial raw files as the real cal.execute does.
            def execute(argv,name,out):
                (out/'stdout.txt').write_text('partial');(out/'stderr.txt').write_text('')
                (out/'traffic.pcap').write_bytes(b'pcap')
                return {'status':'harness_timeout','elapsed_seconds':125,'cleanup':{'remove_exit':0}}
            with patch.object(runner.cal,'execute',side_effect=execute):
                meta=runner.attempt('sslscan','KX-01','kx01.lab.test:443',1,Path(d),'capture')
            self.assertEqual(meta['status'],'harness_timeout');self.assertEqual(cleanup.call_count,2)
