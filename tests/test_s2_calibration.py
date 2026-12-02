import ast
from pathlib import Path
import unittest
from unittest.mock import patch
from tools import run_calibration_s2 as runner
from tools.run_matrix import TARGETS

class TestS2Calibration(unittest.TestCase):
    def test_all_scored_targets_rejected_before_docker_or_files(self):
        with patch.object(runner.cal,'execute') as execute,patch.object(Path,'mkdir') as mkdir:
            for host in [v[1]+':443' for v in TARGETS.values()]+['example.com:443','cal02.lab.test:444','https://cal02.lab.test:443']:
                with self.assertRaises(ValueError):runner.run('sslscan',host)
            execute.assert_not_called();mkdir.assert_not_called()

    def test_explicit_network_and_two_allowed_targets(self):
        for tool in runner.cal.SCANNERS:
            for host in runner.TARGETS.values():
                cmd=runner.command(tool,host,'test');self.assertEqual(cmd[:4],['docker','create','--network','pqclab-net']);self.assertEqual(cmd[-1],host)
        # Check the whole module that actually supplied the command implementation.
        implementation = Path(runner.command.__code__.co_filename)
        tree = ast.parse(implementation.read_text())
        docker=[n for n in ast.walk(tree) if isinstance(n,ast.List) and len(n.elts)>1 and all(isinstance(x,ast.Constant) for x in n.elts[:2]) and [x.value for x in n.elts[:2]] in (['docker','create'],['docker','run'])]
        self.assertEqual(len(docker),1);self.assertEqual([x.value for x in docker[0].elts[:4]],['docker','create','--network','pqclab-net'])

    def test_cal02_distinct_and_unpublished(self):
        config=Path('lab/configs/cal02/nginx.conf').read_text()
        self.assertIn('secp384r1/MLKEM1024:',config)
        compose=Path('lab/docker-compose.yml').read_text().split('  ep-cal02:\n')[1].split('\n  ep-cal01:')[0]
        self.assertIn('pull_policy: never',compose);self.assertNotIn('build:',compose);self.assertNotIn('ports:',compose)
