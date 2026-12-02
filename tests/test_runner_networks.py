import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class TestRunnerNetworks(unittest.TestCase):
    def test_every_docker_run_has_the_required_explicit_network(self):
        tree = ast.parse((ROOT / 'tools/run_matrix.py').read_text())
        runs = [n for n in ast.walk(tree) if isinstance(n, ast.List)
                and len(n.elts) >= 2 and all(isinstance(x, ast.Constant) for x in n.elts[:2])
                and [x.value for x in n.elts[:2]] == ['docker', 'run']]
        self.assertEqual(len(runs), 4)
        networks = []
        for run in runs:
            flags = [i for i, n in enumerate(run.elts) if isinstance(n, ast.Constant)
                     and n.value in ('--network', '--net')]
            self.assertEqual(len(flags), 1)
            value = run.elts[flags[0] + 1]
            if isinstance(value, ast.Name):
                self.assertEqual(value.id, 'NET')
                networks.append('client')
            elif isinstance(value, ast.JoinedStr):
                self.assertEqual(value.values[0].value, 'container:')
                self.assertEqual(ast.unparse(value.values[1].value), "ep['container']")
                networks.append('capture')
            else:
                self.assertEqual(value.value, 'none')
                networks.append('offline')
        self.assertCountEqual(networks, ['client', 'client', 'capture', 'offline'])
        assignment = next(n for n in tree.body if isinstance(n, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == 'NET' for t in n.targets))
        self.assertEqual(assignment.value.value, 'pqclab-net')
        self.assertNotRegex((ROOT / 'Makefile').read_text(), r'\bdocker\s+run\b')

    def test_scanners_use_internal_network_and_only_calibration_target(self):
        from tools import run_calibration as cal
        for scanner in cal.SCANNERS:
            argv = cal.command(scanner)
            self.assertEqual(argv[:4], ['docker', 'create', '--network', 'pqclab-net'])
            self.assertEqual(argv[4:6], ['--name', 'pqclab-calibration'])
            self.assertRegex(argv[6], r'^sha256:[a-f0-9]{64}$')
            self.assertEqual(argv[7:], ['cal01.lab.test:443'])
        tree = ast.parse((ROOT / 'tools/run_calibration.py').read_text())
        creates = [n for n in ast.walk(tree) if isinstance(n, ast.List)
                   and len(n.elts) >= 2 and all(isinstance(x, ast.Constant) for x in n.elts[:2])
                   and [x.value for x in n.elts[:2]] in (['docker', 'run'], ['docker', 'create'])]
        self.assertEqual(len(creates), 1)
        self.assertEqual([x.value for x in creates[0].elts[:4]], ['docker', 'create', '--network', 'pqclab-net'])

    def test_calibration_is_separate_and_has_no_new_build(self):
        text = (ROOT / 'lab/docker-compose.yml').read_text()
        body = text.split('  ep-cal01:\n')[1].split('\n  # Tool images')[0]
        self.assertIn('profiles: ["calibration"]', body)
        self.assertIn('pull_policy: never', body)
        self.assertIn('./cal-certs:/certs:ro', body)
        self.assertNotIn('build:', body)
        self.assertNotIn('ports:', body)
        config = (ROOT / 'lab/configs/cal01/nginx.conf').read_text()
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', config)
        self.assertIn('ssl_ecdh_curve DEFAULT;', config)

    def test_scoring_container_creation_is_explicitly_internal(self):
        tree = ast.parse((ROOT/'tools/run_scanners.py').read_text())
        creates = [n for n in ast.walk(tree) if isinstance(n, ast.List)
                   and len(n.elts)>=2 and all(isinstance(x,ast.Constant) for x in n.elts[:2])
                   and [x.value for x in n.elts[:2]] in (['docker','create'], ['docker','run'])]
        self.assertEqual(len(creates),1)
        self.assertEqual([x.value for x in creates[0].elts[:4]],['docker','create','--network','pqclab-net'])
