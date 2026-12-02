from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

class TestBuildLayout(unittest.TestCase):
    def test_unique_build_owners_and_no_endpoint_builds(self):
        text = (ROOT / 'lab/docker-compose.yml').read_text().split('services:\n')[1].split('\nnetworks:')[0]
        services = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)', text, re.M | re.S))
        owners = [name for name, body in services.items() if re.search(r'^    build:', body, re.M)]
        self.assertEqual(set(owners), {'img-ossl-fixed', 'img-ossl-cve', 'go-client', 'capture'})
        tags = [re.search(r'^    image: (.+)$', services[n], re.M)[1] for n in owners]
        self.assertEqual(len(tags), len(set(tags)))
        for name, body in services.items():
            if name.startswith('ep-'):
                self.assertIn('pull_policy: never', body)
                self.assertNotIn('build:', body)
        command = next(l for l in (ROOT / 'Makefile').read_text().splitlines() if '--profile tools build' in l)
        self.assertEqual(command.split('build ')[1].split(), owners)

    def test_explicit_internal_subnet(self):
        network = (ROOT / 'lab/docker-compose.yml').read_text().split('\nnetworks:')[1]
        self.assertIn('internal: true', network)
        self.assertRegex(network, r'ipam:\s+config:\s+- subnet: 10\.211\.0\.0/24')
