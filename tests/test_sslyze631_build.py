import json
from pathlib import Path
import unittest

BUILD=Path(__file__).resolve().parents[1]/'scanners/sslyze@6.3.1/build'

class Build631Tests(unittest.TestCase):
    def test_every_scanner_and_build_artifact_has_publisher_hash_and_lock(self):
        for stem,lock in [('artifacts','requirements'),('build-artifacts','build-requirements')]:
            records=json.loads((BUILD/(stem+'.json')).read_text())['artifacts']
            locked=(BUILD/(lock+'.lock')).read_text().splitlines()
            self.assertEqual(len(locked),len(records))
            for a in records:
                self.assertEqual(a['sha256'],a['published_sha256'])
                self.assertIn(f"{a['name']}=={a['version']} --hash=sha256:{a['sha256']}",locked)
                self.assertIn(a['tier'],(1,2))
                if a['tier']==1:self.assertIn('OK: '+a['filename'],(BUILD/'attestation-verification-offline.log').read_text())
    def test_build_is_offline_and_preserves_selected_stack(self):
        recipe=(BUILD/'Dockerfile').read_text()
        self.assertIn('RUN --network=none',recipe)
        self.assertEqual(recipe.count('--require-hashes'),2)
        self.assertIn('COPY trust/ /',recipe)
        self.assertIn('ENTRYPOINT ["sslyze"]',recipe)
        self.assertIn('nassl==5.4.0',(BUILD/'requirements.lock').read_text())
        trust=json.loads((BUILD/'trust.json').read_text())
        self.assertEqual(trust['ca_sha256'],'01c6e17ad9d4385ac1342af40ed74914f1ae3d28bf24da9fcfbcf83d176b1c57')
