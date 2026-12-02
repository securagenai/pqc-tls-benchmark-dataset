import copy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from tools.release_check import validate, capture_facts, completed_evidence

FIX=Path('tests/fixtures/release_check')
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)/'run';shutil.copytree(FIX,self.base)
        self.rs=json.loads((self.base/'records.json').read_text());self.labels=json.loads((self.base/'labels.json').read_text())
        self.man={'endpoints':[{'id':'KX-01','expected':{'P0':{}}}]}
        self.prof={'profiles':{'P0':json.loads(Path('profiles/profiles.json').read_text())['profiles']['P0']}}
    def check(self):return validate(self.rs,self.labels,self.man,self.prof,self.base)
    def test_real_complete(self):self.assertEqual(self.check()['handshakes'],6)
    def test_missing_second_parser(self):
        self.rs[0]['pcap']['tshark']=None
        with self.assertRaisesRegex(ValueError,'Missing parser'):self.check()
    def test_parser_error_is_not_an_observation(self):
        self.rs[0]['pcap']['tshark']={'error':'parse failed'}
        with self.assertRaisesRegex(ValueError,'Invalid parser'):self.check()
    def test_parser_disagreement(self):
        self.rs[0]['pcap']['tshark']['negotiated_group']=513
        with self.assertRaisesRegex(ValueError,'Parser disagreement'):self.check()
    def test_missing_cell(self):
        self.man['endpoints'][0]['expected']['P1']={}
        with self.assertRaisesRegex(ValueError,'Missing/unexpected label'):self.check()
    def test_missing_records(self):
        self.rs=[]
        with self.assertRaisesRegex(ValueError,'Missing expected record'):self.check()
    def test_repeated_capture(self):
        self.rs[1]['pcap']=copy.deepcopy(self.rs[0]['pcap'])
        with self.assertRaisesRegex(ValueError,'Repeated pcap'):self.check()
    def test_changed_capture_hash(self):
        self.rs[0]['pcap']['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Capture hash'):self.check()
    def test_stale_observation(self):
        for p in ('ours','tshark'):self.rs[0]['pcap'][p]['negotiated_group']=513
        with self.assertRaisesRegex(ValueError,'Stale observation'):self.check()
    def test_truncated_capture_even_with_updated_hash(self):
        path=self.base/self.rs[0]['pcap']['file'];path.write_bytes(path.read_bytes()[:-1])
        self.rs[0]['pcap']['sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,'Truncated'):self.check()
    def test_cross_connection_mixing(self):
        a=self.base/self.rs[0]['pcap']['file'];b=self.base/self.rs[1]['pcap']['file']
        a.write_bytes(a.read_bytes()+b.read_bytes()[24:])
        self.rs[0]['pcap']['sha256']=hashlib.sha256(a.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,'Cross-connection'):self.check()
    def test_serverhello_only_never_completed(self):
        fake=[(22,0x0303,b'hello')]
        for version in ('TLSv1.3','TLSv1.2'):
            with self.assertRaisesRegex(ValueError,'ServerHello-only'):
                completed_evidence(version,fake,fake,'>>> , Finished\n<<< , Finished','openssl')

class EvidenceAvailabilityTests(unittest.TestCase):
    def test_missing_evidence_has_actionable_failure(self):
        from tools.release_check import require_evidence
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, 'make fetch-evidence SOURCE='):
                require_evidence(Path(d), {'archives': {'m7.tar.gz': {}}})

    def test_archive_without_extraction_is_not_success(self):
        from tools.release_check import require_evidence
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'runs').mkdir();(root/'runs/m7.tar.gz').write_bytes(b'placeholder')
            with self.assertRaisesRegex(ValueError, 'extracted m7'):
                require_evidence(root, {'archives': {'m7.tar.gz': {}}})
