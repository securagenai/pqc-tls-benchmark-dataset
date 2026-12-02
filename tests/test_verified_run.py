"""[X] Installed evidence requires both archive and member authentication."""
import hashlib,json,tempfile,unittest
from pathlib import Path
from tools.evidence import verified_run

class VerifiedRunTests(unittest.TestCase):
    def test_archive_and_member_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for folder in ('eval','runs/sample','docs'): (root/folder).mkdir(parents=True,exist_ok=True)
            archive=root/'runs/sample.tar.gz';archive.write_bytes(b'opaque archive bytes')
            member=root/'runs/sample/record.json';member.write_bytes(b'{}')
            manifest=root/'docs/sample_SHA256SUMS';manifest.write_text(hashlib.sha256(member.read_bytes()).hexdigest()+'  record.json\n')
            record={'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'root':'sample','install':True,'manifest':'docs/sample_SHA256SUMS'}
            cat=root/'eval/evidence_archives.json';cat.write_text(json.dumps({'archives':{'sample.tar.gz':record}}))
            self.assertEqual(verified_run(root,'sample.tar.gz'),member.parent)
            with self.assertRaises(KeyError):verified_run(root,'unknown.tar.gz')
            member.write_bytes(b'changed')
            with self.assertRaises(ValueError):verified_run(root,'sample.tar.gz')
            member.write_bytes(b'{}');archive.write_bytes(b'changed')
            with self.assertRaises(ValueError):verified_run(root,'sample.tar.gz')
            record['install']=False;cat.write_text(json.dumps({'archives':{'sample.tar.gz':record}}))
            with self.assertRaises(ValueError):verified_run(root,'sample.tar.gz')
