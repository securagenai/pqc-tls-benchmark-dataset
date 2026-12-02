import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from tools.evidence import fetch, unpack

class EvidenceTests(unittest.TestCase):
    def setup_archive(self, root, source, member='m7/a.txt'):
        (root/'eval').mkdir();(root/'docs').mkdir()
        data=b'local fixture'
        archive=source/'m7.tar.gz'
        with tarfile.open(archive,'w:gz') as t:
            entry=tarfile.TarInfo(member);entry.size=len(data);t.addfile(entry,io.BytesIO(data))
        (root/'docs/list').write_text(hashlib.sha256(data).hexdigest()+'  a.txt\n')
        (root/'eval/evidence_archives.json').write_text(json.dumps({'archives':{'m7.tar.gz':{
            'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'manifest':'docs/list','root':'m7','install':True}}}))
        return archive

    def test_local_fetch_verifies_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';source=Path(d)/'source';root.mkdir();source.mkdir()
            self.setup_archive(root,source)
            fetch(str(source),root=root);fetch(str(source),root=root)
            self.assertEqual((root/'runs/m7/a.txt').read_bytes(),b'local fixture')
            (root/'runs/m7/a.txt').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'checksum'):fetch(str(source),root=root)
            self.assertEqual((root/'runs/m7/a.txt').read_bytes(),b'changed')

    def test_bad_hash_never_installed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';source=Path(d)/'source';root.mkdir();source.mkdir()
            archive=self.setup_archive(root,source);archive.write_bytes(b'corruption')
            with self.assertRaisesRegex(ValueError,'checksum'):fetch(str(source),root=root)
            self.assertFalse((root/'runs/m7.tar.gz').exists())

    def test_tar_traversal_and_links_rejected(self):
        for member,kind in [('../escape',tarfile.REGTYPE),('/absolute',tarfile.REGTYPE),('m7/link',tarfile.SYMTYPE),('m7/link',tarfile.LNKTYPE)]:
            with self.subTest(member=member,kind=kind), tempfile.TemporaryDirectory() as d:
                root=Path(d);archive=root/'bad.tar'
                with tarfile.open(archive,'w') as t:
                    e=tarfile.TarInfo(member);e.type=kind;e.linkname='/tmp/escape';t.addfile(e)
                with self.assertRaisesRegex(ValueError,'Unsafe'):unpack(archive,root/'out','m7')
                self.assertFalse((root/'out').exists())


class HistoricalWorkerTests(unittest.TestCase):
    def test_worker_uses_package_blob_reader_and_rejects_changed_input(self):
        import subprocess,sys
        source=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);package=root/'package';tree=root/'snapshot'
            (package/'tools').mkdir(parents=True);(tree/'tools').mkdir(parents=True)
            for name in ('replay_historical.py','frozen.py'):
                (package/'tools'/name).write_bytes((source/'tools'/name).read_bytes())
            (tree/'tools/__init__.py').write_text('')
            (tree/'tools/frozen.py').write_text('raise AssertionError("wrong helper")')
            key='1'*40;payload=b'pinned adapter\n';name='tools/input.txt'
            target=package/'frozen'/key/name;target.parent.mkdir(parents=True);target.write_bytes(payload)
            (package/'frozen/index.json').write_text(json.dumps({'commits':{key:{name:{'sha256':hashlib.sha256(payload).hexdigest()}}}}))
            (tree/name).write_bytes(payload)
            (tree/'tools/run_scanners.py').write_text('from pathlib import Path\nFREEZE='+repr(key)+'\ndef frozen_files(): return [Path(__file__).parent/"input.txt"]\n')
            (tree/'tools/score_scanners.py').write_text('def score(path, version):\n    assert version == "v2"\n    result = check_freeze()\n    assert len(result) == 1\n    print("verified frozen bytes")\n')
            command=[sys.executable,str(package/'tools/replay_historical.py'),'--root',str(tree),'--phase','s1']
            result=subprocess.run(command,cwd=tree,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('verified frozen bytes',result.stdout)
            (tree/name).write_bytes(b'changed')
            result=subprocess.run(command,cwd=tree,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Frozen adapter differs',result.stderr)
