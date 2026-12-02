"""[X] Root-bundle extraction is tested without starting or creating containers."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts import export_scanner_roots as exporter


class RootExportTests(unittest.TestCase):
    def prepare(self,root,data):
        for tool in exporter.SYSTEM_ROOTS:
            version,_=exporter.PARENTS[tool]
            dest=root/'scanners'/f'{tool}@{version}'/'build-v2'/'trust.json'
            dest.parent.mkdir(parents=True)
            dest.write_text(json.dumps({'original_bundle_sha256':hashlib.sha256(data).hexdigest()}))
    def test_exact_pins_no_start_and_idempotence(self):
        data=b'public certificate bundle\n'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.prepare(root,data);calls=[]
            def run(argv,**kwargs):
                calls.append(argv);self.assertTrue(kwargs['check'])
                if argv[1]=='cp':Path(argv[-1]).write_bytes(data)
            with patch.object(exporter.subprocess,'run',side_effect=run):
                exporter.export_roots(root);exporter.export_roots(root)
            self.assertEqual([c[1] for c in calls],['create','cp','rm']*2)
            for c in calls:
                if c[1]=='create':
                    self.assertEqual(c[c.index('--network')+1],'none')
                    self.assertIn(c[-1],[exporter.PARENTS[t][1] for t in exporter.SYSTEM_ROOTS])
            for relative in exporter.SYSTEM_ROOTS.values():self.assertEqual((root/relative).read_bytes(),data)
    def test_mismatch_is_not_installed_and_container_is_removed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.prepare(root,b'expected');calls=[]
            def run(argv,**kwargs):
                calls.append(argv)
                if argv[1]=='cp':Path(argv[-1]).write_bytes(b'wrong')
            with patch.object(exporter.subprocess,'run',side_effect=run):
                with self.assertRaisesRegex(ValueError,'Exported roots differ'):exporter.export_roots(root)
            self.assertEqual(calls[-1][1:3],['rm','--force'])
            self.assertFalse(any((root/p).exists() for p in exporter.SYSTEM_ROOTS.values()))

    def test_recipe_locations_and_existing_roots_are_unchanged(self):
        from scripts import prepare_scanner_trust as prepare
        data=b'public lab CA test value\n'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            ca=root/'scanners'/'environment-v2'/'lab-ca.crt'
            ca.parent.mkdir(parents=True);ca.write_bytes(data)
            for relative in prepare.SYSTEM_ROOTS.values():
                f=root/relative;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b'public roots\n')
            with patch.object(prepare,'ROOT',root),patch.object(prepare.subprocess,'check_output',return_value='1234abcd\n'):
                prepare.main()
            for tool,path in prepare.TRUST_CERTIFICATES.items():
                cert=root/path;self.assertEqual(cert.read_bytes(),data)
                context=cert.parents[4]
                self.assertEqual(context.name,tool+'-trust-v2')
                self.assertTrue((context/'Dockerfile').is_file())
