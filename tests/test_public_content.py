import json,tempfile
from pathlib import Path
import unittest
from tools.public_content import tables
from tools.public_markdown import candidate_view
ROOT=Path(__file__).resolve().parents[1]
class ContentTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(ROOT,Path(temp.name)/'candidate')
    def test_endpoint_profile_and_archive_tables(self):
        t=tables(ROOT)
        self.assertEqual(len(t['{{ENDPOINT_TABLE}}'].splitlines()),14)
        self.assertIn('| RT-03-cve |',t['{{ENDPOINT_TABLE}}'])
        self.assertIn('| 3.5.5 |',t['{{ENDPOINT_TABLE}}'])
        lines=t['{{PROFILE_TABLE}}'].splitlines()
        self.assertEqual(len(lines),8)
        for p in ('P3','P4'):self.assertIn('OpenSSL s_client only',next(l for l in lines if l.startswith('| '+p+' |')))
        catalogue=json.loads((ROOT/'eval/evidence_archives.json').read_text())['archives']
        archive_table=t['{{ARCHIVE_TABLE}}']
        self.assertEqual(len(archive_table.splitlines()),len(catalogue)+2)
        for name,item in catalogue.items():
            self.assertIn('| '+name+' |',archive_table)
            self.assertIn(item['sha256'],archive_table)
    def test_local_archives_match_sizes_when_available(self):
        inventory=json.loads((ROOT/'release/archive_inventory.json').read_text())
        if not all((ROOT/'runs'/n).exists() for n in inventory):self.skipTest('Evidence archives absent: fetch-evidence for archive-size check')
        for n,v in inventory.items():self.assertEqual((ROOT/'runs'/n).stat().st_size,v['bytes'])
    def test_candidate_citation_has_people_and_release_placeholders(self):
        template=self.public_root()/'CITATION.cff'
        text=template.read_text()
        for field in ('given-names: "Georgios"','given-names: "Alexandros"','affiliation: "securagen.ai, Athens, Greece"','version: "v1.2.0"','  - Apache-2.0','  - CC-BY-4.0','repository-code: "https://github.com/securagenai/pqc-tls-benchmark-dataset"'):
            self.assertIn(field,text)
        self.assertNotIn('  - name:',text)
    def test_third_party_licences_are_exact_and_exceptions_explicit(self):
        import hashlib
        template=self.public_root()
        notice=(template/'NOTICE').read_text()
        for item in json.loads((ROOT/'release/third_party_material.json').read_text()):
            folder=template/item['directory'];lic=folder/('LICENSE-'+item['license'])
            self.assertEqual(hashlib.sha256(lic.read_bytes()).hexdigest(),item['license_sha256'])
            self.assertIn('distributed under '+item['license'],notice)
            self.assertTrue((folder/'MODIFICATIONS.md').exists())

    def test_full_references_and_download_placeholders(self):
        base=self.public_root()
        readme=(base/'README.md').read_text();card=(base/'DATASET_CARD.md').read_text()
        for value in ('José Luis Delgado', 'Yunze Han', 'https://arxiv.org/abs/2605.02978', 'https://arxiv.org/abs/2609.07849', 'Observability for Post-Quantum TLS Readiness', 'Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery'):
            self.assertIn(value,readme)
        for text in (readme,card):self.assertIn('https://zenodo.org/doi/10.5281/zenodo.24372079',text)

    def test_licence_notices_cover_patches_archives_and_pinned_wheels(self):
        import hashlib
        import re

        base = self.public_root()
        notice = (base / 'THIRD_PARTY_NOTICES.md').read_text()
        patch_rows = re.findall(
            r'^\| \[[^\]]+\]\(([^)]+\.patch)\) \| `([0-9a-f]{64})` \|',
            notice, re.MULTILINE,
        )
        expected_patches = {p.relative_to(base).as_posix() for p in (base / 'scanners').rglob('*.patch')}
        self.assertEqual(len(patch_rows), len(expected_patches))
        self.assertEqual({name for name, _ in patch_rows}, expected_patches)
        for name, expected in patch_rows:
            self.assertEqual(hashlib.sha256((base / name).read_bytes()).hexdigest(), expected)
        for link in re.findall(r'\]\(([^)]+)\)', notice):
            if not link.startswith('https://'):
                self.assertTrue((base / link).is_file(), link)

        archives = {}
        for catalogue in ('evidence_archives.json', 'supplementary_archives.json'):
            archives.update(json.loads((base / 'eval' / catalogue).read_text())['archives'])
        sidecars = base / 'archive_notices'
        self.assertEqual({p.name for p in sidecars.iterdir()},
                         {name + '.NOTICE.md' for name in archives})
        for name, record in archives.items():
            sidecar = sidecars / (name + '.NOTICE.md')
            self.assertIn(record['sha256'], sidecar.read_text())
            self.assertIn(sidecar.relative_to(base).as_posix(), notice)

        dependencies = json.loads((base / 'docs/dependencies.json').read_text())
        for name, version, licence in (('nassl', '5.4.0', 'AGPL-3.0'),
                                       ('tls_parser', '2.0.2', 'MIT')):
            values = {d['licence'] for d in dependencies if (d['name'], d['version']) == (name, version)}
            self.assertEqual(values, {licence})
