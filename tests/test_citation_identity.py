from tools.public_markdown import candidate_view
import tempfile
"""[X] Validate the supplied ORCID check digits; not identity ownership."""
import re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def valid_orcid(url):
    if not re.fullmatch(r'https://orcid.org/\d{4}-\d{4}-\d{4}-\d{3}[\dX]',url):return False
    digits=url.rsplit('/',1)[-1].replace('-','');total=0
    for digit in digits[:-1]:total=(total+int(digit))*2
    check=(12-total%11)%11
    return digits[-1]==('X' if check==10 else str(check))
class CitationIdentityTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(Path(__file__).resolve().parents[1],Path(temp.name)/'candidate')
    def test_supplied_orcid_digits(self):
        p=self.public_root()/'CITATION.cff'
        ids=re.findall(r'orcid: "([^"]+)"',p.read_text())
        self.assertEqual(len(ids),2)
        for value in ids:self.assertTrue(valid_orcid(value))
    def test_bad_digit_and_format_rejected(self):
        self.assertFalse(valid_orcid('https://orcid.org/0000-0002-3597-1188'))
        self.assertFalse(valid_orcid('0000-0002-3597-1187'))
        self.assertTrue(valid_orcid('https://orcid.org/0000-0002-1694-233X'))
    def test_current_fields_do_not_imply_release_approval(self):
        base=self.public_root()
        for name in ('README.md','DATASET_CARD.md','NOTICE','CONTRIBUTING.md'):
            text=(base/name).read_text()
            self.assertNotIn('UNPUBLISHED CANDIDATE',text)
            self.assertIn('Authors:',text)
            self.assertIn('securagen.ai, Athens, Greece',text)
            self.assertIn('research'+'@securagen.ai',text)
            self.assertIn('Apache-2.0',text);self.assertIn('CC BY 4.0',text)
            self.assertNotIn('proposed only',text);self.assertNotIn('PROPOSED LICENCES',text)
        self.assertIn('Copyright 2026 securagen.ai',(base/'NOTICE').read_text())
        for name in ('README.md','DATASET_CARD.md'):
            self.assertIn('https://zenodo.org/doi/10.5281/zenodo.24372079',(base/name).read_text())
            self.assertEqual((base/name).read_text().count('https://orcid.org/'),2)

    def test_release_identifiers_agree_with_rendered_claims(self):
        import json

        base = self.public_root()
        citation = (base / 'CITATION.cff').read_text()
        repository = 'https://github.com/securagenai/pqc-tls-benchmark-dataset'
        doi = '10.5281/zenodo.24372079'
        self.assertIn(f'repository-code: "{repository}"', citation)
        self.assertIn(f'doi: "{doi}"', citation)
        self.assertNotIn('reserved', citation)
        self.assertIn('version: "v2.0.0"', citation)
        dates = [line for line in citation.splitlines() if line.startswith("date-released:")]
        readme = (base / "README.md").read_text()
        if dates:
            self.assertEqual(len(dates), 1)
            match = re.fullmatch(r'date-released: "(\d{4}-\d{2}-\d{2})"', dates[0])
            self.assertIsNotNone(match)
            self.assertIn(f"Release date: {match.group(1)} (UTC)", readme)
        else:
            self.assertNotIn("Release date:", readme)
        self.assertIn('17 evidence archives', citation)
        for name in ('README.md', 'DATASET_CARD.md', 'NOTICE', 'docs/public_claims_trace.md'):
            text = (base / name).read_text()
            self.assertIn(repository, text)
            self.assertIn(f'Dataset DOI: {doi} (all versions).', text)
            self.assertNotIn(f'https://doi.org/{doi}', text)
        claims = {row['id']: row['sentence']
                  for row in json.loads((base / 'release/claims.json').read_text())}
        for name in ('R76', 'K14'):
            self.assertIn(repository, claims[name])
            self.assertIn(f'Dataset DOI: {doi} (all versions).', claims[name])
        title = 'A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange'
        for name in ('R76', 'K76'):
            self.assertIn(f'“{title}” (arXiv:2612.05462; accompanying paper, `docs/documentation.pdf`)', claims[name])
        for name in ('README.md', 'DATASET_CARD.md', 'docs/replay.md'):
            text = (base / name).read_text()
            self.assertIn('https://zenodo.org/doi/10.5281/zenodo.24372079', text)
            self.assertIn('Download location: https://zenodo.org/doi/10.5281/zenodo.24372079 '
                          '(latest version; use the archive digests recorded for each release). '
                          'Mirror: https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset.', text)
