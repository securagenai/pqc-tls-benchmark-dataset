import hashlib,json,re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class RegistryDisplayTests(unittest.TestCase):
    def test_dated_names_cover_unchanged_registry(self):
        raw=(ROOT/'registry/groups.json').read_bytes();groups=json.loads(raw)['groups']
        text=(ROOT/'registry/README.md').read_text()
        rows=re.findall(r'^\| (\d+) \| `([^`]+)` \| ([^|]+) \|$',text,re.M)
        data={'groups':[{'code':int(code),'implementation_identifier':name,'iana_display_name':display.strip()} for code,name,display in rows]}
        self.assertEqual(hashlib.sha256(raw).hexdigest(),'c2b98224a50fa92a797ecea03164c3a009a9dfe026cef2ca786771d1e7971df2')
        self.assertEqual([(r['code'],r['implementation_identifier']) for r in data['groups']],[(r['code'],r['name']) for r in groups])
        for r in data['groups']:
            if r['code'] in (25497,25498):self.assertEqual(r['iana_display_name'],r['implementation_identifier']+' (OBSOLETE)')
            self.assertIn(r['iana_display_name'],(ROOT/'registry/README.md').read_text())
