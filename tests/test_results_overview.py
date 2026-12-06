from pathlib import Path
import unittest

from tools.results_overview import table

ROOT = Path(__file__).resolve().parents[1]


class OverviewTests(unittest.TestCase):
    def test_published_tables_regenerate_byte_for_byte(self):
        for name, date in (('README.md', None), ('docs/results_overview.md', None),
                           ('docs/supplements/release-versions-202612.md', '2026-12-06')):
            with self.subTest(name=name):
                lines = (ROOT / name).read_bytes().splitlines(keepends=True)
                first, = [i for i, line in enumerate(lines) if line.startswith(b'| Tool | Version | Configuration |')]
                end = first + 1
                while end < len(lines) and lines[end].startswith(b'|'):
                    end += 1
                self.assertEqual(b''.join(lines[first:end + 2]), table(date).encode())

    def test_strict_retain_completed_column(self):
        from collections import Counter
        from tools.build_space import studies
        from tools.results_overview import TABLE_NOTE
        expected = {}
        dates = {'primary':'2026-11-08', 'currency':'2026-11-10', 'currency-sslyze':'2026-11-10',
                 'newer':'2026-11-18', 'november':'2026-11-21', 'december':'2026-12-06'}
        for study, _, versions, rows in studies():
            retained = Counter()
            configs = set()
            for row in rows:
                tool = row.get('scanner', 'pqaudit')
                config = row.get('configuration', 'default')
                key = (tool, versions[tool], 'lab-CA' if config == 'ca-file' else config, dates[study])
                configs.add(key)
                if (row.get('rule') == 'retain_completed' and row['policy'] == 'strict'
                        and row['question'] in {'hybrid_supported','pq_pure_supported','tls12_handshake_succeeds','tls13_handshake_succeeds'}):
                    retained[key] += int(row['status'] == 'correct')
            expected.update({key:str(retained[key]) if key in retained else '—' for key in configs})
        actual = {}
        for line in table().splitlines()[2:]:
            if line.startswith('|'):
                fields = [v.strip() for v in line.strip('|').split('|')]
                actual[(fields[0].lower(), *fields[1:4])] = fields[-1]
        self.assertEqual(actual, expected)
        self.assertTrue(table().endswith(TABLE_NOTE + '\n'))
