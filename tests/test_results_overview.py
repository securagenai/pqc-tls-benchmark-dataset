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
                self.assertEqual(b''.join(lines[first:end]), table(date).encode())
