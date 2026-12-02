import json
from pathlib import Path
import unittest
from tools.analyze_sslscan_malformed import describe
ROOT=Path(__file__).resolve().parents[1]
class F1Tests(unittest.TestCase):
    def test_real_hello_has_inner_length_defect_not_capture_truncation(self):
        d=describe((ROOT/'tests/fixtures/sslscan223_malformed_clienthello.bin').read_bytes())
        self.assertTrue(d['record_complete']);self.assertTrue(d['outer_lengths_consistent'])
        self.assertTrue(d['known_length_defect']);self.assertEqual(len(d['groups']['declared_groups']),11)
        self.assertEqual(d['groups']['following_bytes'],'6399003304ea04e8')
    def test_corrected_lengths_no_longer_match_defect(self):
        b=bytearray((ROOT/'tests/fixtures/sslscan223_malformed_clienthello.bin').read_bytes());p=describe(b)['groups']['offset']
        b[p+2:p+6]=bytes.fromhex('001a0018');d=describe(b)
        self.assertFalse(d['known_length_defect']);self.assertFalse(any(e.get('overrun') for e in d['extensions']))
    def test_versioned_view_preserves_total_and_references_all_cells(self):
        d=json.loads((ROOT/'eval/analyses/malformed_clienthello.json').read_text());rs=d['captures']
        self.assertEqual(len(rs),36);self.assertEqual(len({(r['endpoint'],r['rep']) for r in rs}),36)
        self.assertTrue(all(r['source_block_matches'] for r in rs));v=d['sslscan_partition']
        self.assertEqual(v['total'],v['listed']+v['no_parsed_clienthello']+v['malformed_partial_clienthello'])
