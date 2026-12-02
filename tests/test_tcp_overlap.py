import struct
import tempfile
from pathlib import Path
import unittest
from tools.release_check import checked_reassemble as reassemble, capture_facts


class OverlapTests(unittest.TestCase):
    def test_identical_retransmission_and_out_of_order_overlap(self):
        self.assertEqual(reassemble([(103,0,b'def'),(100,0,b'abcd'),(100,0,b'abcd')]),(b'abcdef',3,False))

    def test_conflicting_contained_and_extending_overlaps(self):
        for packet in [(101,0,b'XX'),(103,0,b'Xef'),(100,0,b'xbcdef')]:
            with self.subTest(packet=packet):
                with self.assertRaisesRegex(ValueError,'Conflicting TCP overlap'):
                    reassemble([(100,0,b'abcd'),packet])

    def test_gaps_still_rejected_by_release_layer(self):
        self.assertTrue(reassemble([(100,0,b'ab'),(104,0,b'ef')])[2])

    def test_real_capture_conflicting_retransmission(self):
        raw=Path('tests/fixtures/m4_hybrid.pcap').read_bytes()
        endian='<' if raw[:4]==b'\xd4\xc3\xb2\xa1' else '>'
        off=24;record=None
        while off<len(raw):
            size=struct.unpack(endian+'I',raw[off+8:off+12])[0]
            frame=raw[off+16:off+16+size]
            # The fixture's large client TLS packet; mutate one payload byte only.
            if size>1000:
                record=bytearray(raw[off:off+16+size]);record[-1]^=1;break
            off+=16+size
        self.assertIsNotNone(record)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'conflict.pcap';p.write_bytes(raw+record)
            with self.assertRaisesRegex(ValueError,'Conflicting TCP overlap'):capture_facts(p)
