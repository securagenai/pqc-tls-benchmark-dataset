from pathlib import Path
import unittest
import json

from tools.v2_clienthello_lengths import measure


class InitialRecordLengths(unittest.TestCase):
    def test_authenticated_released_captures(self):
        directory = Path(__file__).resolve().parent / "fixtures/release_check"
        records = json.loads((directory / "records.json").read_text())
        self.assertEqual(len(records), 6)
        for row in records:
            capture = row["pcap"]
            expected = 241 if row["client"]["impl"] == "openssl" else 247
            self.assertEqual(measure(directory / capture["file"], capture["sha256"]), (expected, 20, 32))
        path = next((directory / "pcap").glob("*.pcap"))
        with self.assertRaisesRegex(ValueError, "digest differs"):
            measure(path, "0" * 64)
