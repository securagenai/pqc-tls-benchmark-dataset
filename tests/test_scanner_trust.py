import tempfile
from pathlib import Path
import unittest
from scripts.prepare_scanner_trust import overlay

class TestScannerTrust(unittest.TestCase):
    def test_uniform_overlay_preserves_existing_roots(self):
        for original in (b'', b'old-root\n'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                overlay(p, b'lab-root\n', '1234abcd', original)
                self.assertEqual((p/'etc/ssl/certs/ca-certificates.crt').read_bytes(), original+b'lab-root\n')
                self.assertEqual((p/'etc/ssl/certs/1234abcd.0').read_bytes(), b'lab-root\n')
                self.assertEqual((p/'usr/local/share/ca-certificates/pqclab.crt').read_bytes(), b'lab-root\n')
                self.assertEqual((p/'etc/ssl/cert.pem').read_bytes(), original+b'lab-root\n')
