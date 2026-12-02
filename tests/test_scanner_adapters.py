import ast
import json
from pathlib import Path
import unittest
from tools.scanner_adapters import sslscan, sslyze, testssl, pqaudit
from tools.scanner_adapters.common import QUESTIONS

ROOT = Path(__file__).resolve().parents[1]

def calibration(tool, version):
    return (ROOT / 'scanners' / f'{tool}@{version}' / 'calibration/stdout.txt').read_text()

def value(result, question):
    return result[question]['value']

class TestSslscanAdapter(unittest.TestCase):
    def test_calibration(self):
        r = sslscan.parse(calibration('sslscan', '2.2.3'))
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['yes', 'unknown', 'yes', 'yes'])

    def test_inventory_omission(self):
        r = sslscan.parse('Server Key Exchange Group(s):\nTLSv1.3 128 bits x25519\n\nSSL Certificate:')
        self.assertEqual(value(r, 'hybrid_supported'), 'no')
        self.assertEqual(value(r, 'retry_behaviour'), 'not_applicable')

    def test_explicit_limitation(self):
        r = sslscan.parse('Server Key Exchange Group(s):\nTLSv1.3 128 bits x25519\n\nSSL Certificate:\nCannot test ML-KEM groups')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')
        self.assertEqual(value(r, 'retry_behaviour'), 'unknown')

    def test_protocol_source_example_and_no_false_pqc_from_certificate(self):
        r = sslscan.parse('TLSv1.3   enabled\nTLSv1.2   disabled\nSubject: X25519MLKEM768')
        self.assertEqual(value(r, 'tls13_supported'), 'yes')
        self.assertEqual(value(r, 'tls12_supported'), 'no')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')

    def test_classical_negotiation_is_not_negative_capability(self):
        self.assertEqual(value(sslscan.parse('Accepted TLSv1.3 128 bits AES Group X25519'), 'hybrid_supported'), 'unknown')

class TestSslyzeAdapter(unittest.TestCase):
    def test_calibration(self):
        r = sslyze.parse(calibration('sslyze', '6.1.0'))
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['no', 'not_applicable', 'yes', 'yes'])

    def test_output_source_example(self):
        r = sslyze.parse(' * Elliptic Curve Key Exchange:\n Supported curves: X25519MLKEM768, X25519\n')
        self.assertEqual(value(r, 'hybrid_supported'), 'yes')

    def test_rejected_protocol_and_partial_unknown(self):
        r = sslyze.parse(' * TLS 1.3 Cipher Suites:\n Attempted to connect using 5 cipher suites; the server rejected all cipher suites.\n * TLS 1.2 Cipher Suites:\n ERROR: connectivity')
        self.assertEqual(value(r, 'tls13_supported'), 'no')
        self.assertEqual(value(r, 'tls12_supported'), 'unknown')

    def test_explicit_limitation(self):
        r = sslyze.parse('Supported curves: X25519\nUnable to test hybrid groups')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')

    def test_cipher_curve_is_not_inventory(self):
        r = sslyze.parse('TLS_AES_128_GCM_SHA256 ECDH: X25519 (253 bits)')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')

class TestTestsslAdapter(unittest.TestCase):
    def test_calibration(self):
        r = testssl.parse(calibration('testssl.sh', '3.2.5'))
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['yes', 'unknown', 'yes', 'yes'])

    def test_output_source_none_example(self):
        r = testssl.parse(' KEMs offered                 None\n Elliptic curves offered: X25519\n TLS 1.3 not offered\n TLS 1.2 offered (OK)')
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['no', 'not_applicable', 'no', 'yes'])

    def test_wrapped_inventory(self):
        r = testssl.parse(' KEMs offered                 MLKEM768\n                              X25519MLKEM768\n Elliptic curves offered: X25519')
        self.assertEqual(value(r, 'hybrid_supported'), 'yes')

    def test_explicit_limitation(self):
        r = testssl.parse(' KEMs offered None\nCannot test ML-KEM groups\n TLS 1.3 offered\nUnable to test TLS 1.3')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')
        self.assertEqual(value(r, 'tls13_supported'), 'unknown')

    def test_generic_pqc_and_cipher_do_not_establish_4588(self):
        r = testssl.parse('KeyExch. ECDH/MLKEM\n Certificate: ML-DSA')
        self.assertEqual(value(r, 'hybrid_supported'), 'unknown')

class TestPqauditAdapter(unittest.TestCase):
    def parse_target(self, **target):
        return pqaudit.parse(json.dumps({'schema_version': '1.0', 'targets': [target]}))

    def test_calibration_failure_abstains_entire_run(self):
        r = pqaudit.parse(calibration('pqaudit', '0.2.0'))
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['unknown', 'unknown', 'unknown', 'unknown'])

    def test_documented_hrr_finding_in_json_schema(self):
        group = {'code_point': 4588, 'name': 'X25519MLKEM768', 'is_pqc': True}
        r = self.parse_target(negotiated_group=group, findings=[{'kind': {'HybridKeyExchangeHrrRequired': {'group': group}}}], downgrade='Rejected')
        self.assertEqual([value(r, q) for q in QUESTIONS[:4]], ['yes', 'retries_to_hybrid', 'yes', 'no'])

    def test_classical_only_claim(self):
        r = self.parse_target(findings=[{'kind': {'ClassicalKeyExchangeOnly': {'group': {'code_point': 29}}}}])
        self.assertEqual(value(r, 'hybrid_supported'), 'no')
        self.assertEqual(value(r, 'retry_behaviour'), 'not_applicable')

    def test_missing_hrr_does_not_mean_classical_share_acceptance(self):
        r = self.parse_target(negotiated_group={'code_point': 4588}, downgrade={'Accepted': {'negotiated_version': 'Tls12'}})
        self.assertEqual(value(r, 'retry_behaviour'), 'unknown')
        self.assertEqual(value(r, 'accepts_classical_from_hybrid_capable_client'), 'unknown')

    def test_classical_negotiation_not_negative_without_claim(self):
        self.assertEqual(value(self.parse_target(negotiated_group={'code_point': 29}), 'hybrid_supported'), 'unknown')

    def test_readme_human_format_is_not_default_json(self):
        raw = 'Hybrid PQC key exchange requires HelloRetryRequest (group: X25519MLKEM768)'
        self.assertTrue(all(x['status'] == 'abstained' for x in pqaudit.parse(raw).values()))

    def test_malformed_and_multiple_targets(self):
        for raw in ('[]', '{}', '{', '{"schema_version":"1.0","targets":[{},{}]}', '{"schema_version":"2.0","targets":[{}]}'):
            self.assertTrue(all(x['status'] == 'abstained' for x in pqaudit.parse(raw).values()))

class TestAdapterIsolation(unittest.TestCase):
    def test_adapters_have_no_file_network_or_ground_truth_access(self):
        for path in (ROOT / 'tools/scanner_adapters').glob('*.py'):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertTrue(all(n.name in ('re', 'json') for n in node.names))
                if isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.module, 'common')
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ('open', 'eval', 'exec', '__import__'))
            for forbidden in ('ground_truth', 'manifests/', 'labels.jsonl', 'kx01', 'rt03', 'cal01'):
                self.assertNotIn(forbidden, path.read_text().lower())

    def test_empty_and_malformed_text_abstains(self):
        for adapter in (sslscan.parse, sslyze.parse, testssl.parse, pqaudit.parse):
            for raw in ('', 'connection refused', 'unparseable junk'):
                self.assertTrue(all(x['status'] == 'abstained' for x in adapter(raw).values()))
