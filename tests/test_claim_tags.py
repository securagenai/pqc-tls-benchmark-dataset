import json
from pathlib import Path
import unittest
from tools.public_claims import claim_tag,validate_claim_tag

class ClaimTagTests(unittest.TestCase):
    def test_pending_execution_cannot_be_tagged_executed(self):
        c={'id':'proof','kind':'demonstration_pending_C5'}
        self.assertEqual(claim_tag(c),'P')
        with self.assertRaises(ValueError):validate_claim_tag(c,'X')
    def test_definition_is_not_execution(self):
        self.assertIsNone(claim_tag({'id':'scope','kind':'definition'}))
    def test_every_trace_basis_classified(self):
        for c in json.loads((Path(__file__).resolve().parents[1]/'release/claims.json').read_text()):
            validate_claim_tag(c,claim_tag(c))
    def test_unknown_basis_fails_closed(self):
        with self.assertRaises(ValueError):claim_tag({'id':'x','kind':'invented'})
