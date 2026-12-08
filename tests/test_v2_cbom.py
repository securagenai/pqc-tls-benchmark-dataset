import copy
import json
import unittest

from tools.selfcheck import comparison
from tools.v2_cbom import ABSENT_GROUP, read_inventories, reference
from tools.v2_semantics import ACCURACY


class ReferenceInventories(unittest.TestCase):
    def setUp(self):
        self.host = "unit.lab.test"
        self.hosts = {self.host: "UNIT"}
        self.values = dict.fromkeys(ACCURACY, "no")
        for q in ["secp384r1mlkem1024_supported", "any_hybrid_supported", "tls13_handshake_succeeds"]:
            self.values[q] = "yes"

    def document(self, version, values=None):
        truth = json.dumps({"hosts": self.hosts, "endpoints": {"UNIT": self.values if values is None else values}}).encode()
        return reference(self.host, "UNIT", truth, version)

    def test_roundtrip_both_policies_and_formats(self):
        for version in ("1.6", "1.7"):
            doc = self.document(version)
            rows, info = read_inventories([doc], self.hosts)
            self.assertEqual(info["unrecognised_groups"], [])
            self.assertEqual({r["question"] for r in rows}, set(ACCURACY))
            for row in rows:
                for policy in ["strict", "lenient"]:
                    q = row["question"]
                    self.assertEqual(comparison(q, row["answer"], row["kind"], self.values[q], policy)[1],
                                     "correct")

    def test_omissions_are_distinct_from_explicit_negatives(self):
        doc = self.document("1.7")
        props = doc["components"][0]["properties"]
        props[:] = [p for p in props if p["name"] != ABSENT_GROUP]
        rows, _ = read_inventories([doc], self.hosts)
        row = next(r for r in rows if r["question"] == "any_pq_pure_supported")
        self.assertEqual(row["kind"], "inventory_omission")
        for policy, expected in [("strict", "correct"), ("lenient", "abstained")]:
            self.assertEqual(comparison(row["question"], row["answer"], row["kind"], "no", policy)[1], expected)

    def test_inconsistent_reports_are_rejected(self):
        doc = self.document("1.6")
        bad = copy.deepcopy(doc)
        bad["components"][0]["properties"].append({"name": ABSENT_GROUP, "value": "4589"})
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            read_inventories([doc, bad], self.hosts)
        with self.assertRaisesRegex(ValueError, "Inconsistent"):
            self.document("1.6", dict(self.values, any_hybrid_supported="no"))
