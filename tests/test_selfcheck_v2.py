import json
from pathlib import Path
import tempfile
import unittest

from tools import selfcheck_v2
from tools.v2_cbom import reference
from tools.v2_semantics import ACCURACY


class SelfcheckV2(unittest.TestCase):
    def test_reference_roundtrip_and_diagnostic_coverage(self):
        values = {**dict.fromkeys(ACCURACY, "no"), "browser_like_outcome": "fail",
                  "classical_forced_by_hrr": "not_applicable", "retry_behaviour": "not_applicable",
                  "pq_handshake_failure_class": "none"}
        hosts = {"sample.lab.test": "A", "other.lab.test": "B"}
        truth = json.dumps({"endpoints": {"A": values, "B": values}, "hosts": hosts}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            truth_file = root / "truth.json"
            truth_file.write_bytes(truth)
            for spec in ("1.6", "1.7"):
                cbom_file = root / (spec + ".json")
                cbom_file.write_text(json.dumps(reference("sample.lab.test", "A", truth, spec)))
                result = selfcheck_v2.report(cbom_file, "cbom", truth_file)
                for policy in ("strict", "lenient"):
                    self.assertEqual(result["counts"][policy]["correct"], 9)
                    self.assertEqual(result["diagnostic_counts"][policy]["not expressible"], 1)
                self.assertEqual(result["coverage"]["not_run"], ["B"])
                self.assertIn("Ground truth v2", selfcheck_v2.markdown(result))
            answers = root / "answers.csv"
            answers.write_text("endpoint,question,answer\nA,pq_handshake_failure_class,none\n")
            result = selfcheck_v2.report(answers, "csv", truth_file)
            self.assertEqual(result["diagnostic_counts"]["strict"]["correct"], 1)
            self.assertEqual(result["counts"]["strict"]["abstained"], 9)
