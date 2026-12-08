import json
from pathlib import Path
import tempfile
import unittest

from tools import replay_v2, selfcheck_v2
from tools.v2_semantics import ACCURACY, COVERAGE, PROFILES


class V2Release(unittest.TestCase):
    def test_canonical_outputs_rederive(self):
        ref = replay_v2.REFERENCE
        truth = json.loads((ref / "ground_truth.json").read_bytes())
        self.assertEqual(len(truth["hosts"]), 16)
        cat = json.loads((ref / "evidence_archives.json").read_bytes())["archives"][replay_v2.ARCHIVE]
        labels = [ref / f"labels-{i}.jsonl" for i in (1, 2)]
        self.assertEqual([replay_v2.release_check.digest(p) for p in labels], cat["execution_labels_sha256"])
        core = {e["id"] for n in ("endpoints", "endpoints_batch2")
                for e in json.loads((ref.parents[1] / "manifests" / (n + ".json")).read_bytes())["endpoints"]
                if e["openssl"] == "3.5.7"}
        scored = core | {f"KX-{i}" for i in range(13, 18)}
        self.assertEqual(set(truth["endpoints"]), scored)
        all_eps = scored | {f"CAL-0{i}" for i in range(1, 5)} | {"DEMO-edge", "DEMO-origin"}
        for path in labels:
            rows = replay_v2.rows(path)
            self.assertEqual(len(rows), 198)
            self.assertEqual({(r["endpoint_id"], r["profile"]) for r in rows},
                             {(ep, p) for ep in all_eps for p in PROFILES})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            replay_v2.derive(out, labels, truth["hosts"])
            expected = {p.relative_to(ref) for p in (ref / "cbom").rglob("*.json")} | {Path("ground_truth.json")}
            self.assertEqual({p.relative_to(out) for p in out.rglob("*") if p.is_file()}, expected)
            for path in expected:
                self.assertEqual((out / path).read_bytes(), (ref / path).read_bytes())

    def test_both_cbom_formats_under_both_policies(self):
        ref = replay_v2.REFERENCE
        for spec in ("1.6", "1.7"):
            report = selfcheck_v2.report(ref / "cbom" / spec, "cbom", ref / "ground_truth.json")
            self.assertEqual(report["coverage"]["endpoints_run"], 16)
            self.assertEqual(len(report["cells"]), len((*ACCURACY, *COVERAGE)) * 16)
            for policy in ("strict", "lenient"):
                self.assertEqual(report["counts"][policy]["correct"], 144)
                self.assertTrue(all(c[policy]["status"] == "not expressible"
                                    for c in report["cells"] if c["question"] in COVERAGE))

    def test_evidence_tamper_creates_no_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / replay_v2.ARCHIVE).write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError, "digest or size"):
                replay_v2.reproduce(root, root / "out")
            self.assertFalse((root / "out").exists())
