import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import selfcheck as sc

ROOT = sc.ROOT
FIX = ROOT / "tests/fixtures/selfcheck"


class SelfCheck(unittest.TestCase):
    def test_public_vectors(self):
        for vector in json.loads((FIX / "vectors.json").read_text()):
            with self.subTest(file=vector["file"]):
                with patch("socket.socket", side_effect=AssertionError("network access")):
                    report = sc.make_report(FIX / vector["file"], vector["format"])
                self.assertEqual(report["notice"], sc.NOTICE)
                self.assertEqual(report["coverage"], vector["coverage"])
                by_key = {(r["endpoint"], r["question"]): r for r in report["cells"]}
                self.assertEqual(len(by_key), 84)
                for ep in report["coverage"]["not_run"]:
                    for q in sc.QUESTIONS:
                        for policy in sc.POLICIES:
                            self.assertEqual(by_key[ep,q][policy]["status"], "not run")
                for ep, cells in vector["endpoints"].items():
                    self.assertEqual(set(cells), set(sc.QUESTIONS))
                    for q, statuses in cells.items():
                        self.assertEqual([by_key[ep,q][p]["status"] for p in sc.POLICIES], statuses)
                if "group_codes" in vector:
                    self.assertEqual(report["group_codes"], vector["group_codes"])
                    self.assertEqual(report["unrecognised_groups"], vector["unrecognised_groups"])
                blob = (FIX / vector["file"]).read_bytes()
                self.assertEqual(report["input_sha256"][vector["file"]], hashlib.sha256(blob).hexdigest())

    def test_all_published_comparisons(self):
        release = ROOT / "eval"
        self.check_blocks(release / "release_versions_202612/supplementary_result.json", expected=24)
        self.check_blocks(release / "newer_versions_20261118/supplementary_result.json", expected=18)
        self.check_blocks(release / "pqaudit_030/results.json", expected=12)
        self.check_blocks(release / "analyses/exit_sensitivity.json", expected=16)
        for version in ("31","32"):
            self.check_blocks(release / f"scores_B1/scores_v{version}_B1.json", expected=8)

    def test_earlier_currency_comparisons(self):
        for acquisition, expected in (("s3_sslyze631",2), ("s3_currency_scanners",6)):
            source = ROOT / "runs" / acquisition / "scores.json"
            if not source.exists():
                self.skipTest("Fetch the released currency evidence to check stored answer kinds")
            self.check_blocks(source, expected=expected)

    def check_blocks(self, source, expected):
        groups = defaultdict(list)
        for r in json.loads(source.read_text())["rows"]:
            groups[r.get("scanner","pqaudit"),r.get("configuration","default"),r.get("rule","primary"),r["policy"]].append(r)
        self.assertEqual(len(groups), expected)
        for (tool, config, rule, policy), rows in groups.items():
            with self.subTest(file=source.name, tool=tool, config=config, rule=rule, policy=policy):
                inputs = []
                for row in rows:
                    self.assertTrue(row["stable"])
                    a = row["repetitions"][0]["answer"]
                    kind = a["kind"]
                    if kind == "derived" and a.get("origin_kind") == "explicit" and row["question"] == "browser_like_outcome":
                        kind = "explicit"
                    if tool=="pqaudit" and row["question"]=="tls12_handshake_succeeds" and kind=="explicit":
                        kind = "descriptive_only"
                    inputs.append(dict(endpoint=row["endpoint"], question=row["question"], answer=a["value"], kind=kind))
                with tempfile.TemporaryDirectory() as temp:
                    path = Path(temp)/"answers.json"
                    path.write_text(json.dumps(dict(tool=dict(name=tool, version="archived", invocation=config), answers=inputs)))
                    report = sc.make_report(path, "json")
                self.assertEqual(report["coverage"]["accuracy_cells"],48)
                actual = {(r["endpoint"],r["question"]): r[policy] for r in report["cells"]}
                counts = Counter()
                for row in rows:
                    cell = actual[row["endpoint"],row["question"]]
                    self.assertEqual((cell["answer"],cell["status"]), (row["answer"],row["status"]))
                    if row["question"] in sc.ACCURACY:
                        counts[row["status"]] += 1
                self.assertEqual(+Counter(report["counts"][policy]), counts)

    def test_not_run_and_explicit_abstention(self):
        truth = json.loads(sc.TRUTH.read_bytes())["endpoints"]
        cells = {(ep,"tls13_handshake_succeeds"):("unknown","explicit") for ep in truth if ep!="RT-03-cve"}
        r = sc.compare(cells, truth)
        self.assertEqual(r["coverage"],dict(endpoints_run=11,endpoints_total=12,accuracy_cells=44,
                                            accuracy_cells_total=48,accuracy_rows_supplied=11,not_run=["RT-03-cve"]))
        self.assertEqual(r["counts"]["strict"]["abstained"],44)

    def test_cli_and_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)/"out"
            cmd = [sys.executable, "-B", str(ROOT/"tools/selfcheck.py"), "--input", str(FIX/"unlocated.json"),
                   "--format", "cbom", "--out", str(out)]
            p = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(p.returncode,0)
            self.assertIn("endpoint",p.stderr)
            self.assertFalse(out.exists())
            cmd[4] = str(FIX/"combined16.json")
            subprocess.run(cmd, capture_output=True, check=True)
            self.assertTrue((out/"summary.md").read_text().startswith(sc.NOTICE))
            self.assertTrue(json.loads((out/"report.json").read_text())["cells"])
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)

    def test_directory_unions_only_same_endpoint(self):
        import shutil
        with tempfile.TemporaryDirectory() as td:
            for name in ("combined16.json","endpoint17.json"):
                shutil.copyfile(FIX/name,Path(td)/name)
            report = sc.make_report(Path(td),"cbom")
            self.assertEqual(len(report["input_sha256"]),2)
            cells = {(r["endpoint"],r["question"]):r["strict"]["answer"] for r in report["cells"]}
            self.assertEqual(cells["KX-05","tls12_handshake_succeeds"],"yes")
            self.assertEqual(cells["KX-05","tls13_handshake_succeeds"],"yes")
            self.assertEqual(cells["KX-02","tls12_handshake_succeeds"],"no")

    def test_invalid_identity_and_references(self):
        bom = json.loads((FIX/"combined16.json").read_bytes())
        import copy
        for change in ("unresolved","cross-endpoint","bad-port","duplicate","ambiguous"):
            doc = copy.deepcopy(bom)
            protocol = doc["components"][0]
            if change == "unresolved":
                protocol["cryptoProperties"]["protocolProperties"]["cryptoRefArray"] = ["missing"]
            elif change == "cross-endpoint":
                doc["components"][2]["properties"] = [{"name":"pqc:host","value":"kx05.lab.test"}]
            elif change == "bad-port":
                protocol["name"] = "kx02.lab.test:abc"
            elif change == "duplicate":
                doc["components"][2]["bom-ref"] = "pure"
            else:
                protocol["bom-ref"] = "kx05.lab.test:443"
            with self.subTest(change=change), self.assertRaises(ValueError):
                sc.read_cboms([doc], ROOT)

    def test_no_tls_inventory_is_not_run(self):
        doc = {"bomFormat":"CycloneDX","specVersion":"1.7","components":[
            {"type":"device","name":"kx01.lab.test:443"}]}
        rows, _ = sc.read_cboms([doc], ROOT)
        self.assertEqual(rows, [])
        self.assertEqual(sc.compare({},json.loads(sc.TRUTH.read_bytes())["endpoints"])["coverage"]["accuracy_cells"],0)

    def test_negotiated_occurrences_are_positive_witnesses_only(self):
        bom = {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{
            "type":"cryptographic-asset","name":"X25519MLKEM768",
            "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem"}},
            "evidence":{"occurrences":[{"location":"kx02.lab.test:443 (negotiated key exchange)"},
                                       {"location":"kx05.lab.test:443 (certificate public key)"}]}}]}
        rows, _ = sc.read_cboms([bom], ROOT)
        self.assertEqual({r["endpoint"] for r in rows}, {"KX-02"})
        self.assertEqual([r["question"] for r in rows if r["answer"]=="yes"], ["hybrid_supported"])
        self.assertEqual({r["kind"] for r in rows if r["answer"]=="unknown"}, {"absent"})
