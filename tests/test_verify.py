import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import verify  # Import follows the test path setup.

EXP = {"outcome": "ok", "version": "TLSv1.3", "group": 4588, "hrr": True}
OBS = {"outcome": "ok", "negotiated_version": "TLSv1.3", "negotiated_group": 4588, "hrr_seen": True}


def rec(i, impl, client=None, ours=None, tshark="same", conf=True):
    ours = ours or dict(OBS)
    return {"handshake_id": f"h{i}", "client": dict(client or OBS, impl=impl),
            "pcap": {"ours": ours, "tshark": dict(ours) if tshark == "same" else tshark},
            "conformance": {"ok": conf, "diffs": [] if conf else ["x"]}}


class T(unittest.TestCase):
    def test_confirmed_two_clients(self):
        rs = [rec(i, "openssl") for i in range(3)] + [rec(i + 3, "go") for i in range(3)]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "confirmed")

    def test_single_client_needs_flag_and_tshark(self):
        rs = [rec(i, "openssl") for i in range(3)]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "insufficient_evidence")
        self.assertEqual(verify.decide(rs, EXP, True)[0], "confirmed_single_client")
        rs2 = [rec(i, "openssl", tshark=None) for i in range(3)]
        self.assertEqual(verify.decide(rs2, EXP, True)[0], "insufficient_evidence")

    def test_too_few_reps(self):
        rs = [rec(0, "openssl"), rec(1, "go")]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "insufficient_evidence")

    def test_contradiction(self):
        bad = dict(OBS, negotiated_group=29)
        rs = [rec(0, "openssl", client=bad)] + [rec(i, "go") for i in range(1, 4)]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "contradiction")

    def test_client_unknown_hrr_is_not_contradiction(self):
        c = dict(OBS, hrr_seen=None)
        rs = [rec(i, "openssl", client=c) for i in range(3)] + [rec(i + 3, "go") for i in range(3)]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "confirmed")

    def test_parser_disagreement(self):
        rs = [rec(0, "openssl", tshark=dict(OBS, hrr_seen=False))]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "parser_disagreement")

    def test_nondeterministic(self):
        other = dict(OBS, negotiated_group=29, hrr_seen=False)
        rs = [rec(i, "openssl") for i in range(3)] + [rec(3, "go", client=other, ours=other)]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "nondeterministic")

    def test_expectation_mismatch(self):
        rs = [rec(i, "openssl") for i in range(3)] + [rec(i + 3, "go") for i in range(3)]
        self.assertEqual(verify.decide(rs, dict(EXP, hrr=False), False)[0], "expectation_mismatch")

    def test_nonconformant(self):
        self.assertEqual(verify.decide([rec(0, "openssl", conf=False)], EXP, False)[0], "nonconformant_offer")

    def test_failed_outcome_compare(self):
        f = {"outcome": "failed"}
        rs = [rec(i, "openssl", client=f, ours=f) for i in range(3)] + [rec(i + 3, "go", client=f, ours=f) for i in range(3)]
        self.assertEqual(verify.decide(rs, {"outcome": "failed"}, False)[0], "confirmed")

    def test_conformance(self):
        offer = {"versions": ["TLSv1.3"], "supported_groups": [4588, 29], "key_share_groups": [29]}
        ok, _ = verify.conformance(offer, [{"supported_groups": [4588, 29], "key_share_groups": [29], "supported_versions": ["TLSv1.3"]}])
        self.assertTrue(ok)
        ok, d = verify.conformance(offer, [{"supported_groups": [4588, 29], "key_share_groups": [4588, 29], "supported_versions": ["TLSv1.3"]}])
        self.assertFalse(ok)


class T2(unittest.TestCase):
    def test_harness_error(self):
        rs = [rec(0, "go", client={"outcome": "harness_error", "error": "read CA"})]
        self.assertEqual(verify.decide(rs, EXP, False)[0], "harness_error")

    def test_openssl_refused(self):
        import client_obs
        self.assertEqual(client_obs.parse_openssl("140:error:connect:errno=111\nConnection refused")["outcome"], "harness_error")

class TestAlternateManifest(unittest.TestCase):
    def test_negative_control_uses_only_supplied_manifest(self):
        import json, tempfile, subprocess
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = [dict(rec(i, 'openssl'), endpoint_id='control', profile='P3', rep=i) for i in range(3)]
            (root/'records').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            for group, status in [(4588, 'confirmed_single_client'), (29, 'expectation_mismatch')]:
                (root/'manifest').write_text(json.dumps({'endpoints':[{'id':'control','expected':{'P3':dict(EXP,group=group)}}]}))
                p=subprocess.run([sys.executable, os.path.join(verify.ROOT,'tools/verify.py'),str(root/'records'),'--manifest',str(root/'manifest'),'--out',str(root/'labels')],capture_output=True)
                self.assertEqual(p.returncode,0 if group==4588 else 1)
                result = json.loads((root/'labels').read_text())
                self.assertEqual(result['status'],status)
                self.assertEqual(result['detail'][-1], {'tshark_coverage': {'with': 3, 'without': 0}})
