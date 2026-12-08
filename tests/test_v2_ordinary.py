import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("study_compose", ROOT / "lab/v2/compose.py")
compose = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compose)


class OrdinaryConfigurations(unittest.TestCase):
    def test_isolation(self):
        model = compose.model(Path("/private/state"))
        network = model["networks"]["lab"]
        self.assertEqual(network["name"], "pqcbench-study-net")
        self.assertTrue(network["internal"])
        self.assertEqual(network["ipam"]["config"], [{"subnet": "10.211.2.0/24"}])
        services = model["services"]
        self.assertEqual(len(services), 22)
        self.assertNotIn("rt03c", services)
        for service in services.values():
            self.assertNotIn("ports", service)
            self.assertEqual(set(service["networks"]), {"lab"})
            self.assertTrue(service["read_only"])
            self.assertEqual(service["pull_policy"], "never")

    def test_configurations_match_hypotheses(self):
        data = json.loads((ROOT / "manifests/v2/ordinary_endpoints.json").read_text())
        self.assertEqual(len(data["endpoints"]), 9)
        for ep in data["endpoints"]:
            with self.subTest(endpoint=ep["id"]):
                config = (ROOT / ep["config"]).read_text()
                for key, value in ep["construction"].items():
                    self.assertIn(f"{key} {value};", config)
                self.assertIn(f"server_name {ep['host']};", config)
                self.assertEqual(set(ep["expected"]), {f"P{i}" for i in range(9)})

    def test_sole_group_offers(self):
        data = json.loads((ROOT / "profiles/v2/profiles.json").read_text())
        registry = json.loads((ROOT / "registry/groups.json").read_text())
        names = {row["code"]: row["name"] for row in registry["groups"]}
        for key, code in [("P6", 4587), ("P7", 4589), ("P8", 514)]:
            p = data["profiles"][key]
            self.assertEqual(p["offer"], {"versions": ["TLSv1.3"], "supported_groups": [code],
                                          "key_share_groups": [code]})
            self.assertEqual(p["openssl"], ["-tls1_3", "-groups", names[code]])
            if key == "P8":
                self.assertIsNone(p["go"])
            else:
                self.assertEqual(p["go"], {"curves": [code], "min": "1.3", "max": "1.3"})
