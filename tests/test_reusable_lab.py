import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab/reusable"))
import lab
import matrix


class ReusableLab(unittest.TestCase):
    def test_compose_separation(self):
        rows = lab.endpoints()
        self.assertEqual(len(rows), 20)
        self.assertEqual(len({r["host"] for r in rows}), 20)
        default = lab.compose_model(rows, Path("/state"))
        self.assertTrue(default["networks"]["lab"]["internal"])
        self.assertEqual(default["networks"]["lab"]["name"], "pqcbench-lab-net")
        helper = default["services"]["loopback"]
        self.assertEqual(helper["profiles"], ["localhost"])
        self.assertEqual(helper["networks"], ["lab"])
        self.assertEqual(set(helper["environment"]["LAB_HOSTS"].split()), {r["host"] for r in rows})
        for row in rows:
            service = row["host"].split(".")[0]
            spec = default["services"][service]
            self.assertEqual(spec["networks"]["lab"]["aliases"], [row["host"]])
            self.assertEqual(spec["image"], lab.TAG)
            self.assertNotIn("ports", spec)
            self.assertNotIn("container_name", spec)
            for mount in spec["volumes"]:
                self.assertTrue(mount["read_only"])
                self.assertNotIn("ca.key", mount["source"])

    def test_default_state_directory(self):
        with patch.dict(lab.os.environ, {}, clear=True):
            self.assertEqual(lab.state_dir(), Path.home() / ".local/state/pqcbench-lab")

    def test_local_release_image(self):
        from build_fixed import package_tag
        tag = package_tag()
        self.assertEqual(tag, "ghcr.io/securagenai/pqc-tls-lab:2.0.0")
        services = lab.compose_model(lab.endpoints(), Path("/state"), tag)["services"]
        for name, spec in services.items():
            if name != "loopback":
                self.assertEqual(spec["image"], tag)
                self.assertEqual(spec["pull_policy"], "never")

    def test_matrix_offers_equal_released_arguments(self):
        profiles = {}
        for name in ("profiles", "profiles_batch2"):
            profiles.update(json.loads((ROOT / "profiles" / f"{name}.json").read_text())["profiles"])
        for ep in matrix.combined()["endpoints"]:
            if ep["openssl"] != matrix.historical.CLIENT_OPENSSL_VERSION:
                continue
            for profile in profiles.values():
                for impl in (("go", "openssl") if profile.get("go") else ("openssl",)):
                    old = matrix.historical.client_cmd(impl, ep, profile)
                    new = matrix.client_command(impl, ep, profile, Path("/ca.pem"))
                    target = "-addr" if impl == "go" else "-connect"
                    self.assertEqual(new[new.index(target):], old[old.index(target):])
                    self.assertEqual(new[new.index("--network") + 1], lab.NETWORK)
