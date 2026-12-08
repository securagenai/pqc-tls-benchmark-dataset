import hashlib
import json
import os
import subprocess
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "ed55e01fd16f996862f89848a3d5e1d4e144fbba5e56ccc2a0241ccc43fd84dd"


class V1Immutability(unittest.TestCase):
    def test_published_inputs(self):
        reference = os.environ.get("V1_REFERENCE_SEAL")
        if reference:
            raw = Path(reference).read_bytes()
        else:
            tag = subprocess.run(["git", "show", "v1.1.0:PUBLIC_SHA256SUMS"], cwd=ROOT, capture_output=True)
            self.assertEqual(tag.returncode, 0, "Provide tag v1.1.0 or set V1_REFERENCE_SEAL to its package seal")
            raw = tag.stdout
        self.assertEqual(hashlib.sha256(raw).hexdigest(), DIGEST)
        entries = {path: digest for digest, path in (line.split("  ", 1) for line in raw.decode().splitlines())}
        self.assertEqual(len(entries), 819)
        prefixes = ("archive_notices/", "docs/evidence/", "docs/runs/", "eval/", "frozen/", "lab/",
                    "manifests/", "profiles/", "registry/", "release/", "scanners/", "schemas/",
                    "tests/fixtures/")
        extra = {"docs/dependencies.json", "docs/supplements/currency_results.json",
                 "docs/newer_versions_prespecification.md", "docs/pqaudit_030_specification.md",
                 "docs/preregistration_S1.md", "docs/preregistration_S2.md",
                 "tools/pqaudit_040_adapter.py", "tools/release_versions_adapters.py"}
        for freeze in ("eval/newer_versions_freeze.json", "eval/pqaudit_030_freeze.json"):
            extra.update(json.loads((ROOT / freeze).read_text())["files"])
        index = json.loads((ROOT / "frozen/index.json").read_text())
        historical_ids = {parts[1] for path in entries if (parts := path.split("/"))[0] == "frozen"
                          and len(parts) > 2 and len(parts[1]) == 40}
        original = dict(list(index["commits"].items())[:len(historical_ids)])
        self.assertEqual(set(original), historical_ids)
        for snapshot in original.values():
            extra.update(snapshot)
        for path, digest in entries.items():
            if path not in extra and not path.startswith(prefixes) and "SHA256SUMS" not in path:
                continue
            with self.subTest(path=path):
                data = (ROOT / path).read_bytes()
                if path == "frozen/index.json":
                    # Preserve the v1 entries and permit subsequent commits to be appended.
                    legacy = dict(index)
                    legacy["commits"] = original
                    data = (json.dumps(legacy, indent=2) + "\n").encode()
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
