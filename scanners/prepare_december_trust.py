"""Reproduce the six system trust files from the December scanner environment."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import sys

from prepare_december_build import SCANNERS, TOOLS, digest
sys.path.insert(0, str(SCANNERS.parent / "scripts"))
from prepare_scanner_trust import overlay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=TOOLS)
    parser.add_argument("out", type=Path, help="new directory for the trust build context")
    parser.add_argument("--system-roots", type=Path, help="stock system bundle for SSLyze and pqaudit")
    args = parser.parse_args()
    roots_required = not args.tool.startswith("testssl.sh@")
    if bool(args.system_roots) != roots_required:
        parser.error("Supply --system-roots for SSLyze and pqaudit only")
    if args.out.exists():
        parser.error("Choose a new output directory")
    ca = (SCANNERS / "environment-v2/lab-ca.crt").read_bytes()
    roots = args.system_roots.read_bytes() if roots_required else b""
    if roots_required and hashlib.sha256(roots).hexdigest() != "e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7":
        parser.error("System bundle differs from the measured base")
    expected = json.loads((SCANNERS / args.tool / "build/trust-files.json").read_bytes())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
        stage = Path(tmp) / "context"
        trust = stage / "trust"
        overlay(trust, ca, "8c047a40", roots)
        actual = {f.relative_to(trust).as_posix(): digest(f) for f in trust.rglob("*") if f.is_file()}
        if actual != expected:
            parser.error("Trust overlay differs from the December record")
        stage.rename(args.out)


if __name__ == "__main__":
    main()
