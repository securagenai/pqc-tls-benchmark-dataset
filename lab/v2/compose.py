"""Render the internal Compose project for the fixed-build configurations."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lab/reusable"))
from build_fixed import TAG
from lab import compose_model, endpoints, prepare_pki

PROJECT = "pqcbench-study"
NETWORK = PROJECT + "-net"


def endpoint_rows():
    extra = json.loads((ROOT / "manifests/v2/ordinary_endpoints.json").read_text())
    return endpoints() + extra["endpoints"]


def model(state):
    rows = endpoint_rows()
    spec = compose_model(rows, state, TAG)
    spec["name"] = PROJECT
    spec["networks"]["lab"] = {"name": NETWORK, "internal": True,
                               "ipam": {"config": [{"subnet": "10.211.2.0/24"}]}}
    services = spec["services"]
    del services["loopback"]
    edge = services["demo-edge"]
    edge["depends_on"] = ["demo-origin"]
    edge["volumes"].append({"type": "bind", "source": str(state / "pki/lab/certs/ca.pem"),
                            "target": "/certs/ca.pem", "read_only": True})
    return spec


def prepare_state(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    prepare_pki(state, [row["host"] for row in endpoint_rows()])
    (state / "pki/lab/certs/ca.pem").chmod(0o444)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path,
                        help="dedicated private PKI directory outside the checkout")
    parser.add_argument("--prepare-pki", action="store_true",
                        help="generate certificates and exit without rendering the project")
    args = parser.parse_args()
    state = args.state.resolve()
    if state.is_relative_to(ROOT):
        parser.error("state must be outside the checkout")
    if args.prepare_pki:
        prepare_state(state)
        return
    print(json.dumps(model(state), indent=2))


if __name__ == "__main__":
    main()
