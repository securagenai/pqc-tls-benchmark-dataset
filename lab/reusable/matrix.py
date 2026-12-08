"""Use --reusable-lab to measure the fixed-build endpoints in the separate lab."""
import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
import time

from build_fixed import ROOT, TAG
from build_observers import CAPTURE_IMAGE, GO_IMAGE
from lab import NETWORK, PROJECT, state_dir

sys.path.insert(0, str(ROOT / "tools"))
import client_obs
import run_matrix as historical
import tlsparse
import verify
from design_batch2 import combined


def inspect(*args):
    return json.loads(subprocess.check_output(["docker", *args], text=True))[0]


def client_command(impl, ep, profile, ca):
    original = historical.client_cmd(impl, ep, profile)
    suffix = original[original.index(historical.IMG_GO_CLIENT if impl == "go" else
                                     historical.IMG_OPENSSL_CLIENT.format(ver="3.5.7")) + 1:]
    return ["docker", "run", "--rm", "--pull", "never", "--network", NETWORK,
            "--mount", f"type=bind,src={ca},dst=/certs/ca.pem,readonly",
            GO_IMAGE if impl == "go" else TAG, *suffix]


def collect(out, ep, cid, profile_id, profile, impl, rep, ca):
    hid = f"{ep['id']}__{profile_id}__{impl}__r{rep}"
    captures = out / "pcap"
    capture_file = captures / f"{hid}.pcap"
    capture = subprocess.check_output([
        "docker", "run", "-d", "--rm", "--pull", "never", "--network", f"container:{cid}",
        "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--mount", f"type=bind,src={captures},dst=/pcap",
        CAPTURE_IMAGE, "tcpdump", "-i", "eth0", "-U", "-s", "0", "-w", f"/pcap/{hid}.pcap",
        "tcp", "port", "443"], text=True).strip()
    cmd = client_command(impl, ep, profile, ca)
    try:
        # tcpdump prints its readiness message after opening the capture interface.
        for _ in range(60):
            logs = subprocess.run(["docker", "logs", capture], capture_output=True, text=True, check=True)
            if "listening on eth0" in logs.stderr:
                break
            time.sleep(.1)
        else:
            raise RuntimeError(f"No capture readiness message for {hid}")
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=40, stdin=subprocess.DEVNULL)
        raw = proc.stdout + "\n--- stderr ---\n" + proc.stderr
        (out / "client" / f"{hid}.txt").write_text(raw)
        time.sleep(1)
    finally:
        subprocess.run(["docker", "stop", "-t", "3", capture], check=True, stdout=subprocess.DEVNULL)
    client = client_obs.parse_openssl(raw) if impl == "openssl" else client_obs.parse_go(proc.stdout)
    client["impl"] = impl
    connections = tlsparse.parse_pcap(str(capture_file))
    ours = connections[0] if len(connections) == 1 else None
    decoder = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
                              "--mount", f"type=bind,src={captures},dst=/pcap,readonly", CAPTURE_IMAGE,
                              "python3", "/tools/tshark_adapter.py", f"/pcap/{hid}.pcap"],
                             text=True, capture_output=True, timeout=90)
    tshark = json.loads(decoder.stdout) if decoder.returncode == 0 else None
    if tshark is None or "error" in tshark:
        (out / "client" / f"{hid}.decoder.txt").write_text(decoder.stdout + decoder.stderr)
        tshark = None
    ok, diffs = verify.conformance(profile["offer"], ours["client_hellos"] if ours else [])
    if ours is None:
        ok, diffs = False, [f"Expected one TCP connection, observed {len(connections)}"]
    return {"schema_version": historical.SCHEMA_VERSION, "handshake_id": hid, "endpoint_id": ep["id"],
            "profile": profile_id, "rep": rep, "ts_start": started,
            "endpoint": {"container": cid, "host": ep["host"], "openssl": ep["openssl"],
                         "config_sha256": historical.sha256_file(ROOT / ep["config"])},
            "client": client, "client_cmd": cmd, "pcap": {"file": f"pcap/{hid}.pcap",
            "sha256": historical.sha256_file(capture_file), "ours": ours, "tshark": tshark},
            "conformance": {"ok": ok, "diffs": diffs}}


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def measure(out, reference):
    index = json.loads((ROOT / "eval/label_source_index.json").read_text())
    hashes = {r["source_run"]["labels_sha256"] for r in index["records"]
              if r["source_run"]["run_id"] == "m8b-2"}
    if hashes != {historical.sha256_file(reference)}:
        raise ValueError("Reference must contain the authenticated released m8b-2 labels")
    expected = {(r["endpoint_id"], r["profile"]): r for r in
                map(json.loads, reference.read_text().splitlines())}
    manifest = combined()
    eps = [e for e in manifest["endpoints"] if e["openssl"] == historical.CLIENT_OPENSSL_VERSION]
    profiles = json.loads((ROOT / "profiles/profiles.json").read_text())
    profiles["profiles"].update(json.loads((ROOT / "profiles/profiles_batch2.json").read_text())["profiles"])
    if out.resolve().is_relative_to(ROOT):
        raise ValueError("The measurement directory must be outside the checkout")
    network = inspect("network", "inspect", NETWORK)
    if not network["Internal"] or network["Labels"].get("com.docker.compose.project") != PROJECT:
        raise ValueError("Unexpected network configuration")
    images = {tag: inspect("image", "inspect", tag)["Id"] for tag in [TAG, GO_IMAGE, CAPTURE_IMAGE]}
    containers = {}
    for ep in eps:
        historical.validate_endpoint(ep)
        name = f"{PROJECT}-{ep['host'].split('.')[0]}-1"
        info = inspect("inspect", name)
        networks = info["NetworkSettings"]["Networks"]
        if (not info["State"]["Running"] or info["Image"] != images[TAG] or set(networks) != {NETWORK}
                or info["Config"]["Labels"].get("com.docker.compose.project") != PROJECT
                or ep["host"] not in networks[NETWORK]["Aliases"]):
            raise ValueError(f"{name}: unexpected endpoint identity")
        containers[ep["id"]] = info["Id"]
    ca = state_dir() / "pki/lab/certs/ca.pem"
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / "pcap").mkdir()
    (out / "client").mkdir()
    dump(out / "manifest.json", manifest)
    dump(out / "profiles.json", profiles)
    dump(out / "run_meta.json", {"images": images, "containers": containers, "network": network["Id"],
         "started": dt.datetime.now(dt.timezone.utc).isoformat(), "reps": 3,
         "git_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
         "reference_sha256": historical.sha256_file(reference)})
    with (out / "handshakes.jsonl").open("x") as handshakes:
        for ep in eps:
            for pid, prof in profiles["profiles"].items():
                for impl in (("openssl", "go") if prof.get("go") else ("openssl",)):
                    for rep in range(3):
                        row = collect(out, ep, containers[ep["id"]], pid, prof, impl, rep, ca)
                        handshakes.write(json.dumps(row) + "\n")
                        handshakes.flush()
                rc = verify.main([str(out / "handshakes.jsonl"), "--manifest", str(out / "manifest.json"),
                                  "--profiles", str(out / "profiles.json"), "--out", str(out / "labels.jsonl")])
                rows = map(json.loads, (out / "labels.jsonl").read_text().splitlines())
                label = next(r for r in rows if (r["endpoint_id"], r["profile"]) == (ep["id"], pid))
                baseline = expected[(ep["id"], pid)]
                keys = ("status", "observed", "n_handshakes")
                if rc or any(label[k] != baseline[k] for k in keys):
                    raise RuntimeError(f"{ep['id']} {pid}: {label}; released: {baseline}")
                print(f"{ep['id']} {pid}: {label['status']}, matches release", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reusable-lab", action="store_true", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--released-labels", type=Path, required=True)
    args = parser.parse_args()
    measure(args.out.resolve(), args.released_labels)
