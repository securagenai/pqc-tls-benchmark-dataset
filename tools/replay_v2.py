"""Reproduce the v2 handshake labels and reference CBOMs from the sealed supplement."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import tempfile

from tools import release_check, verify
from tools.selfcheck_v2 import GROUND_SCHEMA
from tools.validate_semantics import validate
from tools.v2_cbom import reference
from tools.v2_semantics import handshake_questions

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "measurements/v2"
ARCHIVE = "v2-handshakes.tar.gz"


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def offer_catalogue():
    profiles = {}
    for name in ("profiles.json", "profiles_batch2.json", "v2/profiles.json"):
        profiles.update(json.loads((ROOT / "profiles" / name).read_bytes())["profiles"])
    return {"profiles": profiles}


def unpack(source, directory, entry):
    if source.stat().st_size != entry["bytes"] or release_check.digest(source) != entry["sha256"]:
        raise ValueError("Supplement digest or size differs from catalogue")
    with tarfile.open(source, "r:gz") as archive:
        for member in archive:
            parts = Path(member.name).parts
            if (not member.isfile() or not parts or ".." in parts or Path(member.name).is_absolute()
                    or member.size > 16 * 1024 * 1024):
                raise ValueError("Unexpected archive member")
            dest = directory / member.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as out, archive.extractfile(member) as src:
                shutil.copyfileobj(src, out)


def validate_records(directory, manifest, profiles, seen):
    records = rows(directory / "handshakes.jsonl")
    want = {(ep["id"], pid, impl, rep) for ep in manifest["endpoints"]
            for pid, prof in profiles["profiles"].items()
            for impl in (("openssl", "go") if prof.get("go") else ("openssl",)) for rep in range(3)}
    for r in records:
        ep, pid, impl, rep = r["endpoint_id"], r["profile"], r["client"]["impl"], r["rep"]
        key = ep, pid, impl, rep
        hid = f"{ep}__{pid}__{impl}__r{rep}"
        if key not in want or r["handshake_id"] != hid or r["pcap"]["file"] != f"pcap/{hid}.pcap":
            raise ValueError("Duplicate or unexpected handshake")
        want.remove(key)
        path = directory / r["pcap"]["file"]
        digest = release_check.digest(path)
        if digest != r["pcap"]["sha256"] or digest in seen:
            raise ValueError("Capture digest mismatch or reuse")
        seen.add(digest)
        actual, client_records, server_records = release_check.capture_facts(path)
        if actual != r["pcap"]["ours"] or verify.norm(actual) != verify.norm(r["pcap"]["tshark"]):
            raise ValueError("Capture or second-decoder observation differs")
        offer = profiles["profiles"][pid]["offer"]
        ok, diffs = verify.conformance(offer, actual["client_hellos"])
        if not ok or not verify.client_matches_pcap(r["client"], actual):
            raise ValueError("Offer or client observation differs")
        r["conformance"] = {"ok": ok, "diffs": diffs}
        if actual["outcome"] == "ok":
            release_check.completed_evidence(actual["negotiated_version"], client_records, server_records,
                                             r["completion_witness"], impl)
        elif not any(a["level"] == 2 for a in actual["alerts_server"]):
            raise ValueError("Missing fatal server alert")
    if want:
        raise ValueError("Missing handshake")
    return records


def derive(destination, label_paths, hosts):
    answers = handshake_questions(*(rows(p) for p in label_paths))
    truth = {"hosts": hosts, "endpoints": {ep: answers[ep] for ep in hosts.values()},
             "label_sha256": [release_check.digest(p) for p in label_paths]}
    validate(truth, GROUND_SCHEMA)
    blob = encoded(truth)
    (destination / "ground_truth.json").write_bytes(blob)
    for version in ("1.6", "1.7"):
        folder = destination / "cbom" / version
        folder.mkdir(parents=True)
        for host, ep in sorted(hosts.items()):
            (folder / f"{ep}.json").write_bytes(encoded(reference(host, ep, blob, version)))


def reproduce(source, output, *, compare=True):
    catalogue = json.loads((REFERENCE / "evidence_archives.json").read_bytes())["archives"][ARCHIVE]
    source = source / ARCHIVE if source.is_dir() else source
    if output.exists():
        raise ValueError("Choose a new output directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        stage = work / "results"
        stage.mkdir()
        unpack(source, work / "evidence", catalogue)
        inputs = work / "evidence"
        manifest_path = inputs / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        hosts = {e["host"]: e["id"] for e in manifest["endpoints"] if not e["id"].startswith(("CAL-", "DEMO-"))}
        if len(hosts) != 16 or len(manifest["endpoints"]) != 22 or "RT-03-cve" in hosts.values():
            raise ValueError("Unexpected v2 endpoint set")
        profiles = offer_catalogue()
        profile_path = work / "profiles.json"
        profile_path.write_bytes(encoded(profiles))
        labels, seen = [], set()
        for number, expected in enumerate(catalogue["execution_labels_sha256"], 1):
            directory = inputs / f"execution-{number}"
            records = validate_records(directory, manifest, profiles, seen)
            verified_input = work / "verified.jsonl"
            verified_input.write_text("".join(json.dumps(r) + "\n" for r in records))
            label = stage / f"labels-{number}.jsonl"
            rc = verify.main([str(verified_input), "--manifest", str(manifest_path),
                              "--profiles", str(profile_path), "--out", str(label)])
            if rc or release_check.digest(label) != expected:
                raise ValueError("Replayed labels differ from the verified execution")
            labels.append(label)
        derive(stage, labels, hosts)
        if compare:
            for path in stage.rglob("*"):
                if path.is_file() and path.read_bytes() != (REFERENCE / path.relative_to(stage)).read_bytes():
                    raise ValueError(f"Replayed output differs: {path.name}")
        stage.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    reproduce(args.source, args.out)
    print("PASS 2 executions, 396 label rows, 16 scored endpoints, 32 reference CBOMs")
