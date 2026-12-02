#!/usr/bin/env python3
"""Run every (endpoint x profile x client x repetition), capture pcap, record JSONL.

[X] Requires built images and the lab services started with make up.
The --dry-run option prints commands without executing them.

    python3 tools/run_matrix.py --run-id 2026-11-08a [--reps 3] [--only KX-02] [--dry-run]

Outputs runs/<run_id>/{handshakes.jsonl, pcap/, client/, run_meta.json}
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import client_obs
import tlsparse
import verify

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NET = "pqclab-net"
IMG_OPENSSL_CLIENT = "pqclab/nginx-openssl:{ver}"
IMG_GO_CLIENT = "pqclab/go-client:local"
IMG_CAPTURE = "pqclab/capture:local"
CLIENT_OPENSSL_VERSION = "3.5.7"   # client-side OpenSSL build; keep == versions.env OPENSSL_FIXED
SCHEMA_VERSION = "0.1"


def sh(cmd, dry, timeout=60, check=False):
    print("+", " ".join(shlex.quote(c) for c in cmd), file=sys.stderr)
    if dry:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{p.stderr}")
    return p


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def image_digest(image, dry):
    if dry:
        return "sha256:DRYRUN"
    p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True, text=True)
    return p.stdout.strip() or None


TARGETS = {
    'KX-01': ('ep-kx01', 'kx01.lab.test'), 'KX-02': ('ep-kx02', 'kx02.lab.test'),
    'PV-01': ('ep-pv01', 'pv01.lab.test'), 'RT-01': ('ep-rt01', 'rt01.lab.test'),
    'RT-03-fixed': ('ep-rt03-fixed', 'rt03f.lab.test'), 'RT-03-cve': ('ep-rt03-cve', 'rt03c.lab.test'),
    'KX-03': ('ep-kx03', 'kx03.lab.test'), 'KX-03a': ('ep-kx03a', 'kx03a.lab.test'),
    'KX-04': ('ep-kx04', 'kx04.lab.test'), 'KX-05': ('ep-kx05', 'kx05.lab.test'),
    'KX-02-t13': ('ep-kx02t13', 'kx02t13.lab.test'), 'RT-02': ('ep-rt02', 'rt02.lab.test'),
}


def validate_endpoint(ep):
    if TARGETS.get(ep['id']) != (ep['container'], ep['host']):
        raise ValueError('Endpoint is outside the matrix allowlist')


def client_cmd(impl, ep, prof):
    validate_endpoint(ep)
    target = f"{ep['host']}:443"
    certs = f"{ROOT}/lab/certs:/certs:ro"
    if impl == "openssl":
        return ["docker", "run", "--rm", "--network", NET, "-v", certs,
                IMG_OPENSSL_CLIENT.format(ver=CLIENT_OPENSSL_VERSION),
                "/opt/openssl/bin/openssl", "s_client", "-connect", target, "-servername", ep["host"],
                "-CAfile", "/certs/ca.pem", "-verify_return_error", "-msg"] + prof["openssl"]
    if impl == "go":
        g = prof["go"]
        return ["docker", "run", "--rm", "--network", NET, "-v", certs, IMG_GO_CLIENT,
                "-addr", target, "-sni", ep["host"], "-curves", ",".join(map(str, g["curves"])),
                "-min", g["min"], "-max", g["max"], "-ca", "/certs/ca.pem"]
    raise ValueError(impl)


def one(run_dir, ep, pid, prof, impl, rep, dry):
    validate_endpoint(ep)
    hs_id = f"{ep['id']}__{pid}__{impl}__r{rep}"
    pcap_dir = os.path.join(run_dir, "pcap")
    cap_name = f"cap-{hs_id}".replace("_", "-").lower()
    sh(["docker", "run", "-d", "--rm", "--name", cap_name, "--net", f"container:{ep['container']}",
        "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "-v", f"{pcap_dir}:/pcap", IMG_CAPTURE,
        "tcpdump", "-i", "eth0", "-U", "-s", "0", "-w", f"/pcap/{hs_id}.pcap", "tcp", "port", "443"],
       dry, check=True)
    if not dry:
        time.sleep(1.5)
    t0 = dt.datetime.now(dt.timezone.utc).isoformat()
    cmd = client_cmd(impl, ep, prof)
    p = sh(cmd, dry, timeout=40)
    raw = (p.stdout or "") + "\n--- stderr ---\n" + (p.stderr or "")
    if not dry:
        time.sleep(1.0)
    sh(["docker", "stop", "-t", "3", cap_name], dry)
    if not dry:
        time.sleep(0.5)
    with open(os.path.join(run_dir, "client", f"{hs_id}.txt"), "w") as f:
        f.write(raw)
    if dry:
        return None
    client = client_obs.parse_openssl(raw) if impl == "openssl" else client_obs.parse_go(p.stdout or '{"outcome":"error"}')
    client["impl"] = impl
    pcap_path = os.path.join(pcap_dir, f"{hs_id}.pcap")
    conns = tlsparse.parse_pcap(pcap_path) if os.path.exists(pcap_path) else []
    ours = conns[0] if len(conns) == 1 else None
    tsh = None
    try:  # tshark runs inside the capture image so the host needs nothing installed
        tp = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{pcap_dir}:/pcap:ro", IMG_CAPTURE,
                             "python3", "/tools/tshark_adapter.py", f"/pcap/{hs_id}.pcap"],
                            capture_output=True, text=True, timeout=90)
        tsh = json.loads(tp.stdout) if tp.returncode == 0 and tp.stdout.strip() else None
        if tsh and "error" in tsh:
            tsh = None
    except Exception:
        tsh = None
    ok, diffs = verify.conformance(prof["offer"], ours["client_hellos"] if ours else [])
    if ours is None:
        diffs = [f"expected exactly 1 TCP connection in pcap, found {len(conns)}"]
        ok = False
    return {
        "schema_version": SCHEMA_VERSION, "handshake_id": hs_id, "endpoint_id": ep["id"], "profile": pid,
        "rep": rep, "ts_start": t0,
        "endpoint": {"container": ep["container"], "host": ep["host"], "openssl": ep["openssl"],
                     "config_sha256": sha256_file(os.path.join(ROOT, ep["config"]))},
        "client": client, "client_cmd": cmd,
        "pcap": {"file": f"pcap/{hs_id}.pcap", "sha256": sha256_file(pcap_path) if os.path.exists(pcap_path) else None,
                 "ours": ours, "tshark": tsh},
        "conformance": {"ok": ok, "diffs": diffs},
    }


def repository_state(allow_dirty=False):
    result = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                            capture_output=True, text=True, check=True)
    status = result.stdout
    if status and not allow_dirty:
        raise RuntimeError("Working tree is dirty; commit changes or explicitly use --allow-dirty")
    return {"allow_dirty": allow_dirty, "dirty": bool(status), "git_status_porcelain": status}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--only", action="append", help="endpoint id (repeatable)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--batch2", action="store_true")
    ap.add_argument("--currency", action="store_true")
    a = ap.parse_args(argv)
    if a.currency and (not a.batch2 or a.allow_dirty or a.only or a.reps != 3):
        ap.error("currency requires full --batch2, three repetitions and a clean tree")
    provenance = repository_state(a.allow_dirty)
    with open(os.path.join(ROOT, 'manifests', 'endpoints.json')) as source:
        manifest = json.load(source)
    with open(os.path.join(ROOT, 'profiles', 'profiles.json')) as source:
        profiles = json.load(source)
    if a.batch2:
        from design_batch2 import combined
        manifest = combined()
        with open(os.path.join(ROOT, 'profiles', 'profiles_batch2.json')) as source:
            profiles['profiles'].update(json.load(source)['profiles'])
    currency = None
    if a.currency:
        from server_currency import prepare_manifest, check_images
        manifest = prepare_manifest(manifest)
        currency = check_images(manifest, dry=a.dry_run)
    eps, profs = manifest['endpoints'], profiles['profiles']
    for ep in eps: validate_endpoint(ep)
    if a.only and set(a.only) - {e['id'] for e in eps}: raise ValueError('Unknown endpoint')
    run_dir = os.path.join(ROOT, "runs", a.run_id)
    if os.path.exists(run_dir): raise FileExistsError('Preserve previous run evidence')
    for d in ("pcap", "client"):
        os.makedirs(os.path.join(run_dir, d), exist_ok=True)
    meta = {"run_id": a.run_id, "started": dt.datetime.now(dt.timezone.utc).isoformat(), "reps": a.reps,
            "images": {i: image_digest(i, a.dry_run) for i in
                       [IMG_GO_CLIENT, IMG_CAPTURE] + [IMG_OPENSSL_CLIENT.format(ver=v) for v in {"3.5.5", "3.5.7"}]},
            "git_commit": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT).stdout.strip()}
    for name, data in [('manifest.json', manifest), ('profiles.json', profiles)]:
        with open(os.path.join(run_dir, name), 'w') as f: json.dump(data, f, indent=2)
    meta['batch2'] = a.batch2
    if currency is not None:
        meta['currency'] = currency
        meta['images'].update(currency['images'])
    meta['inputs'] = {name: sha256_file(os.path.join(run_dir, name)) for name in ('manifest.json', 'profiles.json')}
    meta.update(provenance)
    json.dump(meta, open(os.path.join(run_dir, "run_meta.json"), "w"), indent=2)
    out = open(os.path.join(run_dir, "handshakes.jsonl"), "a")
    for ep in eps:
        if a.only and ep["id"] not in a.only:
            continue
        for pid, prof in profs.items():
            impls = ["openssl"] + (["go"] if prof.get("go") else [])
            for impl in impls:
                for rep in range(a.reps):
                    r = one(run_dir, ep, pid, prof, impl, rep, a.dry_run)
                    if r:
                        out.write(json.dumps(r) + "\n")
                        out.flush()
    print(f"done: {run_dir}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
