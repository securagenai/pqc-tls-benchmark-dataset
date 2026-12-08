"""Manage the fixed-build endpoints in their own Docker Compose project."""
import argparse
import asyncio
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from build_fixed import ROOT, TAG
from localhost_access import serve

PROJECT = "pqcbench-lab"
NETWORK = f"{PROJECT}-net"
FIRST_HOST_PORT = 18443


def endpoints(demo=False):
    records = []
    for name in ("endpoints", "endpoints_batch2"):
        data = json.loads((ROOT / "manifests" / f"{name}.json").read_text())
        records.extend(e for e in data["endpoints"] if e["openssl"] == "3.5.7")
    for number in ("01", "02"):
        service = f"cal{number}"
        records.append(dict(id=f"CAL-{number}", host=f"{service}.lab.test",
                            config=f"lab/configs/{service}/nginx.conf"))
    additions = json.loads((ROOT / "manifests/v2/ordinary_endpoints.json").read_text())
    records.extend(row for row in additions["endpoints"] if demo or not row["id"].startswith("DEMO-"))
    return records


def state_dir():
    default = Path.home() / ".local" / "state" / PROJECT
    state = Path(os.environ.get("PQC_LAB_STATE", default)).expanduser().resolve()
    if state.is_relative_to(ROOT):
        raise ValueError("Choose PQC_LAB_STATE outside the checkout")
    return state


def prepare_pki(state, hosts):
    with (state / ".pki.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _prepare_pki(state, hosts)


def _prepare_pki(state, hosts):
    target = state / "pki"
    if target.exists():
        for path in ("lab/certs/ca.pem", "leaf/leaf.pem", "leaf/leaf.key"):
            if not (target / path).is_file():
                raise RuntimeError(f"Incomplete lab PKI: {path}")
        cert = target / "leaf/leaf.pem"
        names = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-noout",
                                         "-ext", "subjectAltName"], text=True)
        present = {name.strip()[4:] for name in names.splitlines()[-1].split(",")
                   if name.strip().startswith("DNS:")}
        if not set(hosts).issubset(present):
            with tempfile.TemporaryDirectory(dir=state) as temp:
                renew_leaf(target / "lab/certs", Path(temp), cert, hosts)
        (target / "lab/certs/ca.pem").chmod(0o444)
        return
    with tempfile.TemporaryDirectory(dir=state) as temp:
        staging = Path(temp)
        for directory in ("scripts", "lab", "leaf"):
            (staging / directory).mkdir()
        script = staging / "scripts/gen_certs.sh"
        shutil.copyfile(ROOT / "scripts/gen_certs.sh", script)
        subprocess.run(["bash", str(script)], check=True)
        ca = staging / "lab/certs"
        (ca / "ca.key").chmod(0o600)
        leaf = staging / "leaf"
        renew_leaf(ca, staging, leaf / "leaf.pem", hosts)
        (ca / "ca.pem").chmod(0o444)
        shutil.copyfile(ca / "leaf.key", leaf / "leaf.key")
        (ca / "leaf.key").chmod(0o600)
        # Bind mounts expose only the leaf files to the unprivileged nginx process.
        for path in leaf.iterdir():
            path.chmod(0o444)
        leaf.chmod(0o755)
        staging.rename(target)


def renew_leaf(ca, temp, cert, hosts):
    extensions = temp / "leaf.ext"
    extensions.write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=" +
                          ",".join("DNS:" + host for host in hosts) + "\n")
    fresh = temp / "new-leaf.pem"
    subprocess.run(["openssl", "x509", "-req", "-in", str(ca / "leaf.csr"), "-CA", str(ca / "ca.pem"),
                    "-CAkey", str(ca / "ca.key"), "-days", "3650", "-extfile", str(extensions),
                    "-out", str(fresh)], check=True)
    fresh.chmod(0o444)
    fresh.replace(cert)


def compose_model(rows, state, image=TAG):
    services = {}
    for row in rows:
        host = row["host"]
        service = host.split(".")[0]
        mounts = [
            ("leaf.pem", state / "pki/leaf/leaf.pem"),
            ("leaf.key", state / "pki/leaf/leaf.key"),
        ]
        volumes = [dict(type="bind", source=str(path), target=f"/certs/{name}", read_only=True)
                   for name, path in mounts]
        volumes.append(dict(type="bind", source=str(ROOT / row["config"]),
                            target="/etc/nginx/nginx.conf", read_only=True))
        spec = dict(image=image, pull_policy="never", volumes=volumes, read_only=True,
                    tmpfs=["/tmp"], cap_drop=["ALL"], security_opt=["no-new-privileges:true"],
                    sysctls={"net.ipv4.ip_unprivileged_port_start": "443"},
                    networks={"lab": {"aliases": [host]}})
        if row["id"].startswith("DEMO-"):
            spec["profiles"] = ["demo"]
        if row["id"] == "DEMO-edge":
            spec["depends_on"] = ["demo-origin"]
            volumes.append(dict(type="bind", source=str(state / "pki/lab/certs/ca.pem"),
                                target="/certs/ca.pem", read_only=True))
        services[service] = spec
    services["loopback"] = dict(image="pqcbench-lab/loopback:1", pull_policy="never", profiles=["localhost"],
                                networks=["lab"], read_only=True, cap_drop=["ALL"],
                                security_opt=["no-new-privileges:true"],
                                environment={"LAB_HOSTS": " ".join(row["host"] for row in rows)})
    return dict(name=PROJECT, services=services, networks={"lab": {"name": NETWORK, "internal": True,
                "ipam": {"config": [{"subnet": "10.211.1.0/24"}]}}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "down"))
    parser.add_argument("--localhost", action="store_true", help="publish distinct loopback ports")
    parser.add_argument("--demo", action="store_true", help="include the two-hop demonstration")
    args = parser.parse_args()
    state = state_dir()
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    all_rows = endpoints(demo=True)
    rows = all_rows if args.demo else endpoints()
    model = compose_model(all_rows, state, os.environ.get("LAB_IMAGE") or TAG)
    model["services"]["loopback"]["environment"]["LAB_HOSTS"] = " ".join(row["host"] for row in rows)
    command = ["docker", "compose", "--project-name", PROJECT, "-f", "-"]

    if args.demo or args.action == "down":
        command.extend(["--profile", "demo"])
    if args.localhost or args.action == "down":
        command.extend(["--profile", "localhost"])

    def compose(*arguments, capture=False):
        result = subprocess.run(command + list(arguments), input=json.dumps(model), text=True, check=True,
                                stdout=subprocess.PIPE if capture else None)
        return result.stdout.strip() if capture else None

    if args.action == "down":
        compose("down")
        return
    prepare_pki(state, [row["host"] for row in all_rows])
    compose("up", "-d", "--no-build", "--wait")
    for index, row in enumerate(rows):
        service = row["host"].split(".")[0]
        cid = compose("ps", "-q", service, capture=True)
        info = json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]
        address = info["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]
        local = f"   127.0.0.1:{FIRST_HOST_PORT + index}" if args.localhost else ""
        print(f'{row["id"]:12} {row["host"]:24} {address}:443{local}')
    print(f'CA certificate: {state / "pki/lab/certs/ca.pem"}')
    if args.localhost:
        cid = compose("ps", "-q", "loopback", capture=True)
        try:
            asyncio.run(serve(rows, cid, range(FIRST_HOST_PORT, FIRST_HOST_PORT + len(rows))))
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
