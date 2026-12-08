"""Build the reusable lab's fixed server from authenticated source archives."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TAG = "pqcbench-v2/nginx-openssl:3.5.7-nginx1.30.4"


def build(source=None, package=False):
    pins = dict(line.split("=", 1) for line in (ROOT / "lab/versions.env").read_text().splitlines()
                if line and not line.startswith("#"))
    openssl = pins["OPENSSL_FIXED"]
    nginx = pins["NGINX_VERSION"]
    sources = [
        (f"openssl-{openssl}.tar.gz", f"https://github.com/openssl/openssl/releases/download/openssl-{openssl}",
         "openssl.tar.gz", pins["OPENSSL_FIXED_SHA256"]),
        (f"nginx-{nginx}.tar.gz", "https://nginx.org/download", "nginx.tar.gz", pins["NGINX_SHA256"]),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        context = Path(tmp)
        for name, base, dest, digest in sources:
            archive = context / dest
            if source:
                shutil.copyfile(Path(source) / name, archive)
            else:
                with urllib.request.urlopen(f"{base}/{name}", timeout=90) as response, archive.open("wb") as out:
                    shutil.copyfileobj(response, out)
            with archive.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    raise ValueError(f"Digest mismatch for {name}")
        shutil.copyfile(Path(__file__).with_name("Fixed.Dockerfile"), context / "Dockerfile")
        shutil.copyfile(ROOT / "lab/images/nginx-openssl/check-linkage.sh", context / "check-linkage.sh")
        cmd = ["docker", "build", "--no-cache", "--pull=false", "--network=none", "--tag", TAG]
        if package:
            cmd.extend(["--platform", "linux/amd64", "--tag",
                        f"ghcr.io/securagenai/pqc-tls-lab:{openssl}-nginx{nginx}"])
        for key in ("OPENSSL_FIXED", "OPENSSL_FIXED_SHA256", "NGINX_VERSION", "NGINX_SHA256"):
            cmd.extend(["--build-arg", f"{key}={pins[key]}"])
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        cmd.extend(["--build-arg", f"REVISION={revision}", "--build-arg", f"VERSION={openssl}-nginx{nginx}"])
        subprocess.run([*cmd, str(context)], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="directory containing the two pinned source tarballs")
    parser.add_argument("--package", action="store_true", help="also tag the amd64 image for GHCR")
    args = parser.parse_args()
    build(args.source, args.package)
