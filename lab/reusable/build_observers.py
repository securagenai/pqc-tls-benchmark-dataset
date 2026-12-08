"""Build the amd64 matrix clients and decoders from their pinned inputs."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from build_fixed import ROOT

HERE = Path(__file__).resolve().parent
GO_IMAGE = "pqcbench-lab/go-client:1.26"
CAPTURE_IMAGE = "pqcbench-lab/capture:4.4.19"


def fetch(package, dest):
    relative = package["filename"]
    url = f"https://snapshot.debian.org/archive/{package['archive']}/20261107T000000Z/{relative}"
    path = dest / Path(relative).name
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=120) as response, path.open("wb") as out:
                shutil.copyfileobj(response, out)
            break
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != package["sha256"]:
            raise ValueError(f"{path.name}: digest mismatch")


def main():
    pins = dict(line.split("=", 1) for line in (ROOT / "lab/versions.env").read_text().splitlines()
                if line and not line.startswith("#"))
    build = ["docker", "build", "--no-cache", "--network=none", "--pull=false", "--platform=linux/amd64"]
    subprocess.run([*build, "--build-arg", "GOLANG_BASE=" + pins["GOLANG_BASE"],
                    "--build-arg", "DEBIAN_BASE=" + pins["DEBIAN_BASE"],
                    "--tag", GO_IMAGE, str(ROOT / "clients/go")], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        context = Path(tmp)
        debs = context / "packages"
        debs.mkdir()
        packages = json.loads((HERE / "capture-packages.json").read_text())
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda p: fetch(p, debs), packages))
        shutil.copyfile(ROOT / "tools/tshark_adapter.py", context / "tshark_adapter.py")
        shutil.copyfile(HERE / "Capture.Dockerfile", context / "Dockerfile")
        subprocess.run([*build, "--build-arg", "DEBIAN_BASE=" + pins["DEBIAN_BASE"],
                        "--tag", CAPTURE_IMAGE, str(context)], check=True)


if __name__ == "__main__":
    main()
