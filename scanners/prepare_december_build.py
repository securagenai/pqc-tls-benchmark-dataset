"""Prepare the pinned amd64 scanner build contexts from public distribution files."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import tomllib
import urllib.request

SCANNERS = Path(__file__).resolve().parent
TOOLS = ("sslyze@7.0.0", "testssl.sh@3.3dev-8ec2dc23a0d9", "pqaudit@0.4.0")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(record, cache, download):
    name = record["url"].rsplit("/", 1)[1]
    path = cache / name
    if not path.exists() and download:
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            stage = Path(tmp) / name
            with urllib.request.urlopen(record["url"], timeout=120) as src, stage.open("wb") as out:
                shutil.copyfileobj(src, out)
            if digest(stage) != record["sha256"]:
                raise ValueError(f"Digest mismatch for {name}")
            stage.replace(path)
    if digest(path) != record["sha256"]:
        raise ValueError(f"Digest mismatch for {name}")
    return path


def extract(path, destination):
    with tarfile.open(path) as archive:
        archive.extractall(destination, filter="data")


def prepare(tool, cache, out, download):
    build = SCANNERS / tool / "build"
    def record(name):
        return json.loads((build / name).read_bytes())
    source = record("source.json")
    if tool.startswith("sslyze@"):
        for package in record("artifacts.json"):
            shutil.copy(artifact(package, cache, download), out)
        shutil.copy(build / "requirements.lock", out)
    elif tool.startswith("testssl.sh@"):
        with tempfile.TemporaryDirectory() as tmp:
            extract(artifact(source["archive"], cache, download), tmp)
            tree = Path(tmp) / ("testssl.sh-" + source["commit"])
            for name, checksum in record("runtime-files.json").items():
                if digest(tree / name) != checksum:
                    raise ValueError(f"Distribution file mismatch: {name}")
                (out / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(tree / name, out / name)
    else:
        extract(artifact(source["crate"], cache, download), out)
        package = out / tool.replace("@", "-")
        if (package / "Cargo.lock").read_bytes() != (build / "Cargo.lock").read_bytes():
            raise ValueError("The crate lockfile differs from the published dependency record")
        dependencies = record("dependencies.json")
        locked = {(r["name"], r["version"], r["checksum"])
                  for r in tomllib.loads((package / "Cargo.lock").read_text())["package"] if "source" in r}
        if locked != {(r["name"], r["version"], r["sha256"]) for r in dependencies}:
            raise ValueError("The dependency records differ from the crate lockfile")
        vendor = out / "vendor"
        vendor.mkdir()
        for dep in dependencies:
            extract(artifact(dep, cache, download), vendor)
            root = vendor / (dep["name"] + "-" + dep["version"])
            files = {f.relative_to(root).as_posix(): digest(f) for f in sorted(root.rglob("*"))
                     if f.is_file() and f.name != ".cargo-checksum.json"}
            (root / ".cargo-checksum.json").write_text(json.dumps({"files": files, "package": dep["sha256"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=TOOLS)
    parser.add_argument("cache", type=Path, help="directory of archives named by their URL basename")
    parser.add_argument("out", type=Path, help="new directory for the build context")
    parser.add_argument("--download", action="store_true", help="fetch missing pinned archives")
    args = parser.parse_args()
    if args.out.exists():
        parser.error("Choose a new output directory")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
        stage = Path(tmp) / "context"
        stage.mkdir()
        prepare(args.tool, args.cache, stage, args.download)
        stage.rename(args.out)


if __name__ == "__main__":
    main()
