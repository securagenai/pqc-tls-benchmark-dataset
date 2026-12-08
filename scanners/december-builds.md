# December scanner builds

These linux/amd64 recipes reproduce the build inputs and system trust handling of the December measurements. Build from the repository root with Docker and Python 3.11.4 or newer. Choose a new temporary directory for each build. Set `TOOL` to `sslyze@7.0.0`, `pqaudit@0.4.0` or `testssl.sh@3.3dev-8ec2dc23a0d9`. [X] Run `release-1.2-builds`, stock and trust builds with cache disabled.

```sh
WORK=$(mktemp -d)
BUILD="scanners/$TOOL/build"
python3 scanners/prepare_december_build.py "$TOOL" "$WORK/cache" "$WORK/context" --download
```

For offline use, populate the cache with the files listed in the tool's pin and dependency records, using the final component of each URL as its filename, then omit `--download`. The preparer checks SHA-256 before use. SSLyze installs hash-locked wheels. pqaudit compiles the released crate with its locked, vendored dependencies. [X] Run `release-1.2-builds`.

For SSLyze and pqaudit, build the stock image and extract its system certificate bundle. Use a distinct local image tag for each tool if retaining multiple builds.

```sh
docker build --platform linux/amd64 --no-cache --network=none -f "$BUILD/Dockerfile" -t scanner-stock "$WORK/context"
docker run --rm --network none --entrypoint cat scanner-stock /etc/ssl/certs/ca-certificates.crt > "$WORK/system-roots.pem"
python3 scanners/prepare_december_trust.py "$TOOL" "$WORK/trust-context" --system-roots "$WORK/system-roots.pem"
```

For testssl.sh, first supply the package runtime. The shared [openSUSE recipe](testssl.sh@3.2.5/build/Dockerfile) defines the pinned base, package versions and the `base-leap` stage. Rebuilding this stage requires the pinned RPM versions to remain available. The [December package record](testssl.sh@3.3dev-8ec2dc23a0d9/build/primary-packages-resolved.txt) matches the [earlier record](testssl.sh@3.2.5/build/packages-resolved.txt). The measured build reused that installed package runtime. [X] Run `release-1.2-builds`.

```sh
docker build --platform linux/amd64 --no-cache --target base-leap -f scanners/testssl.sh@3.2.5/build/Dockerfile -t scanner-package-runtime "$WORK/context"
docker build --platform linux/amd64 --no-cache --network=none --build-arg PACKAGE_RUNTIME=scanner-package-runtime -f "$BUILD/Dockerfile" -t scanner-stock "$WORK/context"
python3 scanners/prepare_december_trust.py "$TOOL" "$WORK/trust-context"
```

For all three tools, add the historical public lab CA to the system trust paths. The preparer verifies the six file digests against the per-version record. The reusable lab generates a fresh CA separately. [X] Run `release-1.2-builds`.

```sh
docker build --platform linux/amd64 --no-cache --network=none --build-arg STOCK_IMAGE=scanner-stock -f "$BUILD/trust.Dockerfile" -t scanner-trust "$WORK/trust-context"
```
