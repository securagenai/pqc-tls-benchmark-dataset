# Fixed-build TLS lab

From the repository root, run `make lab-up` with Docker Compose, Python 3.11 or later, and the OpenSSL command-line client installed. To use local source tarballs, set `LAB_SOURCES` to the directory containing the OpenSSL and nginx archives named in `lab/versions.env`. The build verifies their SHA-256 digests before compiling. The endpoint map and the path to the public lab CA certificate appear at startup.

Run your tool in a container on `pqcbench-lab-net` and use the printed DNS names on port 443. Mount the public CA certificate if your tool needs it. Keep the CA signing key on the host. On Docker Desktop for macOS or Windows, run containerized clients the same way. For a host-native client, run `make lab-up LAB_LOCALHOST=1` in a terminal and keep it open. Use the printed loopback port and the endpoint’s lab hostname for SNI and certificate validation. The localhost profile uses Docker's standard-input/output connection to a helper on the internal network. Press Ctrl+C to close the loopback listeners. In a separate terminal, use `make lab-down` to stop the project. [X] Run `fixed-matrix-1`, localhost profile and listener inspection.

`make lab-down` stops the project and removes its network. Certificates persist under `~/.local/state/pqcbench-lab` by default. To choose another private location, set `PQC_LAB_STATE` to an absolute directory outside the checkout and use that setting for startup and measurement.

The default topology contains 16 scored endpoints and CAL-01 through CAL-04. Use `make lab-up LAB_DEMO=1` to include both demonstration hops. Existing lab state retains its CA; startup extends the leaf certificate to cover the new names. [X] Run `v2-lab-smoke`, startup and certificate inspection.

Build the fixed server locally with `make lab-image`. The versioned image is `ghcr.io/securagenai/pqc-tls-lab:2.0.0`, for `linux/amd64` only. Other platforms can build locally or run the amd64 image under emulation. To use a locally loaded release image, run `make lab-up LAB_IMAGE=ghcr.io/securagenai/pqc-tls-lab:2.0.0`. The lab mounts fresh local certificates at runtime. [Definition]
