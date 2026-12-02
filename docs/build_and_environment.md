# Build and environment

Server source versions, base-image digests and scanner dependency locks are recorded with the evidence, together with image identifiers and checksums. The capture-image recipe does not individually pin its apt package versions. This page summarises them.

## Lab servers

| Component | Version |
|---|---|
| nginx | 1.30.4 (primary experiment); 1.30.6 on eleven endpoints in the newer-server runs |
| OpenSSL (servers) | 3.5.7; 3.5.5 for the pre-fix control RT-03-cve; 3.5.9 on eleven endpoints in the newer-server runs |
| Network | isolated Docker network, private addresses 10.211.0.x, host names under `lab.test` |
| Certificates | disposable lab certificate authority ("pqclab test CA") |
| Session caches | off |

The pre-fix control kept nginx 1.30.4 with OpenSSL 3.5.5 in every run.

## Label clients and parsers

| Component | Version |
|---|---|
| Client A | OpenSSL `s_client` from the lab's OpenSSL 3.5.7 build |
| Client B | Go client using the standard library TLS package. The build requires Go 1.26 or later. The archived client output records go1.26.10. |
| Parser 1 | the project's own TLS capture parser |
| Parser 2 | tshark |

## Scanners

| Scanner | Version | TLS library and build |
|---|---|---|
| sslscan | 2.2.3 | statically linked with OpenSSL 3.5.9 |
| testssl.sh | 3.2.5 | bundled OpenSSL 1.0.2-bad; system OpenSSL 3.5.0 in the image |
| SSLyze | 6.1.0 and 6.3.1 | nassl 5.4.0 with bundled OpenSSL 1.1.1w and 1.0.2e |
| pqaudit | 0.2.0 (Rust crate, github.com/YasogaN/pqaudit) | rustls with aws-lc-rs; bundled public root certificates |

Newer versions, run after the primary results:

| Scanner | Version | TLS library and build |
|---|---|---|
| sslscan | 2.2.4 | statically linked with OpenSSL 3.5.9 |
| testssl.sh | 3.3dev at commit 3edc351 | bundled OpenSSL 1.0.2-bad; system OpenSSL 3.5.0 in the image |
| SSLyze | development branch at commit 5401672 (declares 6.3.1) | nassl 7.0.0 with native OpenSSL 4.0.0, 1.1.1w and 1.0.2e; dnspython 2.9.2 |
| pqaudit | pqaudit 0.3.0 (Apache-2.0, tag v0.3.0, [pinned commit](https://github.com/YasogaN/pqaudit/commit/ea660e0a4d5d31e33a63db1b62c8fe582a982350)) | rustls; default invocation and a separate configuration adding only `--ca-file` with the lab CA |

Scanner program code was not changed; build files (Dockerfiles, sslscan’s Makefile and trust-store additions) were patched, as documented in the repository. The scanner builds use verified sources and recorded dependency locks. Their recipes include version pinning, build assertions and inventory logging, project-authored packaging where needed, and lab trust-store setup. The recorded build patches and their licence notices are shipped; unchanged scanner program code does not establish runtime equivalence. The lab certificate authority was added to each image's system trust store; SSLyze and pqaudit validate certificates against their own trust stores.

## Replay

The offline workflow requires Python 3.11 or later, tshark and the command-line dependencies listed by make check-deps. First fetch the catalogued evidence with make fetch-evidence, which verifies archive and member hashes; then make replay re-derives and byte-compares historical labels, ground truth and scores. The supplementary scanner results use make replay-newer separately. See replay.md for the commands and current proof scope.

## Trust-overlay inputs

[X] Before regenerating the trust overlays, `python3 scripts/export_scanner_roots.py` exports the original public CA bundles from the pinned scanner images and checks their recorded hashes. It creates containers with networking disabled, never starts them, and removes them after copying the bundle. Existing files are accepted only if their hashes match. Then `python3 scripts/prepare_scanner_trust.py` prepares the overlays. These commands are build steps, not part of offline replay.
