# Data disclosures

This page explains the sensitive-looking material identified by the recorded checks of the released files, and what it is. Retained evidence bytes are preserved so that the replay can reproduce the results.

## Lab-only network material

All Docker-lab endpoints and scanners ran on an isolated Docker network with private addresses in the 10.211.0.x range and host names under `lab.test`. No public service was scanned. Certificates, keys and session material of the Docker lab were generated for this isolated testbed under a disposable lab certificate authority ("pqclab test CA"). The early sandbox fixtures have separate provenance, described below.

## Early parser regression captures

Three early TLS parser regression captures, `tests/fixtures/real_openssl30_direct.pcap`, `tests/fixtures/real_openssl30_hrr.pcap` and `tests/fixtures/real_openssl30_tls12.pcap`, contain two private IPv4 addresses from the private 10.x.x.x block (RFC 1918). They come from sandbox tests made before the Docker lab was built, not from scans of public targets. The records do not establish whether these addresses were assigned by Docker.

## Address-shaped byte patterns

Five byte sequences in two calibration captures, `scanners/sslyze@6.1.0/s2-calibration-v31/CAL-02/traffic.pcap` and `scanners/sslyze@6.3.1/calibration/CAL-02/rep2/traffic.pcap`, match an IPv6-shaped text pattern. They are TCP sequence and acknowledgement numbers and other TCP header fields, not endpoint addresses, certificate fields, URLs or HTTP headers.

## Paths in testssl.sh outputs

Twelve path strings in retained testssl.sh outputs, for example in `scanners/testssl.sh@3.2.5/calibration/stdout.txt` and `tests/fixtures/scanners_v32/testssl.sh_rep1.txt`, name the OpenSSL executable bundled inside the testssl.sh container image, under that image's tool account. They are not locations on the lab host. [X] Three additional retained testssl.sh 3.3dev build/calibration strings have the same container-executable meaning.

## Paths of the lab machine in the original archives

[X] The original evidence archives retain an absolute workspace path under the generic root account and temporary-file references under `/tmp/`. The same workspace path occurs in six supplementary calibration invocation records and all 108 scored invocation records. These paths identify the lab workspace and temporary storage. Paths under `/home/testssl/` belong to the scanner container. [X] The numbered Docker build step in the supplementary SSLyze build log records the container wheel cache at `/root/.cache/pip/wheels`. The server shutdown logs also retain the Linux/WSL2 kernel string disclosed in NOTICE N06 and dataset card K26.

## A TLS 1.2 session master key

The OpenSSL client transcript `tests/fixtures/real_openssl30_tls12.client.txt` contains the session master key of one TLS 1.2 connection, from a sandbox loopback test on 7 November 2026. It decrypts the single connection in `tests/fixtures/real_openssl30_tls12.pcap`, which is kept as parser test material. A session master key is specific to one session; it is not a long-term private key, and the retained records identify no service outside the sandbox.

[X] The archived OpenSSL client transcripts also contain session master keys from disposable TLS 1.2 lab handshakes. The early fixture above concerns a separate sandbox session.

## Historical comments in pinned source snapshots

Six source files in the content-addressed snapshots under `frozen/` (`tools/client_obs.py`, `tools/run_matrix.py` and `tools/tshark_adapter.py` in each of two snapshots) contain comments that refer to internal development notes and step labels. They are part of the authenticated original source and are kept unchanged because the replay loads these snapshots. They give no instruction to a reader of this package.

## Third-party tool outputs

Original scanner outputs, invocation records and captures retain their recorded bytes. Excerpts shown in documentation may have terminal colour codes removed and are marked as such. Licences of the evaluated tools are listed in `NOTICE`.

## Supplementary capture scope

[X] testssl.sh 3.3dev sidecar captures retain 240 UDP/443 packets and 132 TCP/80 packets, all within the lab network. The full supplementary capture check found no out-of-lab IPv4 packet. TCP/443 connections remain the comparable scoring scope; sidecar traffic is not silently counted as TLS offers. The archive catalogue identifies the retained supplementary evidence.

## Historical pre-specification documents

[X] The historical pre-specification documents are shipped unchanged because replay verifies their hashes as part of the frozen inputs. They retain internal working labels and use the file name “internal pre-specification”. Here this denotes an internal, commit-timestamped pre-specification, not an external registration. Historical wording and amendments remain evidence of the rules in use at the time; they are not new instructions to the reader.

[X] This also covers the root-level historical pre-specification authenticated by the SSLyze 6.3.1 freeze lock. Its bytes differ from the frozen snapshot copies, so it is retained separately with its own hash pin.

[X] The root-level pilot pre-specification is also shipped unchanged for its historical callers, byte-identical to the two frozen copies and authenticated by the same SHA-256 pin.

[X] The original archives contain `m4/REPORT.md`, `m7/REPORT.md`, `m8b-1/REPORT.md` and `m8b-2/REPORT.md`. The `s2b-scoring-review.tar.gz` and `s2b-final.tar.gz` archives contain `s2b/SCORING_REPORT.md` and `s2b/scoring_report_generation.py`. Both archives and `s2b.tar.gz` contain `s2b/SCORING_STOPPED`. These run reports are contemporaneous laboratory records. They retain internal milestone labels (M-numbers), notes that later steps required separate approval, a provenance caveat about a failed commit attempt in m4, and the stop note recorded when scoring was halted for adapter review. They are kept unchanged because the replay authenticates them.

## Historical build-patch headers

[X] The unchanged sslscan Makefile patch retains the original build-tree path in its diff header. That header identifies where the patch was applied during the build; it is not an input expected inside the downloaded package. The public patch copy is authenticated by the same SHA-256 as the retained original.

## Authenticated Python entry points

[X] Some command entry points execute the exact Python implementation already retained in a hash-pinned snapshot. Each entry point names its full snapshot path; the loader checks the index and SHA-256 before execution and preserves the original package-root context. The snapshot bytes, including historical documentation references, remain unchanged.

## Historical scoring and acquisition tools

[X] The package ships these historical tools byte for byte because replay authenticates their inputs. The tools retain internal stage labels and run directory names. One tool also retains a revision identifier from the nonpublic repository. The identifier alone does not reveal its contents without access to that repository.

## Supplementary source metadata and attribution

[X] The distribution archive reduces upstream pin metadata to public source identifiers, versions, timestamps, ancestry results and verification digests. Each projection records the SHA-256 of the original API record retained privately. Credited researchers appear in references and upstream copyright holders in notices. Verbatim licence texts preserve their historical mailboxes. See the supplementary archive catalogue and its notice.

[X] The pqaudit 0.3.0 archive contains the terminal output and lab traffic for both trust configurations. Public invocation records retain measurement fields and the original record digests. Cargo metadata records public package identifiers and licence declarations.
