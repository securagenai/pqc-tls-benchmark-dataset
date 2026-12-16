# PQC TLS key-exchange regression dataset

> **Latest version · 2.0.0**
>
> Release date: 2026-12-09 (UTC).
>
> With this version, the scored lab covers all three hybrid groups of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024) and pure ML-KEM-768 and ML-KEM-1024. Two independent executions confirmed all 198 endpoint/profile cells across the 16 scored endpoints, four calibration endpoints and both demonstration hops. [X] [V201](docs/public_claims_trace.md#v201)
>
> Run `make replay-v2 SOURCE="$SOURCE" OUT="$OUT"` to reproduce the [ground truth](measurements/v2/ground_truth.json) and [reference CBOMs](measurements/v2/cbom). Scanner measurements under the v2 design will follow in a later minor release; the scanner results below are v1 measurements. The [concept DOI](https://zenodo.org/doi/10.5281/zenodo.24372079) always resolves to the latest version.

[v2 endpoint and question design](docs/v2_design.md)

## Versions and supplements

| Acquisition or archive | Tools and versions | Date (UTC) | Offline replay |
|---|---|---|---|
| `v2-handshakes.tar.gz` | OpenSSL and Go TLS clients | 2026-12-08 | `make replay-v2 SOURCE="$SOURCE" OUT="$OUT"` |
| `Primary acquisition (s2b.tar.gz)` | sslscan 2.2.3, SSLyze 6.1.0, testssl.sh 3.2.5, pqaudit 0.2.0 | 2026-11-08 | `make replay` |
| `s3_sslyze631.tar.gz` | SSLyze 6.3.1 | 2026-11-10 | `make replay` |
| `s3_currency_scanners.tar.gz` | sslscan 2.2.3, testssl.sh 3.2.5, pqaudit 0.2.0 | 2026-11-10 | `make replay` |
| `newer-versions-20261118-v3.tar.gz` | sslscan 2.2.4, SSLyze dev 5401672, testssl.sh 3.3dev 3edc351 | 2026-11-18 | `make replay-newer SOURCE="$SOURCE" OUT="$OUT"` |
| `pqaudit-030-supplement.tar.gz` | pqaudit 0.3.0, default and lab-CA | 2026-11-21 | `make replay-newer SOURCE="$SOURCE/pqaudit-030-supplement.tar.gz" OUT="$OUT"` |
| `release-versions-202612.tar.gz` | SSLyze 7.0.0, testssl.sh 3.3dev 8ec2dc23a0d9, pqaudit 0.4.0 default and lab-CA | 2026-12-06 | `make replay-release SOURCE="$SOURCE" OUT="$OUT"` |

Set `SOURCE` to the local archive directory and `OUT` to a fresh directory for each replay. Run `make fetch-evidence SOURCE="$SOURCE"` before the primary and currency replays.

### Results at a glance

The four accuracy questions give 48 cells per configuration and acquisition. All columns use the strict policy. The final column shows correct answers under the retain-completed rule where measured (— otherwise). The other counts use the primary exit rule. Descriptive-only TLS 1.2 observations have their own column.

| Tool | Version | Configuration | Acquisition (UTC) | Correct | Wrong | Abstained | Descriptive only | Correct (retain-completed rule) |
|---|---|---|---|---:|---:|---:|---:|---:|
| pqaudit | 0.2.0 | default | 2026-11-08 | 0 | 0 | 48 | 0 | 0 |
| sslscan | 2.2.3 | default | 2026-11-08 | 48 | 0 | 0 | 0 | 48 |
| SSLyze | 6.1.0 | default | 2026-11-08 | 35 | 9 | 4 | 0 | 35 |
| testssl.sh | 3.2.5 | default | 2026-11-08 | 44 | 0 | 4 | 0 | 48 |
| SSLyze | 6.3.1 | default | 2026-11-10 | 35 | 9 | 4 | 0 | — |
| pqaudit | 0.2.0 | default | 2026-11-10 | 0 | 0 | 48 | 0 | — |
| sslscan | 2.2.3 | default | 2026-11-10 | 48 | 0 | 0 | 0 | — |
| testssl.sh | 3.2.5 | default | 2026-11-10 | 44 | 0 | 4 | 0 | — |
| sslscan | 2.2.4 | default | 2026-11-18 | 48 | 0 | 0 | 0 | 48 |
| SSLyze | dev 5401672 | default | 2026-11-18 | 44 | 0 | 4 | 0 | 44 |
| testssl.sh | 3.3dev 3edc351 | default | 2026-11-18 | 0 | 0 | 48 | 0 | 48 |
| pqaudit | 0.3.0 | lab-CA | 2026-11-21 | 18 | 2 | 16 | 12 | 18 |
| pqaudit | 0.3.0 | default | 2026-11-21 | 18 | 2 | 16 | 12 | 18 |
| pqaudit | 0.4.0 | lab-CA | 2026-12-06 | 23 | 0 | 13 | 12 | 23 |
| pqaudit | 0.4.0 | default | 2026-12-06 | 23 | 0 | 13 | 12 | 23 |
| SSLyze | 7.0.0 | default | 2026-12-06 | 48 | 0 | 0 | 0 | 48 |
| testssl.sh | 3.3dev 8ec2dc23a0d9 | default | 2026-12-06 | 0 | 0 | 48 | 0 | 48 |

testssl.sh 3.3dev exits nonzero after completed scans because it sums individual check return values. The primary rule therefore leaves those runs unscored. pqaudit 0.2.0 abstained because it could not validate the lab certificate.

The primary strict and lenient answers are in `eval/scores_B1/`. The earlier supplements are in `eval/newer_versions_20261118/` and `eval/pqaudit_030/`. All three December exit rules, both policies and per-repetition evidence are in `eval/release_versions_202612/supplementary_result.json`.

[December supplement](docs/supplements/release-versions-202612.md) · [Results overview](docs/results_overview.md) · [Static results explorer](space/index.html)

Evidence tags: [X] executed by the authors’ tooling; [V] verified from a primary source; [S] secondary or stated; [P] pending. Claim IDs link numbered claims to their evidence.

Project code is licensed under Apache-2.0 and project data under CC BY 4.0, chosen by the authors. Third-party material retains its upstream terms. [S] [R01](docs/public_claims_trace.md#r01)

Authors: Georgios Feretzakis (ORCID https://orcid.org/0000-0002-3597-1187) and Alexandros Papaspyridis (ORCID https://orcid.org/0000-0001-9234-8984). [S]

Affiliation: securagen.ai, Athens, Greece. Contact: research@securagen.ai (errata and questions). [S]


The primary experiment covers key-exchange group selection and retry behaviour on twelve nginx/OpenSSL 3.5 endpoints, with default invocations of sslscan 2.2.3, SSLyze 6.1.0, testssl.sh 3.2.5 and pqaudit (Rust crate, github.com/YasogaN/pqaudit) 0.2.0, plus a separate SSLyze 6.3.1 evaluation. [X] [R02](docs/public_claims_trace.md#r02)

It measures selected negotiation and capability questions, not Internet-wide scanner accuracy, certificate PQ security, other server stacks or every client offer. [Definition] [R03](docs/public_claims_trace.md#r03)


pqaudit is a third-party tool by the unrelated author of github.com/YasogaN/pqaudit; securagen.ai has no affiliation with any evaluated tool. [S] [R49](docs/public_claims_trace.md#r49)

## Main results

[Definition] **Strict** treats an omitted group in a presented inventory as a “no”; **lenient** treats that omission as abstention. Both abstain when the relevant field is absent. **Same-connection linkage** requires a claim to identify the very connection whose offer matches P1. **Derived** answers are inferred rather than directly reported; **unlinked** claims lack that qualifying connection; **descriptive_only** observations do not establish the scored predicate. These last three statuses are unscored, not incorrect answers. [Scoring implementation](tools/score_scanners_s2.py) and [glossary](#terms-used-in-the-results).

In this nginx/OpenSSL 3.5 lab, twelve endpoints produced 72 (endpoint, profile) results confirmed in two separate executions of 360 handshakes each. [X] [R20](docs/public_claims_trace.md#r20)

On the tested OpenSSL 3.5.7 servers, the hybrid-capable classical-preference case KX-03 and retry-to-classical case RT-02 give the defined P1 offer a classical group; P1 offers X25519MLKEM768, X25519 and P-256 in that order, with initial hybrid and X25519 shares. [X] [R21](docs/public_claims_trace.md#r21)

In this lab, RT-02 on OpenSSL 3.5.7 forces P-256 through a retry even though the defined P1 offer already carries a hybrid key share. [X] [R22](docs/public_claims_trace.md#r22)

On these OpenSSL 3.5.7 lab builds with server preference off, KX-03a is a reordered variant of KX-02 and matches it across all six tested offers; reordering within one tuple of equally preferred groups has no effect in these conditions. [X] [R23](docs/public_claims_trace.md#r23)

For the identically configured default-group pair RT-03 in this lab, OpenSSL 3.5.7 retries to the hybrid group while pre-fix 3.5.5 accepts X25519 without retry under P3, which advertises hybrid support but initially supplies only an X25519 share. [X] [R24](docs/public_claims_trace.md#r24)

P3 is a retry probe: it elicits a HelloRetryRequest only where the server prefers a tuple without the offered share; RT-02 and RT-03-cve accept the X25519 share. [X] [R55](docs/public_claims_trace.md#r55)

Under the primary output mappings described below, sslscan 2.2.3 has no wrong scored answer across twelve lab endpoints and testssl.sh 3.2.5 has none across the eleven endpoints with retained scored output; unanswered and unscored questions are excluded. [X] [R25](docs/public_claims_trace.md#r25)

In this lab, SSLyze 6.1.0 has nine strict-policy disagreements: ML-KEM groups omitted from its supported-curves list (counted as no under the strict policy, abstention under the lenient one), consistent with bundled OpenSSL 1.1.1w, which predates ML-KEM; version 6.3.1 gave identical answers. The request for ML-KEM discovery (issue #700) was open at our 15 November 2026 check; it was later closed with release 7.0.0 (29 November 2026), which adds a supported-groups check and was evaluated in the December supplement. [S] [R26](docs/public_claims_trace.md#r26)

pqaudit 0.2.0 could not complete certificate validation against the lab’s private certificate authority and therefore produced no scorable answer on the four primary accuracy questions. [X] [R27](docs/public_claims_trace.md#r27)

[Definition] Four accuracy questions only: hybrid support, pure ML-KEM support, completed TLS 1.2 and completed TLS 1.3 handshake. Each entry is **correct / wrong / abstained**, over 48 endpoint-question cells per policy; descriptive-only cells are shown separately. The other three questions concern unscored coverage.

| Scanner | Policy | Primary | Discard every nonzero exit | Retain completed sections |
|---|---|---|---|---|
| sslscan 2.2.3 | strict | 48/0/0 | 48/0/0 | 48/0/0 [X] [R56](docs/public_claims_trace.md#r56) |
| sslscan 2.2.3 | lenient | 34/0/14 | 34/0/14 | 34/0/14 [X] [R57](docs/public_claims_trace.md#r57) |
| SSLyze 6.1.0 | strict | 35/9/4 | 0/0/48 | 35/9/4 [X] [R58](docs/public_claims_trace.md#r58) |
| SSLyze 6.1.0 | lenient | 22/0/26 | 0/0/48 | 22/0/26 [X] [R59](docs/public_claims_trace.md#r59) |
| testssl.sh 3.2.5 | strict | 44/0/4 | 44/0/4 | 48/0/0 [X] [R60](docs/public_claims_trace.md#r60) |
| testssl.sh 3.2.5 | lenient | 35/0/13 | 35/0/13 | 38/0/10 [X] [R61](docs/public_claims_trace.md#r61) |
| pqaudit 0.2.0 | strict | 0/0/48 | 0/0/48 | 0/0/36 + 12 descriptive-only [X] [R62](docs/public_claims_trace.md#r62) |
| pqaudit 0.2.0 | lenient | 0/0/48 | 0/0/48 | 0/0/36 + 12 descriptive-only [X] [R63](docs/public_claims_trace.md#r63) |

Under a rule that discards every nonzero exit SSLyze has no scored answer; under a rule that keeps completed sections for every tool testssl.sh gains four correct answers on RT-02 under strict policy (three under lenient); neither symmetric rule produces a wrong answer for sslscan or testssl.sh. For SSLyze 6.1.0, counting supported-curves inventory omissions as negative answers under the strict policy yields nine wrong answers and 13 correct negative answers where the queried hybrid or pure ML-KEM group was not supported. [X] [R64](docs/public_claims_trace.md#r64)

Under the frozen exact-offer and same-connection linkage rule, sslscan 2.2.3, SSLyze 6.1.0 and testssl.sh 3.2.5 supply no scorable claim about the outcome for the defined P1 offer in this lab; this does not show that the tools cannot report negotiated groups. pqaudit is excluded from this coverage comparison because its primary probe did not complete. [X] [R28](docs/public_claims_trace.md#r28)

Two additional executions on the currency builds confirmed the same 72 results in each run: eleven endpoints used OpenSSL 3.5.9/nginx 1.30.6, while the pre-fix control retained OpenSSL 3.5.5/nginx 1.30.4. [X] [R29](docs/public_claims_trace.md#r29)

SSLyze 6.3.1, the stable release checked on 2026-11-10, uses the same nassl 5.4.0 and bundled OpenSSL 1.1.1w and produced all 168 answers/statuses identically to 6.1.0; this lab comparison spans both a scanner upgrade and the server upgrade above. [X] [R30](docs/public_claims_trace.md#r30)

With the scanner versions and primary output mappings held fixed, sslscan 2.2.3, testssl.sh 3.2.5 and pqaudit 0.2.0 produced all 504 answers/statuses identically on the currency endpoints and the original endpoints, including their documented execution exceptions. [X] [R31](docs/public_claims_trace.md#r31)


The links into `runs/` in this paragraph are available after `make fetch-evidence`. See the [handshake results](runs/m8b-2/labels.jsonl), [scanner results](eval/scores_B1/scores_v31_B1.json), the [paper](docs/documentation.pdf), and [additional scanner currency comparison](runs/s3_currency_scanners/scores.json).

## Upstream claimed capability

[Definition] This column describes upstream scope, not this benchmark’s scores or a claim that every documented feature was evaluated; sources accessed 2026-11-11.

| Evaluated tool | Claimed capability | Primary source |
|---|---|---|
| sslscan 2.2.3 | Upstream release 2.2.0 added post-quantum groups, including the ML-KEM hybrid groups (e.g. X25519MLKEM768); release 2.2.1 added the pre-standard hybrid X25519Kyber768Draft00. [V] [R50](docs/public_claims_trace.md#r50) | [2.2.0](https://github.com/rbsec/sslscan/releases/tag/2.2.0), [2.2.1](https://github.com/rbsec/sslscan/releases/tag/2.2.1) |
| testssl.sh 3.2.5 | The pinned changelog documents six KEM checks; its output separates KEMs offered from elliptic curves. [V] [R51](docs/public_claims_trace.md#r51) | [Upstream](https://github.com/testssl/testssl.sh/blob/v3.2.5/CHANGELOG.md) |
| SSLyze 6.1.0 / 6.3.1 | No ML-KEM support claim was found in the two pinned READMEs; the ML-KEM discovery request (issue #700) was open at our 15 November 2026 check and was later closed with release 7.0.0 (29 November 2026), which was evaluated in the December supplement. [V] [R52](docs/public_claims_trace.md#r52) | [Upstream](https://github.com/nabla-c0d3/sslyze/issues/700) |
| pqaudit 0.2.0 | The pinned README presents a PQC-specific readiness scanner, including hybrid/pure offers and HRR reporting. [V] [R53](docs/public_claims_trace.md#r53) | [Upstream](https://github.com/YasogaN/pqaudit/blob/v0.2.0/README.md) |

## Use the lab with your own tool

The versioned lab image is `ghcr.io/securagenai/pqc-tls-lab:2.0.0` for `linux/amd64` only. Other platforms can build from source locally or run the amd64 image under emulation. [Definition]

Start the sixteen fixed-build scored endpoints and four calibration endpoints with `make lab-up`. Attach your tool container to `pqcbench-lab-net` and use the printed hostnames and CA path. Fix your answer mapping on CAL-01 and CAL-02 before measuring the primary endpoints. Stop the lab with `make lab-down`. [X] [Fixed-build lab](lab/reusable/README.md).

The pre-fix control RT-03-cve, which runs OpenSSL 3.5.5 with CVE-2026-2673, is not part of the reusable lab; it remains reproducible through the documented v1 reproduction path.

Add the two-hop services with `make lab-up LAB_DEMO=1`. Run `make selfcheck TRUTH=v2 INPUT=answers.json OUT=report` for the sixteen-endpoint ground truth. [V2 self-check guide](docs/v2_selfcheck.md).

For the historical design, save the observed answers and run `make selfcheck INPUT=answers.json OUT=report`. The offline report gives strict and lenient counts and endpoint coverage against all twelve v1 endpoints. [X] [Self-check formats and limits](docs/selfcheck.md).

## Offline quick start

The offline quick start was tested on Linux with CPython 3.12.3 and tshark 4.2.2; it requires Python 3.11 or later, make, sh, bash, awk and the coreutils commands cat, chmod, dirname, mkdir and sha256sum, plus writable temporary/destination space and local evidence archives. No third-party Python packages, Git history or Docker are required. [X] [R04](docs/public_claims_trace.md#r04)


Download location: https://zenodo.org/doi/10.5281/zenodo.24372079 (latest version; use the archive digests recorded for each release). Mirror: https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset.

[X] Download the thirteen original archives listed in [the original catalogue](eval/evidence_archives.json) for fetch-evidence, replay and release-check. For replay-newer, also download the two files in [the supplementary catalogue](eval/supplementary_archives.json), `newer-versions-20261118-v3.tar.gz` and `pqaudit-030-supplement.tar.gz`. Keep all fifteen in the same directory for a zero-skip test run.

```sh
make check-deps
make fetch-evidence SOURCE=/path/to/evidence
make test SOURCE=/path/to/evidence
make replay
make release-check
make replay-newer SOURCE=/path/to/evidence OUT=/path/to/fresh/output
```

Archives are external assets identified by SHA-256; fetch verifies those hashes before extraction, and replay writes new outputs rather than changing evidence. [X] [R05](docs/public_claims_trace.md#r05)

For a second replay, use `make replay OUT=another-replay`; existing output directories are refused.

## What the results mean

A profile is a specified client offer: its TLS versions, ordered key-exchange groups and initial key shares (the client’s key-exchange contributions). A retry means the server requests another ClientHello before negotiation continues. [Definition] [R19](docs/public_claims_trace.md#r19)

P0, P1, P2 and P5 use OpenSSL and Go clients; P3 and P4 use only OpenSSL, and every accepted released handshake must have both parser observations present and agreeing. [X] [R06](docs/public_claims_trace.md#r06)

The defined P1 offer specifies versions, group order and key-share groups; it is not a captured browser or a claim about all browsers. [Definition] [R07](docs/public_claims_trace.md#r07)

A successful hybrid negotiation is positive capability evidence under the tested conditions; absence is bounded by the probe catalogue, and one classical negotiation does not establish absence. [Definition] [R08](docs/public_claims_trace.md#r08)

The output mappings for the twelve-endpoint evaluation were frozen before its scored outputs were read; six of its twelve endpoints and all four tools’ output formats had been seen in the pilot. This is an internal, commit-timestamped pre-specification, not an externally registered protocol. [S] [R09](docs/public_claims_trace.md#r09)

pqaudit 0.2.0 trusts only its bundled public roots and offers no CA override. Its certificate-validating probe reached a ServerHello in all 36 primary invocations (TLS 1.2 with X25519 on PV-01, TLS 1.3 elsewhere), but certificate validation failed on the lab's private CA, so this protocol could not evaluate a completed certificate-validating handshake. Its TLS 1.2 downgrade subtest counts a ServerHello as acceptance without completing the handshake and is reported descriptively in the completion-based sensitivity analysis. [X] [R10](docs/public_claims_trace.md#r10)

Answers inferred from other answers, or not linked to the connection that produced them, are unscored coverage limits rather than failures; accuracy concerns scored answers only, with separate strict and lenient rules for omissions. [Definition] [R11](docs/public_claims_trace.md#r11)

José Luis Delgado, *Observability for Post-Quantum TLS Readiness: A Multi-Surface Evidence Framework* (2026), [arXiv:2605.02978](https://arxiv.org/abs/2605.02978), and Yunze Han, *Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery* (2026), [arXiv:2609.07849](https://arxiv.org/abs/2609.07849), already provide controlled evidence and scanner comparisons; this package makes no priority claim. [S] [R12](docs/public_claims_trace.md#r12)

### Tools not evaluated

This evaluation excludes online services such as SSL Labs, nmap ssl-enum-ciphers, CryptoLyzer, and commercial vulnerability scanners and cryptographic-inventory platforms; the reported scanner results do not apply to those tools. [X] [R66](docs/public_claims_trace.md#r66)

Online scanning services cannot reach this isolated lab; exposing the endpoints to the Internet would violate its lab-only constraint. [X] [R67](docs/public_claims_trace.md#r67)

Han (2026), Appendix D/Table 14, reports that SSL Labs names groups through its API but grades key exchange in classical-bit terms, and that nmap ssl-enum-ciphers 7.99 names the group; Appendix C.8 describes a CryptoLyzer build whose crypto stack predates ML-KEM. These are attributed, version-bounded findings, not measurements of those tools in this dataset. [V] [R68](docs/public_claims_trace.md#r68)

The authors selected locally runnable open-source tools and excluded commercial tools because licence review and their market-related conflict of interest need separate treatment; nmap is a possible later addition under its own published pre-specification. This is a scope choice, not a performance judgement. [S] [R69](docs/public_claims_trace.md#r69)

Third-party program text and build patches retain their applicable upstream terms. See the [inventory of fonts embedded in the paper](THIRD_PARTY_NOTICES.md#fonts-embedded-in-the-accompanying-paper). [S] [R70](docs/public_claims_trace.md#r70)

## Reproduction levels and review limits

L1 verifies archives and re-derives labels, L2 re-scores archived scanner outputs, and L3 rebuilds pinned server and scanner inputs and repeats lab runs with Docker and authorized downloads. [Definition] [R13](docs/public_claims_trace.md#r13)

The authors reproduced the recorded results offline; no independent lab rebuild is claimed. [S] [R14](docs/public_claims_trace.md#r14)

The work received no independent expert review. [S] [R15](docs/public_claims_trace.md#r15)


The authors are affiliated with securagen.ai, which develops SecuraPQC, a software product for managing evidence in the transition to post-quantum cryptography; its roadmap includes importing results from third-party TLS scanners. This interest influenced the inclusion of the questions on client outcome and retry behaviour. No securagen.ai software was evaluated, and any future evaluation of such software on this benchmark will be pre-specified and reported separately. [S] [R17](docs/public_claims_trace.md#r17)

Each answer is traceable to its raw output and invocation capture. Attribution to an individual connection requires the linkage rule to be satisfied. Under the frozen same-connection rule, no claim was linkable to the defined P1 offer; this does not show that the tools cannot report negotiated groups. [X] [R65](docs/public_claims_trace.md#r65)

## Errata and contributions

Send reproduction failures, label challenges and proposed adapters or cases to research@securagen.ai. The first-response target is one week. [P] [R18](docs/public_claims_trace.md#r18)


See `DATASET_CARD.md`, `NOTICE`, `CITATION.cff`, [data conventions](docs/DATA_GUIDE.md), [data disclosures](docs/data_disclosures.md), and [claims trace](docs/public_claims_trace.md).

Scanners were built from verified upstream sources with dependencies and base images pinned for reproducibility. Scanner program code was not changed; build files (Dockerfiles, sslscan’s Makefile and trust-store additions) were patched, as documented in the repository. sslscan 2.2.3 uses OpenSSL 3.5.9 in place of its moving latest-3.5-release selector, whose latest release was also 3.5.9 on the evaluation date. testssl.sh 3.2.5 has bundled OpenSSL 1.0.2-bad plus system OpenSSL 3.5.0; both stable SSLyze builds use nassl 5.4.0 with bundled OpenSSL 1.1.1w and 1.0.2e; pqaudit 0.2.0 uses rustls with aws-lc-rs. Every image includes the lab CA in its system trust store, intentionally affecting certificate validation by system-store consumers; SSLyze and pqaudit use their own trust stores and do not use that addition for their primary certificate validation. Default invocation means the named release, built as described in scanners/; behaviour-neutrality of the pinned environment is not claimed. [X] [R33](docs/public_claims_trace.md#r33)

The primary execution rule retains SSLyze compliance-exit output but discards nonzero testssl.sh runs; additional analyses apply each of two symmetric rules to all tools, as shown in [the sensitivity implementation](tools/analyze_exit_sensitivity.py). [X] [R34](docs/public_claims_trace.md#r34)

The first twelve-endpoint run’s RT-02 P0/P1 results were confirmed only after the documented EC temp-key parser fix and re-normalisation; scoring truth combines the earlier six-endpoint close-out run with the second twelve-endpoint run. [X] [R36](docs/public_claims_trace.md#r36)

In this dataset, hybrid support means X25519MLKEM768 and pure support means MLKEM768; the pure-ML-KEM offer has one OpenSSL client and two packet parsers, not two clients. [Definition] [R37](docs/public_claims_trace.md#r37)

The RT-03 contrast concerns CVE-2026-2673: OpenSSL’s advisory describes DEFAULT losing group-tuple preference and omitting an expected retry; the 3.5-series fix is in 3.5.6 (primary advisory accessed 2026-11-11). [V] [R38](docs/public_claims_trace.md#r38)

## Terms used in the results

[Definition] Currency builds are additional builds using newer pinned versions; pre-fix denotes the retained OpenSSL 3.5.5 control. Unlinked means a claim cannot be tied to a qualifying connection; derived means an answer was inferred from another answer; descriptive_only means an observation is shown but does not answer the scored predicate. These are coverage distinctions, not failures.

[Definition] An adapter maps raw output to the specified questions. A source-verification tier records how an input’s signature or hash was checked, not its scan accuracy. A tuple in the group configuration is a set of equally preferred groups; an HRR is a HelloRetryRequest asking for another client key share.

Hashes, parser agreement and release checks detect inconsistent or modified evidence, mixed connections, truncation and conflicting TCP overlaps; they do not protect against a capturing party that fabricates matching captures, logs and hashes. [Definition] [R54](docs/public_claims_trace.md#r54) [Threat model](docs/verification_protocol.md).

## Upstream changes and paper

The malformed sslscan ClientHello was fixed in upstream commit 5b59cf3 and release 2.2.4. Version 2.2.4 is evaluated separately in the newer-version analysis. [V] [R71](docs/public_claims_trace.md#r71)

SSLyze 6.1.0 omitted ML-KEM groups from its elliptic-curve output in the nine strict-policy disagreements. The 7.0.0 release replaced the elliptic-curve check with a supported-groups check covering post-quantum and hybrid groups. [S] [R72](docs/public_claims_trace.md#r72)

The supplementary evaluation reports results for the pinned SSLyze development build separately. [S] [R73](docs/public_claims_trace.md#r73)

The public testssl.sh issue #3222 records the CCS-injection check on TLS 1.3-only servers. The supplementary evaluation reports 3.3dev separately. [S] [R74](docs/public_claims_trace.md#r74)

pqaudit 0.3.0 added a CA option and revised downgrade handling. Section 8 of the paper reports the lab results for that release. [S] [R75](docs/public_claims_trace.md#r75)

The December measurements were released in v1.1.0 (version DOI 10.5281/zenodo.24891112).

The current release is v2.0.0. Cite v1.1.0 (version DOI 10.5281/zenodo.24891112) for the December scanner measurements and decoded-evidence replay. Public repository: https://github.com/securagenai/pqc-tls-benchmark-dataset. Dataset DOI: 10.5281/zenodo.24372079 (all versions). Paper: “A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange” (arXiv:2612.05462; accompanying paper, `docs/documentation.pdf`). [S] [R76](docs/public_claims_trace.md#r76)

See [upstream changes](docs/upstream_changes.md) for the public record.

## Newer scanner versions

Newer scanner versions were evaluated separately: sslscan 2.2.4 (ff6763d), testssl.sh 3.3dev at 3edc351 (17 November 2026), and the SSLyze development snapshot at 5401672, which declared version 6.3.1 and used nassl 7.0.0. SSLyze 7.0.0 was released on 29 November 2026, after the November measurements, and was evaluated in the December supplement. At the time of that comparison, pqaudit 0.2.0 was current. [X] [NV01](docs/public_claims_trace.md#nv01)

Each tool used its primary build recipe and trust-store procedure with only source and dependency pins changed. Mappings for the same seven questions, statuses and rules were written using only the two calibration endpoints and frozen in a timestamped pre-specification before the first scored run. For sslscan, testssl.sh and SSLyze, we used the retained primary server images (nginx 1.30.4 with OpenSSL 3.5.7, and 3.5.5 for the pre-fix control), with three default invocations per endpoint for a total of 108 invocations with traffic capture. The separate pqaudit evaluation used the same server images for 36 default and 36 CA-file invocations. No answer varied across repetitions and no non-default group-check option was needed. Results apply only to these pins. [X] [NV02](docs/public_claims_trace.md#nv02)

All 36 sslscan TLS 1.3 probes have twelve supported groups with consistent lengths (26 and 24); scored answers are unchanged. testssl.sh skips the CCS-injection check on the six endpoints where only TLS 1.3 handshakes succeed, removing the 18 malformed ClientHellos; elsewhere its version field is valid. The RT-02 resumption warnings no longer appear. The supplementary archive records the per-capture checks in `runs/newer_versions_diagnostics_20261118/diagnostics.json`. [X] [NV03](docs/public_claims_trace.md#nv03)

SSLyze dev includes the supported-groups check by default: all nine strict-policy disagreements of SSLyze 6.1.0 become correct. KX-04 is still discarded with exit 0, leaving four questions without an answer. [X] [NV04](docs/public_claims_trace.md#nv04)

All 36 testssl.sh 3.3dev reports reached their normal end, but every run ended with a nonzero exit code (1, 7 or 11). In both tested versions, testssl.sh adds the return values of individual checks; a nonzero total can signal failed, skipped or ambiguous checks, and its value need not equal the number of affected checks. The archived output and the pinned source account for these exits through checks outside key exchange: connections to TCP port 80 were made by a default Opossum check that 3.2.5 does not have and refused because the lab endpoints do not serve that port (33 invocations); some HTTPS header and BREACH checks failed, for reasons that remain partly undetermined; and at KX-04 the scanner could not identify an HTTP service and skipped the BREACH check. The exit code 2 of testssl.sh 3.2.5 on RT-02 matches its two inconclusive resumption checks. The unchanged primary rule discards these outputs; its no-answer counts do not mean the reports failed to complete. The separate completed-sections view has the same counts as 3.2.5 and no wrong answer. [X] [NV05](docs/public_claims_trace.md#nv05)

Correct / wrong / abstained on four accuracy questions (48 cells per policy):

| Version | Primary strict | Primary lenient | Completed sections strict | Completed sections lenient | Evidence |
|---|---|---|---|---|---|
| sslscan 2.2.4 | 48/0/0 | 34/0/14 | 48/0/0 | 34/0/14 | [X] [NV06](docs/public_claims_trace.md#nv06) |
| testssl.sh 3.3dev@3edc351 | 0/0/48 | 0/0/48 | 48/0/0 | 38/0/10 | [X] [NV07](docs/public_claims_trace.md#nv07) |
| SSLyze dev@5401672 | 44/0/4 | 44/0/4 | 44/0/4 | 44/0/4 | [X] [NV08](docs/public_claims_trace.md#nv08) |

## Supplementary pqaudit 0.3.0 results

pqaudit 0.3.0 was released on 20 November 2026 with a documented `--ca-file` option and revised downgrade handling. We ran it in default invocation and, as a separately labelled secondary configuration frozen with the mappings before the scored runs, with `--ca-file` supplying the lab CA, the equivalent of the system-store addition used for the other tools; the `--insecure` option was not used. In default invocation, version 0.3.0 reports the negotiated group and records the certificate validation failure; with the lab CA the failure finding disappears. Both configurations give 18 correct, 2 wrong and 16 abstained answers on the four accuracy questions under both policies and all three exit rules, with 12 descriptive-only observations; no answer varied across repetitions. The two wrong answers concern hybrid support on KX-03 and RT-02: both servers support X25519MLKEM768 but selected a classical group for pqaudit's offer, and the scanner reported a classical-only finding, which the frozen mapping reads as a negative capability claim. This is the gap between server capability and client outcome, seen from a scanner. pqaudit 0.4.0, released on 22 November 2026, added a separate probe offering only post-quantum groups and a finding for servers that support such a group but negotiate a classical one; the December supplement evaluates 0.4.0. The lab produced no TLS 1.3 ServerHello or HelloRetryRequest on the TLS 1.2-only downgrade probe, so the revised handling of those cases rests on the pinned source, not on observation. [X] [NV09](docs/public_claims_trace.md#nv09)
