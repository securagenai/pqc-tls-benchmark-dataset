---
license: cc-by-4.0
license_link: LICENSE-DATA
language:
- en
tags:
- tls
- post-quantum-cryptography
- regression-testing
---

# Dataset card

## v2 handshake ground truth

[X] The v2 supplement contains two executions of 990 handshakes each. Nine accuracy questions and three coverage questions describe each of the 16 scored endpoints. Four calibration endpoints and two demonstration hops have separate verified profile labels. The 32 reference CBOMs cover the nine expressible questions. [V202](docs/public_claims_trace.md#v202)

Use the [v2 archive catalogue](measurements/v2/evidence_archives.json) and [replay instructions](docs/supplements/v2-handshakes.md). The scanner measurements in this card use the historical v1 design.


Evidence tags: [X] executed by the authors’ tooling; [V] verified from a primary source; [S] secondary or stated; [P] pending. Claim IDs link numbered claims to their evidence.

Project data is licensed under CC BY 4.0 and project code under Apache-2.0, chosen by the authors. Third-party material retains its upstream terms. [S] [K01](docs/public_claims_trace.md#k01)

Authors: Georgios Feretzakis (ORCID https://orcid.org/0000-0002-3597-1187) and Alexandros Papaspyridis (ORCID https://orcid.org/0000-0001-9234-8984). [S]

Affiliation: securagen.ai, Athens, Greece. Contact: research@securagen.ai (errata and questions). [S]


Archive filenames and digests are in eval/evidence_archives.json and eval/supplementary_archives.json; the source snapshot contains fixtures and code but not the evidence tarballs. [X] [K02](docs/public_claims_trace.md#k02)

Handshake JSONL records store endpoint/profile/repetition, client observations, capture path/hash, both parser observations and conformance; label JSONL records store status, observed outcome/version/group/HRR tuple and handshake count. [X] [K03](docs/public_claims_trace.md#k03)

Ground-truth JSON maps endpoints to question values with sealed source hashes; score JSON records policy, answer, status, repetitions, attribution and raw-evidence references. [X] [K04](docs/public_claims_trace.md#k04)

Only verifier-confirmed observations supply ground truth; configuration expectations are hypotheses, and historical failed/contradictory runs and later derivations remain separate. [X] [K05](docs/public_claims_trace.md#k05)

Client coverage is two implementations for P0/P1/P2/P5 and one for P3/P4; release-check requires both parsers for all accepted records and client completion evidence beyond ServerHello. [X] [K06](docs/public_claims_trace.md#k06)

Positive negotiation witnesses support for that group under tested conditions, while negative capability labels are catalogue-bounded and missing confirmed evidence yields unknown. [Definition] [K07](docs/public_claims_trace.md#k07)

The output mappings for the twelve-endpoint evaluation were frozen before its scored outputs were read; six of its twelve endpoints and all four tools’ output formats had been seen in the pilot. This is an internal, commit-timestamped pre-specification, not an externally registered protocol. [S] [K08](docs/public_claims_trace.md#k08)

The defined P1 offer (hybrid and classical groups with both initial shares, detailed below) is not a browser implementation, and inferred answers or answers without a matching connection are unscored coverage. pqaudit (Rust crate, github.com/YasogaN/pqaudit) 0.2.0 trusts only its bundled public roots and offers no CA override. Its certificate-validating probe reached a ServerHello in all 36 primary invocations (TLS 1.2 with X25519 on PV-01, TLS 1.3 elsewhere), but certificate validation failed on the lab's private CA, so this protocol could not evaluate a completed certificate-validating handshake. Its TLS 1.2 downgrade subtest counts a ServerHello as acceptance without completing the handshake and is reported descriptively in the completion-based sensitivity analysis. It therefore produced no scorable answer on the four primary accuracy questions. [X] [K09](docs/public_claims_trace.md#k09)

No train/validation/test splits are supplied; if used for tuning, keep related families together and disclose that tuning to avoid leakage across near-matched cases. [Definition] [K10](docs/public_claims_trace.md#k10)

Intended uses are lab regression, parser/adapter validation and evidence-inference research; production endpoint scanning, exploitation, universal scanner rankings and broad PQ migration assurance are out of scope. [Definition] [K11](docs/public_claims_trace.md#k11)

Primary coverage is limited to twelve nginx/OpenSSL 3.5 endpoints and the pinned default scanner builds, with no middlebox, alternate server-stack or PQ-certificate corpus. [X] [K12](docs/public_claims_trace.md#k12)

Archive and label reproduction is level L1, archived-output rescoring is L2, and rebuilding and re-running the pinned testbed is L3. The authors reproduced the recorded results offline; no independent lab rebuild is claimed. [S] [K13](docs/public_claims_trace.md#k13)

Version 1.2.0 adds the reusable fixed-build lab, the offline [self-check](docs/selfcheck.md) and [December build recipes](scanners/december-builds.md).

CITATION.cff describes the current release, v2.0.0. To cite the December measurements, cite release v1.1.0 (version DOI 10.5281/zenodo.24891112) and the relevant archive hashes. Public repository: https://github.com/securagenai/pqc-tls-benchmark-dataset. Dataset DOI: 10.5281/zenodo.24372079 (all versions). [S] [K14](docs/public_claims_trace.md#k14)

The authors are affiliated with securagen.ai, which develops SecuraPQC, a software product for managing evidence in the transition to post-quantum cryptography; its roadmap includes importing results from third-party TLS scanners. This interest influenced the inclusion of the questions on client outcome and retry behaviour. No securagen.ai software was evaluated, and any future evaluation of such software on this benchmark will be pre-specified and reported separately. [S] [K15](docs/public_claims_trace.md#k15)

Each answer is traceable to its raw output and invocation capture. Attribution to an individual connection requires the linkage rule to be satisfied. Under the frozen same-connection rule, no claim was linkable to the defined P1 offer; this does not show that the tools cannot report negotiated groups. [X] [K47](docs/public_claims_trace.md#k47)



pqaudit is a third-party tool by the unrelated author of github.com/YasogaN/pqaudit; securagen.ai has no affiliation with any evaluated tool. [S] [K41](docs/public_claims_trace.md#k41)

## Main results: symmetric exit rules

[Definition] Four accuracy questions only: hybrid support, pure ML-KEM support, completed TLS 1.2 and completed TLS 1.3 handshake. Each entry is **correct / wrong / abstained**, over 48 endpoint-question cells per policy; descriptive-only cells are shown separately. The other three questions concern unscored coverage.

| Scanner | Policy | Primary | Discard every nonzero exit | Retain completed sections |
|---|---|---|---|---|
| sslscan 2.2.3 | strict | 48/0/0 | 48/0/0 | 48/0/0 [X] [K49](docs/public_claims_trace.md#k49) |
| sslscan 2.2.3 | lenient | 34/0/14 | 34/0/14 | 34/0/14 [X] [K50](docs/public_claims_trace.md#k50) |
| SSLyze 6.1.0 | strict | 35/9/4 | 0/0/48 | 35/9/4 [X] [K51](docs/public_claims_trace.md#k51) |
| SSLyze 6.1.0 | lenient | 22/0/26 | 0/0/48 | 22/0/26 [X] [K52](docs/public_claims_trace.md#k52) |
| testssl.sh 3.2.5 | strict | 44/0/4 | 44/0/4 | 48/0/0 [X] [K53](docs/public_claims_trace.md#k53) |
| testssl.sh 3.2.5 | lenient | 35/0/13 | 35/0/13 | 38/0/10 [X] [K54](docs/public_claims_trace.md#k54) |
| pqaudit 0.2.0 | strict | 0/0/48 | 0/0/48 | 0/0/36 + 12 descriptive-only [X] [K55](docs/public_claims_trace.md#k55) |
| pqaudit 0.2.0 | lenient | 0/0/48 | 0/0/48 | 0/0/36 + 12 descriptive-only [X] [K56](docs/public_claims_trace.md#k56) |

Under a rule that discards every nonzero exit SSLyze has no scored answer; under a rule that keeps completed sections for every tool testssl.sh gains four correct answers on RT-02 under strict policy (three under lenient); neither symmetric rule produces a wrong answer for sslscan or testssl.sh. For SSLyze 6.1.0, counting supported-curves inventory omissions as negative answers under the strict policy yields nine wrong answers and 13 correct negative answers where the queried hybrid or pure ML-KEM group was not supported. [X] [K57](docs/public_claims_trace.md#k57)

## Upstream claimed capability

[Definition] This column describes upstream scope, not this benchmark’s scores or a claim that every documented feature was evaluated; sources accessed 2026-11-11.

| Evaluated tool | Claimed capability | Primary source |
|---|---|---|
| sslscan 2.2.3 | Upstream release 2.2.0 added post-quantum groups, including the ML-KEM hybrid groups (e.g. X25519MLKEM768); release 2.2.1 added the pre-standard hybrid X25519Kyber768Draft00. [V] [K42](docs/public_claims_trace.md#k42) | [2.2.0](https://github.com/rbsec/sslscan/releases/tag/2.2.0), [2.2.1](https://github.com/rbsec/sslscan/releases/tag/2.2.1) |
| testssl.sh 3.2.5 | The pinned changelog documents six KEM checks; its output separates KEMs offered from elliptic curves. [V] [K43](docs/public_claims_trace.md#k43) | [Upstream](https://github.com/testssl/testssl.sh/blob/v3.2.5/CHANGELOG.md) |
| SSLyze 6.1.0 / 6.3.1 | No ML-KEM support claim was found in the two pinned READMEs; the ML-KEM discovery request (issue #700) was open at our 15 November 2026 check and was later closed with release 7.0.0 (29 November 2026), which was evaluated in the December supplement. [V] [K44](docs/public_claims_trace.md#k44) | [Upstream](https://github.com/nabla-c0d3/sslyze/issues/700) |
| pqaudit 0.2.0 | The pinned README presents a PQC-specific readiness scanner, including hybrid/pure offers and HRR reporting. [V] [K45](docs/public_claims_trace.md#k45) | [Upstream](https://github.com/YasogaN/pqaudit/blob/v0.2.0/README.md) |

## Endpoint inventory

The original twelve-endpoint runs used nginx 1.30.4 and classical ECDSA authentication; the table distinguishes their OpenSSL builds from the later currency builds. [X] [K16](docs/public_claims_trace.md#k16)

| Endpoint ID | Description | Original OpenSSL | Currency OpenSSL |
|---|---|---|---|
| KX-01 | Classical key exchange control. | 3.5.7 | 3.5.9 |
| KX-02 | Hybrid and classical groups in one preference tier. | 3.5.7 | 3.5.9 |
| KX-02-t13 | Hybrid/classical control restricted to TLS 1.3. | 3.5.7 | 3.5.9 |
| KX-03 | Hybrid supported, but X25519 preferred in a higher tier. | 3.5.7 | 3.5.9 |
| KX-03a | Hybrid/classical control with group order changed within the same tier. | 3.5.7 | 3.5.9 |
| KX-04 | Hybrid-only key exchange. | 3.5.7 | 3.5.9 |
| KX-05 | Pure MLKEM768 plus classical groups; no hybrid group. | 3.5.7 | 3.5.9 |
| PV-01 | Classical key exchange restricted to TLS 1.2. | 3.5.7 | 3.5.9 |
| RT-01 | Prefers hybrid and requests a hybrid share when needed. | 3.5.7 | 3.5.9 |
| RT-02 | Prefers P-256 and can request it through a retry. | 3.5.7 | 3.5.9 |
| RT-03-cve | Default groups on the pre-fix build; accepts X25519 without retry when hybrid support is advertised but only an X25519 share is supplied. | 3.5.5 | 3.5.5 |
| RT-03-fixed | Default groups on the fixed build; retries to hybrid under the delayed-hybrid-share offer. | 3.5.7 | 3.5.9 |

The two RT-03 effective nginx configuration files are byte-identical by design; they do not report library versions. Separate runtime-linkage and run-image records show the pre-fix OpenSSL 3.5.5 build versus fixed 3.5.7 and later 3.5.9 builds. [X] [K40](docs/public_claims_trace.md#k40)

## Client-offer inventory

The six profiles specify ordered supported groups and initial key shares; P0/P1/P2/P5 have two client implementations and P3/P4 have one, with both packet parsers used for every accepted record. [X] [K17](docs/public_claims_trace.md#k17)

| Profile | Offer (groups in order; initial shares; versions) | Clients |
|---|---|---|
| P0 | X25519, P-256; shares: X25519; TLSv1.3 | OpenSSL s_client + Go crypto/tls |
| P1 | X25519MLKEM768, X25519, P-256; shares: X25519MLKEM768, X25519; TLSv1.3 | OpenSSL s_client + Go crypto/tls |
| P2 | X25519MLKEM768; shares: X25519MLKEM768; TLSv1.3 | OpenSSL s_client + Go crypto/tls |
| P3 | X25519MLKEM768, X25519; shares: X25519; TLSv1.3 | OpenSSL s_client only |
| P4 | MLKEM768; shares: MLKEM768; TLSv1.3 | OpenSSL s_client only |
| P5 | X25519, P-256; shares: none (TLS 1.2 has no key_share extension); TLSv1.2 | OpenSSL s_client + Go crypto/tls |

P3 is a retry probe: it elicits a HelloRetryRequest only where the server prefers a tuple without the offered share; RT-02 and RT-03-cve accept the X25519 share. [X] [K48](docs/public_claims_trace.md#k48)

### Tools not evaluated

This evaluation excludes online services such as SSL Labs, nmap ssl-enum-ciphers, CryptoLyzer, and commercial vulnerability scanners and cryptographic-inventory platforms; the reported scanner results do not apply to those tools. [X] [K58](docs/public_claims_trace.md#k58)

Online scanning services cannot reach this isolated lab; exposing the endpoints to the Internet would violate its lab-only constraint. [X] [K59](docs/public_claims_trace.md#k59)

Han (2026), Appendix D/Table 14, reports that SSL Labs names groups through its API but grades key exchange in classical-bit terms, and that nmap ssl-enum-ciphers 7.99 names the group; Appendix C.8 describes a CryptoLyzer build whose crypto stack predates ML-KEM. These are attributed, version-bounded findings, not measurements of those tools in this dataset. [V] [K60](docs/public_claims_trace.md#k60)

The authors selected locally runnable open-source tools and excluded commercial tools because licence review and their market-related conflict of interest need separate treatment; nmap is a possible later addition under its own published pre-specification. This is a scope choice, not a performance judgement. [S] [K61](docs/public_claims_trace.md#k61)

Third-party program text and build patches retain their applicable upstream terms. See the [inventory of fonts embedded in the paper](THIRD_PARTY_NOTICES.md#fonts-embedded-in-the-accompanying-paper). [S] [K62](docs/public_claims_trace.md#k62)

An unrelated npm package also uses the name pqaudit; it was not evaluated here, and its results or capabilities must not be inferred from this Rust-crate evaluation. [V] [K63](docs/public_claims_trace.md#k63)

## Corpus counts

Each full twelve-endpoint execution contains 72 (endpoint, profile) results from 360 handshakes: two original executions and two additional currency executions; the two earlier six-endpoint executions each contain 30 results from 162 handshakes. [X] [K18](docs/public_claims_trace.md#k18)

The twelve-endpoint scanner evaluation contains 4 tools × 12 endpoints × 3 repetitions = 144 default invocations, including environment-blocked attempts; the earlier six-endpoint pilot contains 72 invocations. [X] [K19](docs/public_claims_trace.md#k19)

| Evidence | Separate executions / repetitions | Records per execution |
|---|---:|---:|
| Original twelve-endpoint handshake matrix | 2 | 360 handshakes |
| Additional currency handshake matrix | 2 | 360 handshakes |
| Earlier six-endpoint handshake matrix | 2 | 162 handshakes |
| Twelve-endpoint scanner evaluation | 3 repetitions per tool and endpoint | 144 invocations total |
| Additional SSLyze version | 3 repetitions per endpoint | 36 invocations total |
| Other-scanner server currency comparison | 3 repetitions per tool and endpoint | 108 invocations total |
| Earlier scanner pilot | 3 repetitions per tool and endpoint | 72 invocations total |

The additional currency builds use OpenSSL 3.5.9/nginx 1.30.6 for eleven endpoints and retain the pre-fix OpenSSL 3.5.5/nginx 1.30.4 control; both 360-handshake currency runs confirmed all 72 results identically to the original close-out run. [X] [K27](docs/public_claims_trace.md#k27)

The additional scanner evidence contains 36 SSLyze 6.3.1 invocations and 108 invocations of the other three pinned scanners, each with three repetitions per endpoint; all 672 answers/statuses match the corresponding original primary results under strict and lenient policies. [X] [K28](docs/public_claims_trace.md#k28)

SSLyze 6.3.1, checked on 2026-11-10, uses nassl 5.4.0 with bundled OpenSSL 1.1.1w; its comparison with 6.1.0 spans both scanner and server upgrades and was added after the original results were known. [X] [K29](docs/public_claims_trace.md#k29)


## Evidence archives and download location

Download location: https://zenodo.org/doi/10.5281/zenodo.24372079 (latest version; use the archive digests recorded for each release). Mirror: https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset.

The source package contains catalogues and code. Download the evidence archives separately. For the newer-scanner replay, also download both supplementary archives, `newer-versions-20261118-v3.tar.gz` and `pqaudit-030-supplement.tar.gz`, listed in [the supplementary catalogue](eval/supplementary_archives.json). With all downloads in the same directory, run `make replay-newer SOURCE=/path/to/evidence OUT=/path/to/fresh/output`.

The thirteen archives below include historical snapshots, rescoring versions and additional currency runs, so overlapping contents must not be added together as distinct observations; sizes and SHA-256 values identify the exact local assets checked for this candidate. [X] [K20](docs/public_claims_trace.md#k20)

| Archive | Bytes | SHA-256 |
|---|---:|---|
| m7.tar.gz | 593130 | `743624a0b92de997a052d2cc05f91bed7a00fe097864c67b721bce3a5a59035f` |
| m8b-2.tar.gz | 1368521 | `05385e7cb5ca382e417911c551f409ee1f0b10dff62b30570fd4ed3dd33dd721` |
| s1c.tar.gz | 68531 | `0b269510d5b4e87efa070a9170a1c66c3bb677e19f2e5872b7fcd6a4e65e482c` |
| s1c_rescore.tar.gz | 85057 | `127e2b1f586b9369d94086b885674b53e7b2376c096ce2547c94d8862cdc166b` |
| s2b.tar.gz | 14020158 | `c3da356152c23ad1456c81e7704bce6b00af77ff6a03a5bbdcbb0240ddae46f0` |
| s2b-scoring-review.tar.gz | 14157363 | `5798474f21c31e2e7b845ec1a47fa6825fdc69eb383a634e90f88aad82e0879a` |
| s2b-final.tar.gz | 14331750 | `6f7a290bc50e0deff2c8a8695b986ccd1efc20df0d14734b2201d08f60f995a7` |
| m4.tar.gz | 582240 | `ce44096b81f744d3d70628149d751719d3b8d42c289063c4c607fba06b8603d5` |
| m8b-1.tar.gz | 1402936 | `82c615ed88c8b91496cd7d9f94a627535dfcb4e511ef2c2fc83e13bf7d1aa104` |
| m9-currency-1.tar.gz | 1334669 | `95443288695965687b2a9731ffebf3ef9c64e587524a53332e7837d632a72c30` |
| m9-currency-2.tar.gz | 1329082 | `39b265c720c49abb07bfde9fb9693d4b167d8a04f49b0c002787079868ea9f64` |
| s3_sslyze631.tar.gz | 5486772 | `4e5353279dbb6b5318ec09ef6638f95f4a02ff1f58a04ae17de845983513a67d` |
| s3_currency_scanners.tar.gz | 8619989 | `25a1e21affd0b610cee8a9bf46d27c55b6084e70e30490a983790ad1964b1bd6` |

Supplementary evidence:

| Archive | Bytes | SHA-256 |
|---|---:|---|
| newer-versions-20261118-v3.tar.gz | 28334085 | `dc89e56c514abb5c003d7ca31a3c8c5ca137f750db29ad38cd9cdb82228c70c8` |
| pqaudit-030-supplement.tar.gz | 1201570 | `d7086b92fff1913ab07f81944edf78d50daedb9a50c03af339c8ecb7e1c20ad1` |


## Original evidence archive disclosure

Thirteen original evidence archives accompany the source package as separate downloads at release. [P] [K21](docs/public_claims_trace.md#k21)

The archives contain absolute project-directory paths from the build host, root file ownership and Docker execution metadata for the lab containers. [X] [K22](docs/public_claims_trace.md#k22)

The archives also contain disposable TLS certificates, keys and session secrets from documented lab and sandbox connections. Retained provenance identifies no non-lab service for this material; the audits do not establish the universal absence of sensitive content. [X] [K23](docs/public_claims_trace.md#k23)


The audits searched full archive contents using patterns and reviewed matches; pattern-based checks cannot prove the absence of every secret. [X] [K25](docs/public_claims_trace.md#k25)

The lab ran on a Linux host under WSL2; startup logs and package metadata can retain operating-system strings. [S] [K26](docs/public_claims_trace.md#k26)


Scanners were built from verified upstream sources with dependencies and base images pinned for reproducibility. Scanner program code was not changed; build files (Dockerfiles, sslscan’s Makefile and trust-store additions) were patched, as documented in the repository. sslscan 2.2.3 uses OpenSSL 3.5.9 in place of its moving latest-3.5-release selector, whose latest release was also 3.5.9 on the evaluation date. testssl.sh 3.2.5 has bundled OpenSSL 1.0.2-bad plus system OpenSSL 3.5.0; both stable SSLyze builds use nassl 5.4.0 with bundled OpenSSL 1.1.1w and 1.0.2e; pqaudit 0.2.0 uses rustls with aws-lc-rs. Every image includes the lab CA in its system trust store, intentionally affecting certificate validation by system-store consumers; SSLyze and pqaudit use their own trust stores and do not use that addition for their primary certificate validation. Default invocation means the named release, built as described in scanners/; behaviour-neutrality of the pinned environment is not claimed. [X] [K31](docs/public_claims_trace.md#k31)

The first twelve-endpoint run’s RT-02 P0/P1 results were confirmed only after the documented EC temp-key parser fix and re-normalisation; scoring truth combines the earlier six-endpoint close-out run with the second twelve-endpoint run. [X] [K32](docs/public_claims_trace.md#k32)

In this dataset, hybrid support means X25519MLKEM768 and pure support means MLKEM768; the pure-ML-KEM offer has one OpenSSL client and two packet parsers, not two clients. [Definition] [K33](docs/public_claims_trace.md#k33)

The RT-03 contrast concerns CVE-2026-2673: OpenSSL’s advisory describes DEFAULT losing group-tuple preference and omitting an expected retry; the 3.5-series fix is in 3.5.6 (primary advisory accessed 2026-11-11). [V] [K34](docs/public_claims_trace.md#k34)

Two historical scanner archives have supplementary checksum manifests under docs/runs; the original lists remain unchanged. The amended score files ship in eval/scores_B1 and are regenerated and byte-compared by make replay. [X] [K35](docs/public_claims_trace.md#k35)

The label detail field is a diagnostic list, including implementation/repetition counts (sometimes serialized as a Python repr string), failure reasons and tshark coverage counts; it is not another ground-truth label. Successful TLS 1.2 rows encode HRR as false because that TLS 1.3 mechanism does not apply; failed comparison tuples normalize version, group and HRR to null. [Definition] [K36](docs/public_claims_trace.md#k36)

Hashes, parser agreement and release checks detect inconsistent or modified evidence, mixed connections, truncation and conflicting TCP overlaps; they do not protect against a capturing party that fabricates matching captures, logs and hashes. [Definition] [K46](docs/public_claims_trace.md#k46) [Threat model](docs/verification_protocol.md).

## Upstream changes and paper

The malformed sslscan ClientHello was fixed in upstream commit 5b59cf3 and release 2.2.4. Version 2.2.4 is evaluated separately in the newer-version analysis. [V] [K71](docs/public_claims_trace.md#k71)

SSLyze 6.1.0 omitted ML-KEM groups from its elliptic-curve output in the nine strict-policy disagreements. The 7.0.0 release replaced the elliptic-curve check with a supported-groups check covering post-quantum and hybrid groups. [S] [K72](docs/public_claims_trace.md#k72)

The supplementary evaluation reports results for the pinned SSLyze development build separately. [S] [K73](docs/public_claims_trace.md#k73)

The public testssl.sh issue #3222 records the CCS-injection check on TLS 1.3-only servers. The supplementary evaluation reports 3.3dev separately. [S] [K74](docs/public_claims_trace.md#k74)

pqaudit 0.3.0 added a CA option and revised downgrade handling. Section 8 of the paper reports the lab results for that release. [S] [K75](docs/public_claims_trace.md#k75)

Paper: “A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange” (arXiv:2612.05462; accompanying paper, `docs/documentation.pdf`). [S] [K76](docs/public_claims_trace.md#k76)

See [upstream changes](docs/upstream_changes.md) for the public record.

## Newer scanner versions

Newer scanner versions were evaluated separately: sslscan 2.2.4 (ff6763d), testssl.sh 3.3dev at 3edc351 (17 November 2026), and the SSLyze development snapshot at 5401672, which declared version 6.3.1 and used nassl 7.0.0. SSLyze 7.0.0 was released on 29 November 2026, after the November measurements, and was evaluated in the December supplement. At the time of that comparison, pqaudit 0.2.0 was current. [X] [NC01](docs/public_claims_trace.md#nc01)

Each tool used its primary build recipe and trust-store procedure with only source and dependency pins changed. Mappings for the same seven questions, statuses and rules were written using only the two calibration endpoints and frozen in a timestamped pre-specification before the first scored run. For sslscan, testssl.sh and SSLyze, we used the retained primary server images (nginx 1.30.4 with OpenSSL 3.5.7, and 3.5.5 for the pre-fix control), with three default invocations per endpoint for a total of 108 invocations with traffic capture. The separate pqaudit evaluation used the same server images for 36 default and 36 CA-file invocations. No answer varied across repetitions and no non-default group-check option was needed. Results apply only to these pins. [X] [NC02](docs/public_claims_trace.md#nc02)

All 36 sslscan TLS 1.3 probes have twelve supported groups with consistent lengths (26 and 24); scored answers are unchanged. testssl.sh skips the CCS-injection check on the six endpoints where only TLS 1.3 handshakes succeed, removing the 18 malformed ClientHellos; elsewhere its version field is valid. The RT-02 resumption warnings no longer appear. The supplementary archive records the per-capture checks in `runs/newer_versions_diagnostics_20261118/diagnostics.json`. [X] [NC03](docs/public_claims_trace.md#nc03)

SSLyze dev includes the supported-groups check by default: all nine strict-policy disagreements of SSLyze 6.1.0 become correct. KX-04 is still discarded with exit 0, leaving four questions without an answer. [X] [NC04](docs/public_claims_trace.md#nc04)

All 36 testssl.sh 3.3dev reports reached their normal end, but every run ended with a nonzero exit code (1, 7 or 11). In both tested versions, testssl.sh adds the return values of individual checks; a nonzero total can signal failed, skipped or ambiguous checks, and its value need not equal the number of affected checks. The archived output and the pinned source account for these exits through checks outside key exchange: connections to TCP port 80 were made by a default Opossum check that 3.2.5 does not have and refused because the lab endpoints do not serve that port (33 invocations); some HTTPS header and BREACH checks failed, for reasons that remain partly undetermined; and at KX-04 the scanner could not identify an HTTP service and skipped the BREACH check. The exit code 2 of testssl.sh 3.2.5 on RT-02 matches its two inconclusive resumption checks. The unchanged primary rule discards these outputs; its no-answer counts do not mean the reports failed to complete. The separate completed-sections view has the same counts as 3.2.5 and no wrong answer. [X] [NC05](docs/public_claims_trace.md#nc05)

Correct / wrong / abstained on four accuracy questions (48 cells per policy):

| Version | Primary strict | Primary lenient | Completed sections strict | Completed sections lenient | Evidence |
|---|---|---|---|---|---|
| sslscan 2.2.4 | 48/0/0 | 34/0/14 | 48/0/0 | 34/0/14 | [X] [NC06](docs/public_claims_trace.md#nc06) |
| testssl.sh 3.3dev@3edc351 | 0/0/48 | 0/0/48 | 48/0/0 | 38/0/10 | [X] [NC07](docs/public_claims_trace.md#nc07) |
| SSLyze dev@5401672 | 44/0/4 | 44/0/4 | 44/0/4 | 44/0/4 | [X] [NC08](docs/public_claims_trace.md#nc08) |

## Supplementary pqaudit 0.3.0 results

pqaudit 0.3.0 was released on 20 November 2026 with a documented `--ca-file` option and revised downgrade handling. We ran it in default invocation and, as a separately labelled secondary configuration frozen with the mappings before the scored runs, with `--ca-file` supplying the lab CA, the equivalent of the system-store addition used for the other tools; the `--insecure` option was not used. In default invocation, version 0.3.0 reports the negotiated group and records the certificate validation failure; with the lab CA the failure finding disappears. Both configurations give 18 correct, 2 wrong and 16 abstained answers on the four accuracy questions under both policies and all three exit rules, with 12 descriptive-only observations; no answer varied across repetitions. The two wrong answers concern hybrid support on KX-03 and RT-02: both servers support X25519MLKEM768 but selected a classical group for pqaudit's offer, and the scanner reported a classical-only finding, which the frozen mapping reads as a negative capability claim. This is the gap between server capability and client outcome, seen from a scanner. pqaudit 0.4.0, released on 22 November 2026, added a separate probe offering only post-quantum groups and a finding for servers that support such a group but negotiate a classical one; the December supplement evaluates 0.4.0. The lab produced no TLS 1.3 ServerHello or HelloRetryRequest on the TLS 1.2-only downgrade probe, so the revised handling of those cases rests on the pinned source, not on observation. [X] [NC09](docs/public_claims_trace.md#nc09)
