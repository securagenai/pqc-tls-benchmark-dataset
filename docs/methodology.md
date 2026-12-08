# Methodology

This page describes how the lab, the behaviour labels and the scanner scores were produced. The paper "A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange" gives the same method in condensed form.

## Lab

Twelve endpoints run nginx with a pinned OpenSSL build in Docker containers on an isolated network (private addresses 10.211.0.x, host names under `lab.test`), with session caches off and a disposable lab certificate authority. Eleven endpoints use OpenSSL 3.5.7 with nginx 1.30.4; the pre-fix control RT-03-cve uses OpenSSL 3.5.5. The endpoints are small variations of a few base key-exchange configurations. Of the 66 endpoint pairs, 15 differ in exactly one configuration factor and 51 in more than one; Endpoint contrasts presented as one-factor comparisons use those 15 pairs; multifactor pairs are identified as such.

Server group lists use OpenSSL's tuple notation: groups separated by colons form one preference tier, and a slash (written here with spaces, " / ") starts the next tier.

| Endpoint | Server groups | TLS versions | Purpose |
|---|---|---|---|
| KX-01 | X25519:prime256v1 | 1.2 and 1.3 | Classical baseline |
| KX-02 | X25519MLKEM768:X25519:prime256v1 | 1.2 and 1.3 | Hybrid capable |
| KX-02-t13 | as KX-02 | 1.3 | Control for RT-03 |
| KX-03 | X25519 / X25519MLKEM768:prime256v1 | 1.2 and 1.3 | Classical tier first |
| KX-03a | X25519:X25519MLKEM768:prime256v1 | 1.2 and 1.3 | Reordering within one tier |
| KX-04 | X25519MLKEM768 | 1.2 and 1.3 (TLS 1.2 fails) | Hybrid only |
| KX-05 | MLKEM768:X25519:prime256v1 | 1.2 and 1.3 | Pure ML-KEM plus classical groups |
| PV-01 | X25519:prime256v1 | 1.2 | TLS 1.2 only |
| RT-01 | X25519MLKEM768 / X25519:prime256v1 | 1.3 | Retry to hybrid |
| RT-02 | prime256v1 / X25519MLKEM768:X25519 | 1.3 | Retry to classical |
| RT-03-fixed | DEFAULT, OpenSSL 3.5.7 | 1.3 | Fixed build |
| RT-03-cve | DEFAULT, OpenSSL 3.5.5 | 1.3 | Pre-fix build (CVE-2026-2673), same configuration |

## Client profiles

Six client offers probe each endpoint. Group code points: 4588 is X25519MLKEM768, 29 is X25519, 23 is secp256r1.

| Profile | Offer | Clients |
|---|---|---|
| P0 | classical: groups 29, 23 | OpenSSL and Go |
| P1 | defined offer: groups 4588, 29, 23; key shares 4588, 29 | OpenSSL and Go |
| P2 | hybrid only: group 4588 | OpenSSL and Go |
| P3 | retry probe: groups 4588, 29; key share 29 only | OpenSSL |
| P4 | pure MLKEM768 | OpenSSL |
| P5 | TLS 1.2 only: groups 29, 23 | OpenSSL and Go |

P1 is a fixed test offer, not a captured or representative browser. The clients are OpenSSL `s_client` from the lab's OpenSSL 3.5.7 build and a Go client using the standard library TLS package.

## Behaviour labels

Each handshake yields an observation: outcome, TLS version, selected group and whether a HelloRetryRequest occurred. For released labels, all three repetitions of every available client implementation must agree across both capture parsers and conform to the declared profile. Client reports must agree on outcome, version and group, and on retry when the client reports it; an unreported retry is unknown, not disagreement. The common observation must equal the construction hypothesis. Failed observations normalize version, group and retry to null. Otherwise the cell gets a named failure status and no label.

Six recorded runs contain 1,764 handshakes: two early runs on six endpoints without P4 (162 each), two runs on all twelve endpoints (360 each) and two runs on newer server versions (360 each), in which eleven endpoints used OpenSSL 3.5.9 with nginx 1.30.6 and the pre-fix control was unchanged. Every label was confirmed in at least two separate executions.

## Scanner scoring

Four open-source scanners were run in default invocation, three times per endpoint, with TCP port 443 traffic captured: sslscan 2.2.3, testssl.sh 3.2.5, SSLyze 6.1.0 (and 6.3.1 on the newer servers) and pqaudit 0.2.0.

Fixed output mappings turn each tool's output into answers to seven questions per endpoint. Accuracy is assessed on four capability and version questions: hybrid supported, pure ML-KEM supported, TLS 1.2 handshake succeeds, TLS 1.3 handshake succeeds (12 endpoints x 4 = 48 cells per tool and policy). Three coverage questions concern the outcome for the P1 offer, a classical group forced by retry, and retry behaviour.

Statuses are assigned in a fixed order before any comparison with the ground truth:

- unlinked: a native statement about negotiation that fails the linkage rule below; derived: a retry assessment inferred from other output. Neither is scored.
- omission: a group missing from an inventory that the tool prints. The strict policy reads it as "no"; the lenient policy as no answer. A missing answer is no answer under both.
- every remaining eligible answer is correct or wrong against the ground truth. Descriptive-only statements are retained but not scored. A not-applicable truth value is not a negative claim; the four such coverage cells remain derived or abstained under the frozen rules.

A claim about the P1 outcome or a classical group forced by retry is linked only if the capture has the connection’s SYN, no TCP gap and no parse error, and a raw quote from the tool's output, with client and server socket addresses, identifies exactly one captured connection whose initial ClientHello equals P1 in its supported groups, key shares and supported versions, in that order. No captured scanner connection matched P1 exactly.

## Pre-specification and sensitivity

The dated scoring protocol was fixed before the scored outputs were read. The pilot had exposed six endpoints and all output formats. The protocol has a local commit timestamp and no external registration. The primary results use adapter 3.1 with a later semantic clarification of pqaudit’s TLS 1.2 subtest; it leaves primary counts unchanged and makes those statements descriptive-only in the completed-section view. Earlier pilot rescoring and attribution-only corrections are retained separately. Under the primary rule, sections completed before a nonzero exit are kept for SSLyze, whose default run exits nonzero when the server fails its Mozilla compliance check, but not for testssl.sh or pqaudit. Two symmetric rules, added after the primary results were known, are reported beside it: discarding every nonzero exit, and keeping completed sections for every tool.

## Newer scanner versions

The supplementary evaluation used sslscan 2.2.4, a pinned testssl.sh 3.3dev commit and a pinned SSLyze development commit with nassl 7.0.0, with the same build procedure and the retained primary server images. New output mappings for the same questions and rules were written using only the two calibration endpoints and frozen in a commit before any scored run. A separate evaluation of pqaudit 0.3.0 (Apache-2.0, tag v0.3.0, [pinned commit](https://github.com/YasogaN/pqaudit/commit/ea660e0a4d5d31e33a63db1b62c8fe582a982350)) used the same primary server images, with three repetitions per endpoint in default invocation and three with only `--ca-file` added to supply the lab CA. Results apply only to the pinned commits.


## v2 handshake measurements

[X] Runs `ordinary-matrix-1` and `ordinary-matrix-2` independently started the 22 fixed-build lab services. Each endpoint received P0–P8 three times per available implementation. OpenSSL and Go produced P0, P1, P2, P5, P6 and P7. OpenSSL produced P3, P4 and P8 alone. The emitted offer, both packet decoders and the client observation had to agree. A positive result required completion evidence; a negative required a complete offer and a fatal server alert. All 1,980 captures had distinct digests. [V201](public_claims_trace.md#v201)

[Definition] Only the sixteen scored endpoints contribute to the twelve-question ground truth. The [question definitions](v2_design.md) specify sole-group and protocol witnesses. An affirmative family answer needs a positive member. A negative requires verified negatives for all covered members. The [two-hop demonstration](v2_two_hop.md) has independent observations at the edge and origin. Scanner scores in the results explorer still describe the v1 design.
