# Proposed v2 endpoint and question design

[P] These construction predictions precede calibration and label acquisition. Construction predictions below are hypotheses. The label protocol requires confirmed live observations before a value enters ground truth. [Verification protocol](verification_protocol.md).

[Definition] The proposed v2 scored set comprises eleven fixed-build v1 endpoints, five group-configuration endpoints and three fault emulations. Calibration endpoints are separate. RT-03-cve was a v1-only control and was not rerun. The historical comparison in D3 covers the eleven common endpoints. The offline v1 self-check retains all twelve.

## Endpoints and contrasts

[X] In run `v2-group-syntax-1`, network-disabled `nginx -t` checks on nginx 1.30.4 with OpenSSL 3.5.7 accepted SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024 individually.

[P] Reserve KX-13 through KX-17 to avoid reusing earlier taxonomy proposal identifiers. Place services in a new compose file on the dedicated internal network. Use the existing hostname convention and allocate addresses on that project's subnet at startup.

| ID and proposed hostname | TLS | Ordered groups in one preference tuple | Purpose and contrast |
|---|---|---|---|
| KX-13 · kx13.lab.test | 1.2, 1.3 | SecP256r1MLKEM768, X25519, prime256v1 | Replace the hybrid in KX-02. |
| KX-14 · kx14.lab.test | 1.2, 1.3 | SecP384r1MLKEM1024, X25519, prime256v1 | Replace the hybrid in KX-02. Contrast with KX-13 by hybrid identity. |
| KX-15 · kx15.lab.test | 1.2, 1.3 | MLKEM1024, X25519, prime256v1 | Replace the pure group in KX-05. |
| KX-16 · kx16.lab.test | 1.2, 1.3 | SecP384r1MLKEM1024 | Replace the sole hybrid in KX-04. Compare removal of the classical alternatives with KX-14. |
| KX-17 · kx17.lab.test | 1.3 | MLKEM1024 | Pure-only 1.3 endpoint. KX-15 also differs in its enabled versions, so the pair is a compound contrast. |
| CAL-03 · cal03.lab.test | 1.2, 1.3 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519, prime256v1 | Unscored positive inventory for all five named groups. |
| CAL-04 · cal04.lab.test | 1.2 | prime256v1 | Unscored negative inventory and TLS 1.3 failure. Together with CAL-03, separates absence from lack of an executable observation. |

[P] The design omits a scored all-hybrid endpoint and a new retry profile. These would answer separate preference questions. Use CAL-01 through CAL-04 for group calibration and CAL-05 through CAL-07 for fault calibration. Record unsupported output states explicitly and stop before freeze if any mapping still lacks support.

## Profiles and predictions

[Definition] Retain P0–P5. P6, P7 and P8 offer TLS 1.3 only, advertise one supported group and include exactly one share for that group. Their codes are 4587, 4589 and 514 respectively. P2 and P4 continue to witness 4588 and 513. [Registry](../registry/groups.json). [V] RFC 10024 (August 2026) defines the three hybrid mechanisms. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

[P] Plan OpenSSL and Go for P6 and P7, and OpenSSL with both decoders for P8. Go 1.26 documents support for the two NIST-curve hybrid groups. Treat the emitted ClientHello, including its initial shares, as the conformance test. The availability of a standalone ML-KEM algorithm does not establish a TLS group implementation. Preserve the existing single-client cases P3 and P4. [V] [Go 1.26 release notes](https://go.dev/doc/go1.26) and [released P4 capability record](../profiles/profiles_batch2.json).

[P] Each success below predicts the negotiated group, completion and no retry. P5 successes use TLS 1.2, all other successes use TLS 1.3. F predicts a conformant offer followed by handshake failure with no confirmed negotiated version, group or retry. Harness or verification errors cannot fulfil an F prediction.

| Endpoint | P0 | P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| KX-13 | 29 | 29 | F | 29 | F | 29 | 4587 | F | F |
| KX-14 | 29 | 29 | F | 29 | F | 29 | F | 4589 | F |
| KX-15 | 29 | 29 | F | 29 | F | 29 | F | F | 514 |
| KX-16 | F | F | F | F | F | F | F | 4589 | F |
| KX-17 | F | F | F | F | F | F | F | F | 514 |
| CAL-03 | 29 | 4588 | 4588 | 29 | 513 | 29 | 4587 | 4589 | 514 |
| CAL-04 | F | F | F | F | F | 23 | F | F | F |

[P] The retained primary endpoints keep their v1 P0–P5 construction expectations. None of their configured lists includes 4587, 4589 or 514. CAL-02 includes 514. R23 and R4588 denote successful completion after a retry to the named group. The notation F denotes a conformant offer and expected TLS failure. The following are construction predictions for v2. [V] The pinned OpenSSL 3.5.7 source defines the fixed-build default group list in `ssl/t1_lib.c`, macro `TLS_DEFAULT_GROUP_LIST`. [OpenSSL 3.5.7](https://github.com/openssl/openssl/blob/openssl-3.5.7/ssl/t1_lib.c).

| Endpoint | Configured group list | TLS | P0 | P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| KX-01 | `X25519:prime256v1` | 1.2, 1.3 | 29 | 29 | F | 29 | F | 29 | F | F | F |
| KX-02 | `X25519MLKEM768:X25519:prime256v1` | 1.2, 1.3 | 29 | 4588 | 4588 | 29 | F | 29 | F | F | F |
| PV-01 | `X25519:prime256v1` | 1.2 | F | F | F | F | F | 29 | F | F | F |
| RT-01 | `X25519MLKEM768/X25519:prime256v1` | 1.3 | 29 | 4588 | 4588 | R4588 | F | F | F | F | F |
| RT-03-fixed | `DEFAULT` | 1.3 | 29 | 4588 | 4588 | R4588 | F | F | F | F | F |
| KX-03 | `X25519/X25519MLKEM768:prime256v1` | 1.2, 1.3 | 29 | 29 | 4588 | 29 | F | 29 | F | F | F |
| KX-04 | `X25519MLKEM768` | 1.2, 1.3 | F | 4588 | 4588 | R4588 | F | F | F | F | F |
| KX-05 | `MLKEM768:X25519:prime256v1` | 1.2, 1.3 | 29 | 29 | F | 29 | 513 | 29 | F | F | F |
| KX-02-t13 | `X25519MLKEM768:X25519:prime256v1` | 1.3 | 29 | 4588 | 4588 | 29 | F | F | F | F | F |
| RT-02 | `prime256v1/X25519MLKEM768:X25519` | 1.3 | R23 | R23 | 4588 | 29 | F | F | F | F | F |
| KX-03a | `X25519:X25519MLKEM768:prime256v1` | 1.2, 1.3 | 29 | 4588 | 4588 | 29 | F | 29 | F | F | F |
| CAL-01 | `DEFAULT` | 1.2, 1.3 | 29 | 4588 | 4588 | R4588 | F | 29 | F | F | F |
| CAL-02 | `secp384r1/MLKEM1024:X25519MLKEM768:X25519:prime256v1` | 1.2, 1.3 | 29 | 4588 | 4588 | 29 | F | 29 | F | F | 514 |

[P] Two independent executions of the full proposed scored matrix would each contain 171 endpoint/profile cells before repetitions and client multiplicity. Any disagreement with a registered prediction stops acquisition for review.

## Questions and semantic crosswalk

[Definition] A group-specific yes requires a completed, confirmed TLS 1.3 handshake with the named group under its sole-group profile. A confirmed failure gives no. Missing, conflicting or unconfirmed evidence gives unknown. For an OR over profiles, a confirmed yes is sufficient, and no requires all contributing profiles to give a confirmed no. Family questions are bounded to the groups in this design.

| v1 question | Proposed v2 question | Evidence and definition |
|---|---|---|
| hybrid_supported | x25519mlkem768_supported | P2, group 4588. |
| pq_pure_supported | mlkem768_supported | P4, group 513. |
| — | secp256r1mlkem768_supported | P6, group 4587. |
| — | secp384r1mlkem1024_supported | P7, group 4589. |
| — | mlkem1024_supported | P8, group 514. |
| — | any_hybrid_supported | OR of P2, P6 and P7. |
| — | any_pq_pure_supported | OR of P4 and P8. |
| tls12_handshake_succeeds | tls12_handshake_succeeds | P5. |
| tls13_handshake_succeeds | tls13_handshake_succeeds | OR of confirmed TLS 1.3 success under P0–P4 and P6–P8. The wider set of witnesses can change the answer. |
| browser_like_outcome | browser_like_outcome | Confirmed P1 result classified as classical, hybrid or fail. |
| classical_forced_by_hrr | classical_forced_by_hrr | Confirmed P1 classical negotiation with retry gives yes. P1 failure gives not applicable. |
| retry_behaviour | retry_behaviour | Preserve the v1 P2 capability gate and P3 result categories. P3 tests the 4588 offer only. |

[P] The eleven fixed-build endpoints and five group additions contribute 144 accuracy cells and 48 coverage cells per tool configuration and policy. The fault emulations add separate contrasts and are included in the proposed totals below. Add versioned semantic schemas under `schemas/semantic-v2/` in Part B, with yes/no/unknown for accuracy and the existing per-question categorical domains for coverage. Preserve all v1 schemas and historical identifiers.

## Additional v2 comparisons

[P] Three scored fault emulations extend the proposed primary set. Each isolates a wire-observable failure class in an owned lab service. The contrasts concern handshake behaviour only and imply no attribution to a product. The TLS configurations and initial predictions below precede live acquisition. The eleven historical fixed-build endpoints remain the entire scope of the historical consistency comparison.

| ID | TLS | Base groups | Purpose and contrast |
|---|---|---|---|
| FX-01 | 1.2, 1.3 | KX-02 | First-ClientHello size limit in front of the otherwise identical hybrid-capable server. Compare with KX-02. |
| FX-02 | 1.3 | RT-01 | Abort with a fatal TLS alert on a conformant second ClientHello after an HRR. Compare with the completing RT-01 exchange. |
| FX-03 | 1.2, 1.3 | KX-01 | Reject an offered key share outside the configured group set, even when another offered share is acceptable. Compare with KX-01. |
| CAL-05 | 1.3 | RT-01 | Calibration counterpart for the first-hello limit. P3 can exercise a larger second ClientHello after its short initial offer. |
| CAL-06 | 1.2, 1.3 | KX-04 | Calibration counterpart for post-HRR failure on a hybrid-only base. |
| CAL-07 | 1.2, 1.3 | KX-13 | Calibration counterpart for rejection of an unknown share on a server that accepts the P6 hybrid. |
| DEMO-edge | 1.3 | X25519MLKEM768 | TLS termination at a hybrid-only edge. Contrast with the origin independently observed from inside the lab. |
| DEMO-origin | 1.2, 1.3 | X25519, prime256v1 | Classical-only TLS on the internal edge-to-origin hop. External evidence about the origin is unknown. |

[Definition] Fix the emulated IPv4 path MTU at 1,500 bytes. The IP header is 20 bytes and the TCP data-segment header is 32 bytes including options. The resulting limit is **1,448 bytes** (1,500 − 20 − 32), counting the five-byte TLS record header. Equality passes. The comparison applies only to the initial ClientHello. It is independent of observed segment boundaries, arrival intervals and the size of a socket read. A second ClientHello after an HRR is outside the comparison. The emulated over-limit outcome is a server-side TCP reset with no server TLS bytes. Real equipment may also hang until timeout or close with FIN. Those outcomes are outside this emulation.

[X] In offline run `v2-size-baseline-1`, all 330 authenticated captures in `fixed-matrix-1` had a single TLS record containing the complete first ClientHello and 20-byte IPv4 and 32-byte TCP headers on the first client data segment. Initial record lengths were 241–250 bytes for P0, 1,463–1,472 for P1, 1,415–1,432 for P2, 241–244 for P3, 1,383–1,386 for P4 and 207–228 for P5. Consequently P2 and P4 fit this model even though they carry ML-KEM key shares. These are historical client measurements.

[P] In the prediction table below, a number means completion with that group. R4588 predicts completion with group 4588 after an HRR. F means ordinary TLS failure. L means rejection on the first-hello size condition. T marks a size-boundary prediction for P6: an over-limit record predicts L, while a within-limit record predicts ordinary TLS failure because the base lacks group 4587. Mixed failure witnesses remain unresolved. H means an HRR, a conformant second hello and an abort before successful completion. U means rejection of an unsupported initial share. P5 alone uses TLS 1.2. These are construction hypotheses. No emulation, demonstration or calibration endpoint in this table has a verified v2 label at design time.

| Endpoint | P0 | P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 |
|---|---|---|---|---|---|---|---|---|---|
| FX-01 | 29 | L | 4588 | 29 | F | 29 | T | L | L |
| FX-02 | 29 | 4588 | 4588 | H | F | F | F | F | F |
| FX-03 | 29 | U | U | 29 | U | 29 | U | U | U |
| CAL-05 | 29 | L | 4588 | R4588 | F | F | T | L | L |
| CAL-06 | F | 4588 | 4588 | H | F | F | F | F | F |
| CAL-07 | 29 | U | U | 29 | U | 29 | 4587 | U | U |
| DEMO-edge | F | 4588 | 4588 | R4588 | F | F | F | F | F |
| DEMO-origin | 29 | 29 | F | 29 | F | 29 | F | F | F |

[Definition] The diagnostic question is “Which registered fault class is confirmed by the matched lab observations?” Its domain is `none`, `large_clienthello`, `hrr_failure` and `unknown_keyshare`. Require repeated observations with conformant offers, both packet decoders and the matched control. For `large_clienthello`, require the size condition and front-attributed closure when the identical profile completes against the direct base, with a shorter successful control. For `hrr_failure`, require the P3 on-wire HRR and second ClientHello, followed by server abort, and completion of the corresponding base's retry. For `unknown_keyshare`, require rejection of P1 containing both an unsupported share and a mutually supported share, successful completion of the same P1 on the matched base, and successful P0 on the fault endpoint. Unsupported-only offers cannot distinguish this case from ordinary lack of overlap. Other scored endpoints have the construction hypothesis `none`. An unconfirmed, conflicting or missing diagnostic witness leaves the cell unresolved. It never supplies evidence for `none`. Score this question separately and preserve the existing nine accuracy definitions.

[Definition] Only FX-01 and CAL-05 admit a reset-specific failure witness in v2. Require all five checks in each execution.

1. Reassemble a complete initial ClientHello at the front. Require agreement on its complete record length, no parse error or TCP gap, and a server ACK covering the last byte.
2. Require the first connection-terminating segment to be a server-side RST. The server must have sent zero TLS bytes. A prior FIN, timeout or TLS alert invalidates this witness.
3. Match exactly one decoded decision-log entry by client address and port, record length, fixed threshold and UTC time for this connection. Require the measured length to exceed the limit. Authenticate the decoded decision log and capture digest.
4. Require the below-limit P0 control to complete on the same endpoint in the same execution.
5. Require all three repetitions, both decoders and each declared client implementation to agree on the failure class. Require the same result in the second independent execution.

[Definition] A missing or ambiguous control, ACK, log or transport witness is `insufficient_evidence`. A malformed offer is `nonconformant_offer`, conflicting decoders give `parser_disagreement`, conflicting client evidence gives `contradiction`, and inconsistent repetitions or implementations give `nondeterministic`. None of those statuses supplies a label. Ordinary failed handshakes continue to require a fatal TLS alert.

[P] With all three fault endpoints, 19 scored endpoints × 9 questions give 171 accuracy cells per configuration and policy. Three coverage questions add 57 cells and the diagnostic adds 19 separately scored cells. The five proposed calibration additions and the existing CAL-01/CAL-02 and both demo hops contribute zero scored cells. With FX-01 deferred, the corresponding scored totals are 162, 54 and 18.

[P] Add Nmap as the fifth tool with the documented TLS cipher-enumeration script on port 443. Pin its source and dependencies, record its TLS library and reachability options, and register all calibration exposure independently of scored acquisition. Include the December pqaudit CBOM export on calibration endpoints. Archive the version-specific mapping before scored acquisition.

[P] Derive CycloneDX 1.6 and 1.7 reference files deterministically from the v2 truth. Include the endpoint identity and distinguish an explicitly observed negative profile result from an unlisted inventory item. The negative observation needs a documented v2 representation and a regression vector. An unlisted item alone remains an inventory omission under the existing policies. Require a strict and lenient round-trip acceptance test for every expressible cell. Mark behaviour or diagnostic questions without a supported representation as unexpressible.

[P] Both hops of the demonstration receive separate client-matrix records, including independent internal observations of the origin. No scanner exposure is planned on either hop. Public staging, DNS, ACME and external verification are a separate future design, with deployment subject to separate authorization.
