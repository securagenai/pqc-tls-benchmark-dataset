# v2 endpoint and question design

[P] These construction predictions precede calibration and label acquisition. Construction predictions below are hypotheses. The label protocol requires confirmed live observations before a value enters ground truth. [Verification protocol](verification_protocol.md).

[Definition] The v2 scored endpoint set comprises eleven fixed-build v1 endpoints and five group-configuration endpoints. Calibration endpoints are separate. RT-03-cve was a v1-only control and was not rerun. The offline v1 self-check retains all twelve.

[X] The two executions on 8 December confirmed every registered ordinary profile prediction. Both label files have SHA-256 `77461c85d851f9d25940785ee5d19c817d08ad0585a27fee1d92a3bdea459f6d`. See [the replay and evidence description](supplements/v2-handshakes.md).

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

[P] The design omits a scored all-hybrid endpoint and a new retry profile. These would answer separate preference questions. CAL-01 through CAL-04 are separate calibration endpoints.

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

[P] Two independent executions of the full proposed scored matrix would each contain 144 endpoint/profile cells before repetitions and client multiplicity. Any disagreement with a registered prediction stops acquisition for review.

## Questions and semantic crosswalk

[Definition] A group-specific yes requires a completed, confirmed TLS 1.3 handshake with the named group under its sole-group profile. A confirmed failure gives no. Missing, conflicting or unconfirmed evidence gives unknown. For an OR over profiles, a confirmed yes is sufficient, and no requires all contributing profiles to give a confirmed no. Family questions are bounded to the groups in this design.

| v1 question | v2 question | Evidence and definition |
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
| retry_behaviour | retry_behaviour | A negative P2 capability or failed P3 yields not applicable. A completed P3 retry to 4588 gives retries_to_hybrid. Direct classical P3 completion gives accepts_classical_share. Other unresolved cases give unknown. |

[Definition] Sixteen scored endpoints give 144 accuracy cells and 48 coverage cells. The four calibration endpoints and the two demo hops are unscored. Fault-class endpoints are planned for a later version and are not part of v2.0.0.

## Two-hop demonstration

| ID | TLS | Base groups | Purpose and contrast |
|---|---|---|---|
| DEMO-edge | 1.3 | X25519MLKEM768 | TLS termination at a hybrid-only edge. Contrast with the origin independently observed from inside the lab. |
| DEMO-origin | 1.2, 1.3 | X25519, prime256v1 | Classical-only TLS on the internal edge-to-origin hop. External evidence about the origin is unknown. |

| Endpoint | P0 | P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 |
|---|---|---|---|---|---|---|---|---|---|
| DEMO-edge | F | 4588 | 4588 | R4588 | F | F | F | F | F |
| DEMO-origin | 29 | 29 | F | 29 | F | 29 | F | F | F |
