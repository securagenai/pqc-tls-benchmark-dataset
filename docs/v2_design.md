# Proposed v2 endpoint and question design

[P] This proposal precedes group-availability checks, calibration and label acquisition. Construction predictions below are hypotheses. The label protocol requires confirmed live observations before a value enters ground truth. [Verification protocol](verification_protocol.md).

[Definition] The v2 scored set comprises the eleven fixed-build v1 endpoints and five proposed additions. Calibration endpoints are separate. RT-03-cve was a v1-only control and was not rerun. The historical comparison in D3 covers the eleven common endpoints. The offline v1 self-check retains all twelve.

## Endpoints and contrasts

[P] Use nginx 1.30.4 with OpenSSL 3.5.7. Before configuring endpoints, check that this exact build accepts each group and stop on rejection. Reserve KX-13 through KX-17 to avoid reusing earlier taxonomy proposal identifiers. Place services in a new compose file on the dedicated internal network. Use the existing hostname convention and allocate addresses on that project's subnet at startup.

| ID and proposed hostname | TLS | Ordered groups in one preference tuple | Purpose and contrast |
|---|---|---|---|
| KX-13 · kx13.lab.test | 1.2, 1.3 | SecP256r1MLKEM768, X25519, prime256v1 | Replace the hybrid in KX-02. |
| KX-14 · kx14.lab.test | 1.2, 1.3 | SecP384r1MLKEM1024, X25519, prime256v1 | Replace the hybrid in KX-02. Contrast with KX-13 by hybrid identity. |
| KX-15 · kx15.lab.test | 1.2, 1.3 | MLKEM1024, X25519, prime256v1 | Replace the pure group in KX-05. |
| KX-16 · kx16.lab.test | 1.2, 1.3 | SecP384r1MLKEM1024 | Replace the sole hybrid in KX-04. Compare removal of the classical alternatives with KX-14. |
| KX-17 · kx17.lab.test | 1.3 | MLKEM1024 | Pure-only 1.3 endpoint. KX-15 also differs in its enabled versions, so the pair is a compound contrast. |
| CAL-03 · cal03.lab.test | 1.2, 1.3 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519, prime256v1 | Unscored positive inventory for all five named groups. |
| CAL-04 · cal04.lab.test | 1.2 | prime256v1 | Unscored negative inventory and TLS 1.3 failure. Together with CAL-03, separates absence from lack of an executable observation. |

[P] The design omits a scored all-hybrid endpoint and a new retry profile. These would answer separate preference questions. Use CAL-01 through CAL-04 for calibration. Record unsupported output states explicitly and stop before freeze if any mapping still lacks support.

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

[P] For the retained fixed-build endpoints, carry the accepted P0–P5 construction expectations forward. Before acquisition in Part B, register a prediction for every new profile on every retained endpoint, including those using the OpenSSL default group list. Confirm the effective fixed-build defaults from the pinned source before writing those predictions. Two independent executions of the full scored matrix would each contain 144 endpoint/profile cells before repetitions and client multiplicity. Any disagreement with a registered prediction stops acquisition for review.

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

[P] Nine accuracy questions × sixteen scored endpoints give **144 accuracy cells per tool configuration and policy**. The three coverage questions contribute 48 further cells. Add versioned semantic schemas under `schemas/semantic-v2/` in Part B, with yes/no/unknown for accuracy and the existing per-question categorical domains for coverage. Preserve all v1 schemas and historical identifiers.
