# Verification protocol

[X] The verifier is [tools/verify.py](../tools/verify.py); additional acceptance checks are in [tools/release_check.py](../tools/release_check.py). Replay verifies the recorded analysis inputs by SHA-256. Their original identifiers and comments are preserved.

## Observations and agreement

[X] OpenSSL s_client and Go crypto/tls provide client observations. The independent packet decoders are [the standard-library parser](../tools/tlsparse.py) and [the tshark adapter](../tools/tshark_adapter.py). OpenSSL clients and servers share a code base; agreement is not complete implementation independence.

1. The initial ClientHello must match the defined profile’s supported-group order, key-share groups and offered versions. Otherwise the status is `nonconformant_offer`.
2. Client and packet observations must agree on outcome, negotiated version, group and retry. An unreported client retry is null/unknown, not disagreement.
3. Both packet decoders must agree for accepted released handshakes.
4. Repetitions must agree. Configuration expectations remain hypotheses; an observation that disagrees with them has status `expectation_mismatch`, not a manually corrected label.

[X] P0, P1, P2 and P5 use OpenSSL and Go clients. P3 and P4 use OpenSSL alone with both packet decoders; their successful agreement yields `confirmed_single_client`. Two-client agreement yields `confirmed`. Missing necessary observations yield `insufficient_evidence`; conflicting or nondeterministic observations are not confirmed. Exact offers and implementation availability are in the [profile catalogue](../profiles/profiles.json) and [additional profiles](../profiles/profiles_batch2.json).

[X] P3 is a retry probe: it elicits a HelloRetryRequest only where the server prefers a tuple without the offered share; RT-02 and RT-03-cve accept the X25519 share. Successful TLS 1.2 observations retain hrr=false as a serialization convention for a mechanism that is not applicable. Failed comparison tuples normalize negotiated version, group and retry to null.

## Completion and integrity

[X] A ServerHello alone is not handshake completion. Successful acceptance requires bilateral encrypted flights and client completion evidence: OpenSSL sent/received Finished traces or a Go result emitted after a completed TLS connection. Failure evidence requires a complete offer and fatal server alert. The standard-library parser does not decrypt Finished; the client is the completion oracle.

[X] Additional checks authenticate archive and member hashes, cell and repetition identities, capture uniqueness within the required checks, profile offers and client agreement. Truncation, gaps, mixed connections and conflicting TCP overlaps are rejected. See [the check implementation](../tools/release_check.py) and its tests.

[Definition] Hashes and agreeing logs detect inconsistency relative to trusted records. They do not establish that a malicious capturing party could not fabricate matching captures, logs and hashes, and do not prove independent acquisition. Schema validity checks field structure and permitted values, not the truth of a label.

[X] [Ground-truth derivation](../tools/derive_endpoint_labels.py) uses confirmed evidence and specified question rules. [Data conventions](DATA_GUIDE.md) distinguish labels, question truth, raw statements, derived answers, unlinked claims and descriptive-only observations.
