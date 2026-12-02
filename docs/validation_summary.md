# Validation summary

[X] The authors checked the recorded labels and scanner scores offline. The table below reports a fresh-copy replay with all fifteen digest-verified evidence archives.

## Behaviour labels

- Every label was confirmed by two capture parsers (the project's parser and tshark) and, where both clients support the profile, by two client implementations (OpenSSL and Go), in at least two separate executions. Six recorded runs contain 1,764 handshakes. Two runs on newer server versions confirmed all 72 labels with identical observations.
- In one twelve-endpoint run, two cells (RT-02 under P0 and P1) were confirmed only after a correction of the client-output parser and re-normalisation of the archived outputs; the following run confirmed all 72 cells directly. A separate re-normalisation corrected 24 client diagnostics in an early run without changing any label. Original records are retained.

## Scanner scores

- The 27,387 captured TCP/443 connections of the primary experiment (144 invocations) reconcile per tool: sslscan 3,144, SSLyze 19,116, testssl.sh 5,019, pqaudit 108.
- These analyses were regenerated in the working repository from archived evidence. Their scientific records and counts match the retained original analyses; neutral descriptions, wrappers, provenance hashes and redirected source paths need not be byte-identical.
- The newer-version analysis (108 invocations) was replayed from its archive in a fresh copy and reproduced all 1,512 score rows and the three score views byte for byte.

## Package checks

[X] On 2 December 2026 the authors used a fresh plain copy containing the final paper (dataset version v1.0.0) and verified the fifteen catalogued evidence archives from local storage. The input seal (SHA-256 of PUBLIC_SHA256SUMS) was `8dda45628599ce6897ffca59e231c00ce300543ae65acda05e68f808d5bbbd06`. The enclosing [file seal](../PUBLIC_SHA256SUMS) also covers this dated summary.

| Operation | Unit tests run / passed / failed / skipped | Recorded result |
|---|---|---|
| `sha256sum -c PUBLIC_SHA256SUMS` | — | 792 sealed files verified |
| `make fetch-evidence` and supplementary archive verification | — | 13 original and 2 supplementary archive digests and member manifests verified |
| `make test` | 598 / 598 / 0 / 0 | Thirteen originals fetched and both supplementary archives available through SOURCE |
| `make replay` | 4 / 4 / 0 / 0 | 13 byte-identical comparisons of labels, question truth and scores |
| `make release-check` | — | File seal verified, six matrices, 348 endpoint/profile cells across runs, 1,764 handshakes |
| `make replay-newer`, newer scanner versions | — | 115 frozen files verified, 108 invocations and 1,512 score rows. Complete scores, summary, primary differences and three rule views reproduced byte for byte |
| `make replay-newer`, pqaudit 0.3.0 | — | 72 invocations and 1,008 score rows. Complete results reproduced byte for byte |

[X] A dash denotes an operation that runs no unit tests. The four parser tests in the original replay repeat cases in the full suite. The separate package text screen flagged two words in the historical run-report disclosure and the 73 previously disclosed immutable findings. Both authored findings refer to the wording used to describe the retained reports.

## What these checks do not establish

- The authors reproduced the recorded results offline; no independent lab rebuild is claimed.
- The dated scoring protocol was fixed before the scored outputs were read; six endpoints had been observed in the pilot. The protocol was not externally registered.
- Results describe this lab: one server stack (nginx with OpenSSL 3.5), one hybrid and one pure ML-KEM group, default scanner invocation in the primary experiment. The pqaudit 0.3.0 supplement adds 36 invocations with the lab CA file.
