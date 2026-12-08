# Offline self-check

Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.

From the repository root, run `make selfcheck INPUT=answers.json OUT=report` with Python 3.11 or later. Set `FORMAT=csv` or `FORMAT=cbom` for the other formats. The default truth is `TRUTH=v1`. Choose a fresh or empty output directory. Read `summary.md` or process `report.json`. Both identify the truth, dataset version, concept DOI and SHA-256 of each input. [X] Run `selfcheck-acceptance-1`, `make selfcheck` and the [acceptance tests](../tests/test_selfcheck.py).

### Answers and coverage

Supply the tool name, version and invocation in the JSON header. Each row identifies an endpoint and a question. The four accuracy questions accept `yes`, `no` and `unknown`. The three behavioural questions also use their existing question-specific vocabulary. The CSV header is `endpoint,question,answer` or `endpoint,question,answer,kind`. CSV carries no tool metadata. Use one answer per endpoint/question. [X] [JSON example](../tests/fixtures/selfcheck/answers.json), [CSV example](../tests/fixtures/selfcheck/answers.csv) and [input schema](../schemas/selfcheck-v1/answers.schema.json).

| Kind | Interpretation |
|---|---|
| `explicit` (default) | Compare a direct answer. An explicit unknown records an attempted question. |
| `inventory_omission` | An inventoried item was absent. Supply `unknown` or `no`. Strict interprets the omission as no, lenient abstains. |
| `absent`, `unsupported`, `execution_failure` | Supply unknown to record an observed lack of answer. The published retry rule treats indirect retry information as derived. |
| `derived` | Report an inferred answer separately. |
| `descriptive_only` | Report an observation such as a TLS offer response that does not establish handshake completion. |
| `unlinked` | A browser-like or forced-retry claim lacks the required same-connection evidence. |

[Definition] An endpoint with zero supplied rows is **not run**. All its cells are excluded from both policies. An endpoint with one or more supplied rows counts as run, including an explicit report of unknown. Each missing question on that endpoint is a no-answer cell. Coverage counts the four accuracy opportunities per run endpoint. For example, eleven run endpoints give 44 of 48 accuracy cells even when some answers are unknown. A separate count gives the number of supplied accuracy rows.

[Definition] Choose which run's answers to submit. The self-check applies no exit rule or repetition aggregation. The three coverage questions remain separate from the accuracy counts. The answers interface supplies no packet evidence for linking a P1 claim. A claimed negotiation outcome alone cannot establish that link. Calibrate the tool-to-answer mapping on the calibration endpoints before using it on scored endpoints.

### CycloneDX CBOM

Supply one combined JSON file, a single endpoint file, or a directory of per-endpoint JSON files. A directory is read in filename order, with a SHA-256 per file. TLS inventories are combined only for the same endpoint. A CBOM with a known endpoint and no TLS inventory supplies no answers. [X] Run `selfcheck-acceptance-1`, [multi-endpoint fixture](../tests/fixtures/selfcheck/combined16.json) and [1.7 fixture](../tests/fixtures/selfcheck/endpoint17.json).

- Identify the endpoint on a protocol component, its enclosing component or `metadata.component`. Use a lab hostname in `name` or `bom-ref`, optionally followed by `:443`. Alternatively use component properties `pqc:endpoint` (host or host:443), or `pqc:host` and optional `pqc:port`. A bare hostname means port 443. Ambiguous identities, unlocated TLS inventories and unresolved group references are errors.
- Use `cryptoProperties.assetType = protocol` with `protocolProperties.type = tls`. Use a string such as `1.2` or `1.3` in `protocolProperties.version`. Each listed version supplies yes. An unlisted version within a TLS inventory is an omission.
- Supply group tokens as repeated `pqc:tls:group` properties on the TLS component, or reference algorithm components through `cryptoRefArray`, `cipherSuites[].algorithms` or the 1.7 `relatedCryptographicAssets[].ref`. The mapper resolves local references, checks algorithm names and OIDs, and excludes signatures, hashes and other non-key-exchange primitives. A certificate's curve does not establish a TLS group. [V] CycloneDX JSON references, accessed 2026-12-08. [1.6](https://cyclonedx.org/docs/1.6/json/) and [1.7](https://cyclonedx.org/docs/1.7/json/).
- Names and aliases are matched case-insensitively against the dataset registry. Decimal or hexadecimal TLS group code points are accepted. Recognised curve and ML-KEM algorithm OIDs map to their registered groups. Unrecognised group tokens appear in the report. The v1 scanner inventory rule accepts group 4588 for the hybrid question and pure groups 512–514 for the pure question. Other recognised groups remain visible in `group_codes`. [X] [Registry](../registry/groups.json) and [published question mappings](preregistration_S2.md). [V] OID sources, accessed 2026-12-08. [NIST algorithm registry](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration), [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480) and [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410).
- A component evidence occurrence of the form `host:443 (negotiated key exchange)` supplies a positive group witness. Without a TLS protocol inventory the other accuracy questions remain unanswered. Certificate-key occurrences supply no group witness. [X] Run `selfcheck-acceptance-1`, synthetic occurrence test.
- A TLS inventory supplies no P1 outcome, forced retry or retry-behaviour observation. These three questions appear as **not expressible** on inventoried endpoints. [Definition]

The [shared test vectors](../tests/fixtures/selfcheck/vectors.json) specify the strict and lenient status of every cell on each run endpoint. Every other endpoint has status `not run` under both policies. The examples include absence, incorrect explicit answers and descriptive-only answers. [X] Run `selfcheck-acceptance-1`.
