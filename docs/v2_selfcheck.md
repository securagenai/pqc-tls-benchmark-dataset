# Offline self-check for the v2 questions

Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.

[Definition] With verified v2 truth installed, use `make selfcheck TRUTH=v2 INPUT=<file> FORMAT=json|csv|cbom OUT=<directory>`. The JSON and CSV formats follow [the self-check guide](selfcheck.md). The ground-truth file binds each lab hostname to one endpoint identifier. The comparison reads local files. It applies the two answer policies to nine accuracy questions and reports the failure-class diagnostic separately. An endpoint without any supplied observation is recorded as *not run*.

[Definition] A reference CBOM identifies the endpoint and includes the SHA-256 of the ground-truth document. On an endpoint-scoped TLS protocol component, a `pqc:tls:group` property identifies a positive group observation. The TLS version appears in `protocolProperties.version`. A `pqc:tls:observed-absent-group` or `pqc:tls:observed-absent-version` property records an explicit negative for the corresponding handshake question. These two properties are dataset conventions. An ordinary CBOM may omit them. An unlisted group or version in a TLS inventory then follows the published inventory-omission rule. Conflicting positive and negative observations for the same endpoint are rejected.

[Definition] A family is positive when any covered member is positive. An explicit family negative requires explicit negatives for every covered member. The CBOM describes the five registered groups and two protocol versions. The three behavioural questions and the fault diagnostic are reported as not expressible.

[X] In offline run `selfcheck-v2-vectors-1`, tests exercised CycloneDX 1.6 and 1.7 reference documents, both policies, explicit negatives, ordinary omissions, conflicting evidence, and a separately counted diagnostic. Run `python3 -m unittest discover -s tests -p test_v2_cbom.py` and `python3 -m unittest discover -s tests -p test_selfcheck_v2.py`.
