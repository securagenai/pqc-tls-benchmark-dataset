# S2 preregistration — version S3-3.3

[P] Preparation only, before S2 scoring. The seven questions below are fixed before S2 calibration. S1's final rules and amendments (docs/preregistration_S1.md through S1-c.2) are inherited, with the explicit S2 target/question extensions below. Historical superseded S1 rules do not revive. No scanner may contact any of the twelve scored endpoints during S2-a. [X] Historical adapter v3 was frozen at `94ad4307f61c1ab3a7be3ccf285ff5482b02bb34` (`git rev-parse HEAD` after `S2-a: adapter freeze`, run_id=S2-a-freeze). That freeze is superseded before any scoring. S2 scoring requires separate approval. [X] Freeze v3.1 is `31eff924d93158ffa231cf6e93640c9a88a173c9` (`git rev-parse HEAD`, run_id=S2-a31-freeze), superseding 94ad430 before any scoring. [X] v3.1 is now superseded for future scoring by v3.2 `42c6a4d9494b3541bb0cf63e0352ae3cd8015ec5`, after reading S2 raw outputs and before scoring; v3.1 remains preserved for side-by-side review.

## Questions, truth and direct evidence

[X] `python3 tools/derive_endpoint_labels.py --s2` (run_id=S2-a-truth) derives eval/ground_truth_s2.json only from confirmed/confirmed_single_client observations. It authenticates labels against both existing evidence archives and records their SHA-256s. M7 supplies Batch-1 P0/P1/P2/P3/P5; m8b-2 supplies all P4 rows and all Batch-2 rows. Historical source data is not overwritten. No construction expectation supplies a truth value.

[P] Truth rules: hybrid_supported means a witnessed 4588 negotiation; pq_pure_supported means a witnessed pure ML-KEM negotiation (512/513/514, with P4 testing 513 in this catalogue). Negative capability requires all six profiles confirmed without a positive witness; absence is catalogue-bounded. browser_like_outcome is P1's hybrid/classical/fail category. classical_forced_by_hrr is not_applicable for a failed P1 handshake; otherwise yes only for a confirmed P1 classical result with HRR, otherwise no. retry_behaviour is the hybrid-capability-gated P3 result (retries_to_hybrid / accepts_classical_share / not_applicable). TLS1.2 success uses P5; TLS1.3 success uses any P0–P4. Negative TLS1.3 requires all five confirmed failures. Needed unconfirmed/missing evidence produces unknown, excluded from scoring. Configured versions and software_defect are unscored provenance, not handshake-derived properties.

The following are exact accepted evidence boundaries for the pinned output grammars; they specify adapter policy, not claims that a tool can emit every state. An explicit, unambiguous output statement is required for a direct answer. Semantic translation of a named group into its class is allowed; substituting one probe's offer for P1/P3 is an inference, recorded derived, never silently a direct claim. A generic group inventory says nothing about preference or HRR.

| Question | sslscan 2.2.3 | SSLyze 6.1.0 | testssl.sh 3.2.5 | pqaudit 0.2.0 |
|---|---|---|---|---|
| hybrid_supported | Server Key Exchange Group(s) inventory names 4588, or Accepted/Preferred probe names X25519MLKEM768 | Supported curves names X25519MLKEM768 | KEMs offered names X25519MLKEM768 | negotiated_group.code_point=4588 or HybridKeyExchangeHrrRequired; ClassicalKeyExchangeOnly is explicit no |
| pq_pure_supported | Same group inventory, exact MLKEM512/768/1024 token (not hybrid substring); a successful probe naming a pure group is a witness | Supported curves exact pure token | KEMs offered exact pure token; None is explicit no | Successful negotiated_group code 512/513/514 is positive; other negotiated groups alone do not assert absence |
| browser_like_outcome | Preferred/Accepted TLS1.3 Group line states a negotiation, but absent P1 offer equivalence its class is derived, unscored | Cipher-probe ECDH line is a negotiation for another offer: derived, unscored | Cipher preference/group information without the exact P1 offer is derived, unscored | negotiated_group states this probe's result; without exact P1 equivalence its class is derived, unscored |
| classical_forced_by_hrr | No recognized default-output field links a classical HRR to P1; abstain, never infer from inventory | Same | Same | No recognized finding establishes P1 classical HRR; hybrid HRR is not a negative classical-HRR claim |
| retry_behaviour | No recognized default retry claim; conditional values from hybrid answer are derived | Same | Same | HybridKeyExchangeHrrRequired with 4588 is a direct retries_to_hybrid claim; missing finding is not no-HRR; inherited values are derived |
| tls12_handshake_succeeds | TLSv1.2 enabled/disabled | TLS1.2 cipher-suite accepted count / rejected-all statement | TLS1.2 offered/not offered | downgrade Accepted negotiated_version=Tls12 / Rejected, provided whole execution is usable |
| tls13_handshake_succeeds | TLSv1.3 enabled/disabled | TLS1.3 cipher-suite accepted count / rejected-all statement | TLS1.3 offered/not offered | Successful TLS1.3 group negotiation; TlsVersionInsufficient(max≤Tls12) is explicit negative |

[P] None of these pinned default grammars identifies the exact P1 offer, so v3 cannot supply a direct browser_like_outcome claim from current default output. Preference/negotiation evidence is retained with a derived value where available; a plain inventory leaves it unknown. This conservative rule prevents equating a scanner's own handshake with the browser-like probe. Likewise no recognized classical-P1-HRR field exists. Tests for synthetic positive/negative statements unsupported by a grammar must demonstrate abstention, not invent a tool feature. If documentation establishes another field, amend before freeze/scoring; after freeze use a new version and re-score all outputs.

## Common scoring rules (inherited with S2 names)

Strict: omission from a presented supported-groups/protocol inventory is a no claim. Lenient: omission is abstention. Field absent or explicit tool inability is abstention under both; explicit None/not offered is negative under both. For hybrid/pure questions these inventory rules apply independently: pure MLKEM768 is not hybrid X25519MLKEM768. For TLS questions only an actual protocol inventory can support omission. Group inventory omissions never answer browser_like_outcome, classical_forced_by_hrr or retry_behaviour. Those require question-specific behavioral evidence; missing direct retry evidence is derived/unscored as in S1-c.2. Any inherited/inferred answer is marked derived and excluded from correct, wrong and abstained counts. Unknown truth is excluded separately. Absent browser/HRR claims remain abstentions unless an inference is actually recorded.

For each question report correct / wrong / abstained / derived, denominators and strict/lenient sensitivity. Report hybrid over-attestation (yes against no) and under-attestation (no against yes); report pure capability separately. Do not count one inferred answer as a second independent error or success. Classify every disagreement with cause=scanner/adapter/environment/unattributed and scored_by=explicit claim/strict omission policy/lenient policy; non-scored claims may have null scored_by. Evidence, not policy choice, establishes cause. SSLyze ML-KEM omissions retain cause=scanner for its pinned nassl OpenSSL1.1.1w limitation, with S1 build evidence. Never assume other blame without evidence.

Three repetitions per scanner/configuration/endpoint at eventual scoring; differing answers are unstable, preserve and score repetitions separately, never majority vote. Preserve raw stdout/stderr, command, duration, image ID, hashes, execution status and normalization. After any adapter/rule change re-score all archived outputs of all tools without new scans; re-run only for changed environment. A new tool version is a separate result with originals retained. Suspected adapter error after scored results: stop, version/freeze any later fix and re-score every tool. No tuning on scored endpoint outputs. Case selection uses the existing taxonomy and design-v2 families, never search for tool-specific failure cases. T1 uses only declared frozen captures/profile sets; T2 default active invocation; justified abstention/probe sufficiency stays distinct from correctness. No implicit pooling of T1 profiles.

## Verification tiers and runtime environment

Tier 1: publisher GPG/sigstore signature verified, signer/result/hash retained. Tier 2: computed checksum matches publisher-published checksum, including official PyPI/crates.io index digest with URL. Tier 3: no publisher signature/checksum; pin official tag commit, compare official tarball against git archive file-by-file (types/modes/symlinks included), record both hashes; integrity pinned, authenticity rests on upstream GitHub account (trust on first use). Apply to every dependency; resolve moving upstream refs once by documented upstream logic, record date/output/pin, preserve upstream crypto stack. Stop on verification failure, ambiguous resolution, changed crypto stack or network beyond approved inputs/docs. Every results table records tier. No installs/downloads/build changes are planned for S2-a.

[X] Reuse the S1 trusted image IDs/runtime stack evidence in docs/scanners_S1b.md: sslscan 2.2.3 source Tier3, static OpenSSL3.5.9 dependency Tier1; SSLyze6.1.0 Tier2, nassl5.4.0 bundled OpenSSL1.1.1w/1.0.2e; testssl.sh3.2.5 Tier1, selected bundled OpenSSL1.0.2-bad plus raw TLS; pqaudit0.2.0 Tier2, rustls0.23.37/aws-lc-rs1.16.1 static. All images already trust the same system lab CA; no tool-specific flags, no verification disablement, no crypto-stack replacement. Runtime evidence remains archived under each scanner's build directory.

[X] pqaudit ignores system roots and has no custom-CA option in pinned 0.2.0; evidence docs/pqaudit_trust_S1b3.md. Keep it in tables as environment-blocked, not evaluable in this private-CA lab, with default invocations and no secondary configuration. Certificate failures are environment evidence, not negative capability claims. A non-trust pqaudit failure stops calibration for review.

## Execution and calibration gate

125-second wall-clock budget per run, unchanged from S1 (ceil(3×41.648081 seconds), observed CAL-01 longest). Zero retries, including timeouts/interruption. Preserve partial output; harness_timeout is not a scanner answer. Stop/remove the actual named container and verify absence on every exit path, including interruption. Cleanup failure is harness_error and stops the run. Failed whole executions supply no capability answers; SSLyze's completed capability scan followed by Mozilla policy noncompliance remains usable under the inherited completion-marker rule.

S2 calibration allowlist contains exactly cal01.lab.test:443 and cal02.lab.test:443, checked before Docker or filesystem mutation. No IPs, URLs, alternate ports or scored-host aliases. Every scanner container has explicit --network pqclab-net. The S1 scoring allowlist is unchanged; a future S2 scoring runner must explicitly allowlist exactly the twelve scored hosts and exclude both calibration hosts, after separate approval. No such scoring runner is enabled in S2-a.

[P] CAL-01 stays unscored with DEFAULT groups and TLS1.2+1.3. CAL-02 uses the existing nginx1.30.4/OpenSSL3.5.7 image, TLS1.2+1.3 and `secp384r1/MLKEM1024:X25519MLKEM768:X25519:prime256v1`. The first tuple prefers classical P-384 when supported; a later tuple offers pure MLKEM1024 alongside hybrid and classical groups. This differs from every scored endpoint: none contains pure MLKEM1024; none explicitly puts P-384 in the first tuple. RT-03 DEFAULT does contain P-384 but after hybrid and X25519 tuples and has no pure MLKEM1024. No scored endpoint is cloned. CAL-02 has its own CA-signed leaf/SAN, no ground-truth row, no score. CAL configurations/host identity are never adapter inputs. Realized scanner output is evidence of grammar only, not scored truth.

Adapters v3 are a separate extension of immutable v2 normalization: retain an identical S1 result for regression and expose S2 interpretations separately. No adapter may read truth, labels, manifests, endpoint identifiers or network/files. Tests cover five states per question per tool (positive, negative, absent, unsupported, failed/timeout), with unavailable real states explicitly synthetic and unsupported grammar expected to abstain. Keep v1/v2 calibration outputs; archive new output separately. Freeze by commit after all tests and CAL-only checks; record hash next commit. No S2 scoring before review.

## Version history

| Version | Timing and change |
|---|---|
| S2-a.1 | Before S2 calibration/scoring: inherit final S1 rules, specify seven questions and direct/derived boundaries, combined truth provenance, CAL-02 and the two-host-only calibration gate. |
| S2-a.2 | [X] After CAL-only calibration and before any S2 scoring: record adapter freeze `94ad4307f61c1ab3a7be3ccf285ff5482b02bb34`; 333 tests pass. No question or scoring-rule change. |
| S2-a.3 | [X] After freeze v3 and before any scoring: correct failed-P1 classical_forced_by_hrr to not_applicable; regenerate truth schema S2-a.2. `python3 tools/derive_endpoint_labels.py --s2` and comparison to prior artifact (run_id=S2-a31-truth): only PV-01 changes, other 83 question values unchanged. Freeze 94ad430 is superseded before any scoring. |

| S2-a.4 | [P] After freeze v3, before any scoring and before recapture: exact same-connection P1 gate, strict socket linkage, capture provenance and unscored unlinked claims. No broader equivalence assumed. |

| S2-a.5 | [X] After CAL-only recapture, before any scoring: record freeze v3.1 `31eff924d93158ffa231cf6e93640c9a88a173c9`; freeze v3 94ad430 is superseded. All 347 tests pass, including unchanged S1 archived answers. No scoring performed. |

## v3.1 same-connection evidence amendment

[P] Added after freeze v3 and before any scoring. A negotiated result describes the scanner's OWN offer. browser_like_outcome and classical_forced_by_hrr are eligible only if the claim is linked to the SAME TCP connection and its initial ClientHello exactly matches P1: supported_groups=[4588,29,23] in order, key_share_groups=[4588,29] in order, supported_versions=[TLSv1.3]. No broader equivalence rule is adopted. Another matching connection elsewhere in the capture is insufficient. The connection must have a captured SYN, no reassembly gap and no parse error. Retain every ClientHello (including post-HRR) and server response per connection; initial offer is the conformance basis.

[P] Linking rule fixed before recapture: the native output quote containing the claim must include both exact client and server socket addresses, identify uniquely one connection in that run, and be present in raw output. A reused socket pair, missing socket, inventory statement, outcome coincidence or temporal proximity is insufficient. Store pcap SHA-256, connection ID (capture hash prefix + client/server tuple + SYN epoch), conformance and reason with each assessed claim. Unlinked/nonconformant claims are recorded but not scored for these two questions. Absent fields, explicit inability and failed execution remain abstentions under the inherited rules; they are not positive claims awaiting linkage. Never derive a scanner claim from packet facts. An explicit native negotiation stored as derived in v3 may be eligible only after this gate; inherited inferences remain unscored. No tool-specific linking heuristic is introduced after inspecting results.

[P] The new calibration runner captures tcpdump on eth0 in the CAL endpoint namespace, with explicit --net container:ep-cal01/ep-cal02; scanners use --network pqclab-net; offline tshark uses --network none. Keep prior raw files unchanged, store new captures and parsed connections in s2-calibration-v31. Preserve malformed/non-TLS connections as parsed failures, not discarded evidence. Scanner wall-clock limit and cleanup rules remain 125 seconds/zero retries; capture cleanup occurs on every exit. S2 scorer assessment functions enforce the gate without enabling any scored run in this preparation task.


## v3.2 amendment — section completion, after inspecting scored-endpoint outputs

[P] This amendment was made AFTER reading S2 raw outputs from scored endpoints, before any S2 scoring. The trigger was testssl.sh exit 2 on RT-02: completed protocol/group statements were discarded because unrelated resumption subtests reported errors. The following rule applies identically to every tool; there is no exit-code whitelist and no tool-specific exemption from completion requirements.

[P] Retain an explicit statement only when the tool's own output reports completion of the containing section/subtest, regardless of process exit code. Discard statements from errored or incomplete sections. If completion cannot be determined from the tool's output, treat the statement as failed execution. Record run-level execution status separately. Harness timeout/interruption/error remains a failed run: partial stdout is preserved but never rescued by this rule. Inventory omission policies operate only on a completed inventory. Inferred answers remain derived/unscored; same-connection P1 gating is unchanged.

[P] Completion is recognized using native section boundaries and terminal result records, not external knowledge of the endpoint. sslscan protocol/cipher/group sections must have a following native section header; SSLyze scan-command sections must have a following scan-command header or SCANS COMPLETED marker; testssl.sh Testing sections must have a following Testing/Running heading or Done marker. An error/incomplete/aborted marker in that section invalidates its statements. Unrelated certificate/compliance/resumption errors do not invalidate other sections. A missing boundary is unknown completion, not assumed success from exit zero. Recognized per-protocol terminal result lines and inventory records are still required by the existing grammars.

[P] pqaudit JSON separates the primary target probe and downgrade subtest. Primary target error invalidates its negotiation/findings. A downgrade terminal Accepted/Rejected result is retained independently; Timeout/Error is discarded. Valid JSON alone or numeric score points do not establish completion. An error must not be deleted from the archived output to rescue another section. Each retained answer records section-completion evidence separately from the unchanged raw output and process status.

[P] Sixth adapter state: **nonzero exit with some completed sections**. Test each adapter with real calibration evidence when available, otherwise labelled minimal synthetic examples, plus all three real RT-02 testssl.sh outputs. Apply errored/incomplete/unknown-section tests to all tools. Preserve the v3.1 implementation and historical S1 normalization branch for side-by-side review; v3.2 emits revised S2 interpretations separately. Compare every exit-zero S2 run's full answer dictionaries to v3.1; any difference stops for review. Historical S1 answers remain unchanged through the preserved S1 interface; this is not a claim that applying new S2 rules retrospectively would reproduce old S1 scores. No re-scoring is authorized in this amendment task.

### Version history addition

| Version | Timing and change |
|---|---|
| S2-b.2 | [P] AFTER reading scored-endpoint S2 raw outputs and before scoring: tool-neutral section-completion rule, separate process status, sixth adapter state, preserved historical S1 branch and required exit-zero S2 regression. Motivated by discarded testssl RT-02 statements; applies to all four tools, including independent pqaudit subtests. Freeze v3.2 pending. |

### v3.2 freeze record

[X] `git rev-parse HEAD` after `S2-b: adapter freeze v3.2` (run_id=s2b-v32-freeze): `42c6a4d9494b3541bb0cf63e0352ae3cd8015ec5`. Adapter content hashes: eval/s2_adapter_v32_SHA256SUMS. v3.1 31eff92 is superseded for scoring, preserved unchanged for side-by-side review. v3.2 entry point is tools.parse_scanner_v32.normalize; the old acquisition/evaluation guard is not bypassed. No new scans or scores were made. `make test`: 385 tests pass; all 72 exit-zero S2 answer dictionaries and 72 historical S1-interface answers match their required baselines.

| Version | Timing and change |
|---|---|
| S2-b.3 | [X] Record v3.2 freeze `42c6a4d9494b3541bb0cf63e0352ae3cd8015ec5` and supersede v3.1 for future scoring, AFTER reading S2 raw outputs, before scoring. No rule change beyond disclosed S2-b.2 amendment. |

## Attribution implementation correction after scoring (no rule change)

[X] Run_id=s2b-attribution-correction. After scoring and human review, a systematic audit of all 54 disagreement assessments found six cause mismatches (SSLyze KX-05 pure-ML-KEM, three repetitions under each adapter version) and zero scored_by mismatches. The existing Common scoring rules already assign cause=scanner to SSLyze ML-KEM omissions caused by its TLS library. Implementation commit a150604 extends the omitted pure question to that existing branch; it does not change the rule, adapters, truth, completion logic or connection gate.

[X] `python3 tools/rederive_s2_attribution.py` re-derived attribution for all 4,032 archived repetition assessments. `make test`: 398 tests pass, including all archived scores and mutation tests for correct/wrong/abstained/derived/unlinked/unstable. Canonical serialized bytes of the complete score payloads with only attribution fields removed are identical before/after, including answers, statuses, connection decisions and aggregates. Original scores_v31.json and scores_v32.json remain byte-identical; new scores_v31_attribution_fixed.json and scores_v32_attribution_fixed.json sit alongside them. Attribution changes: 66 per version (33 abstained, 30 correct, three wrong); scores do not change. Hash proofs: docs/runs/s2b_attribution_validation.json; full changes: runs/s2b/attribution_validation.json.

[X] Historical freeze locks are preserved and intentionally reject the newer attribution implementation/history when used as acquisition guards. Adapter versions remain v3.1/v3.2: no parser or normalization changed. The corrected files retain original scoring provenance; the validation sidecar records original/derived hashes. No new scans or score computation are required for this attribution-only correction.

| Version | Timing and change |
|---|---|
| S2-b.4 | [X] AFTER scoring: disclose and correct an attribution implementation defect against the existing rule, affecting SSLyze pure-ML-KEM omissions only. All non-attribution fields are byte-identical; no scoring-rule change. Audit da06ce9, implementation a150604, derivation/proof b759c84. |

## B-1 semantics amendment after A0

[X] S2-b.5, AFTER A0 and review of scored outputs: pqaudit 0.2.0 downgrade Accepted/Rejected classifies the response to a raw TLS1.2 offer, not a completed handshake; transport errors can also become Rejected. Source/capture evidence: docs/prerelease_audit_A0.md C2. This is a disclosed rule change, not an adapter correction. It supersedes the pqaudit tls12_handshake_succeeds cell above. Retained explicit downgrade answers have status `descriptive_only`, excluded from correct/wrong/abstained denominators, with null scored_by. Preserve the answer and raw evidence. A frozen adapter that discarded the statement still abstains; it is not retroactively granted a completed section. Other questions, tools, policies, truth and frozen adapters are unchanged.

| Version | Timing and change |
|---|---|
| S2-b.5 | [X] AFTER A0: withdraw completed-handshake scoring of pqaudit raw downgrade responses, preserving them as descriptive_only; re-score both archived S2 adapter versions and policies. Reason: ServerHello-only positive evidence and transport-error ambiguity of negatives. `python3 tools/rescore_s2_b1.py --out-dir runs/prerelease_fixes_b/B1`, run_id=prerelease_fixes_b. |

## Primary and sensitivity presentation after A0 (B-5)

[X] S2-b.6, after results/A0: v3.1 (31eff92), frozen before scored-endpoint raw-output inspection, is the PRIMARY S2 result. Post-inspection v3.2 (42c6a4d) is a disclosed SENSITIVITY analysis. Both retain B-1 descriptive-only downgrade semantics and corrected attribution. This supersedes the earlier wording that v3.2 supersedes v3.1 for scoring as the primary presentation; it does not alter historical freezes, adapters or scores. Exact 33 differing cells are listed in docs/runs/s2b.md.

| Version | Timing and change |
|---|---|
| S2-b.6 | [X] AFTER results/A0: designate pre-inspection v3.1 primary and post-inspection v3.2 sensitivity, presentation only; nine testssl RT-02 cells and 24 descriptive-only pqaudit TLS1.2 cells differ, no score changes. |


## S3-3 separate SSLyze version, after S2 results were known

[P] Added AFTER S2 raw outputs, scores and reviews were known, before any SSLyze 6.3.1 scored-endpoint run. Reason: version currency; SSLyze 6.1.0 was not the latest release during the historical evaluation. SSLyze 6.3.1 is an ADDITIONAL, separately named tool version. It does not replace, pool with or revise 6.1.0 results, historical primary/sensitivity results, adapters or evidence.

[P] The seven S2 questions, strict/lenient omission rules, derived/unscored answers, exact same-connection P1 gate, two-field attribution and section-completion rule apply unchanged. All six adapter states require fixture tests per question. Grammar reuse is permitted only after examining this version's source/calibration output; no ground truth or endpoint identity may enter normalization. Direct-claim rules for 6.3.1 use the SSLyze column above: completed Supported curves inventory, completed TLS cipher-suite results, and derived own-offer negotiations; group enumeration does not assert P1 or HRR behaviour. Any observed grammar difference must be documented before freeze, not adjusted after scoring.

[P] Calibration permits CAL-01 and CAL-02 only, three repetitions each, default invocation with the sole target argument, 125-second wall-clock budget, zero retries, actual scanner/capture cleanup and preserved partial output. Capture uses the endpoint network namespace; scanner containers use pqclab-net; offline analysis uses --network none. Install the same lab CA into the system trust store with no tool-specific flags or trust bypass. Existing calibration endpoints retain their original OpenSSL 3.5.7/nginx 1.30.4 build; this is not a scored currency comparison. Freeze and record its commit before any scored endpoint scan; S3-3 approval ends at that freeze.

| Version | Timing and change |
|---|---|
| S3-3.1 | [P] AFTER S2 results were known: add SSLyze 6.3.1 solely for version currency as a separate additional result; preserve every historical version/result and inherit all final S2 rules. Calibration and six-state tests precede freeze; scored execution requires separate approval. |


[X] S3-3.2 calibration grammar record, AFTER historical S2 results and before any 6.3.1 scoring: SSLyze 6.3.1 retains the Supported curves grammar. Its native compliance heading is COMPLIANCE AGAINST TLS CONFIGURATION; recognize that heading after SCANS COMPLETED as the version-equivalent policy-completion marker. Run status remains scanner_nonzero, and each section still passes the unchanged S2 completion/error gate. No question, omission rule, scoring denominator or same-connection requirement changes. Six captured CAL-only runs are retained, with six-state fixtures per question. This is additional version-specific parsing, not a correction to historical 6.1.0 results.

| Version | Timing and change |
|---|---|
| S3-3.2 | [X] AFTER S2 results, after six CAL-only 6.3.1 scans, before any 6.3.1 scoring: record the native compliance-header adaptation; inherited rules unchanged. Separate adapter freeze follows; no scored run authorized. |


### SSLyze 6.3.1 separate adapter freeze

[X] `git rev-parse HEAD` after `S3-3: SSLyze 6.3.1 adapter freeze` (run_id=S3-3-freeze): `07d51b0854719be5eb38fed06f8d67d601949d74`. All 524 tests passed before that commit. Exact source/input hashes are in eval/sslyze631_adapter_SHA256SUMS; hash-checked snapshots and original commit IDs are in frozen/index.json. The frozen preregistration is S3-3.2; this follow-up adds only the freeze record. Historical 6.1.0 adapters and S2 primary/sensitivity results are not superseded by this separate tool version. No scored-endpoint execution or scoring is authorized.

| Version | Timing and change |
|---|---|
| S3-3.3 | [X] Record separate SSLyze 6.3.1 freeze `07d51b0854719be5eb38fed06f8d67d601949d74` after CAL-only calibration; no rule, grammar, image or score change. Scored runs remain pending separate approval. |
