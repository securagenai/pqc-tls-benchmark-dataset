# S1 scanner pilot preregistration — version S1-c.2

The initial preregistration preceded Batch-1 scanner scoring; S1-c.2 below is an explicitly post-results amendment. S1-b authorizes source acquisition, pinned builds, and default invocations on unscored CAL-01 only. Historical S1-a execution statements below describe that earlier stage. No benchmark-specific scanner flags or crypto-stack modifications are permitted.

## Questions and ground-truth rules

The scored questions are hybrid_supported, retry_behaviour, tls13_supported and tls12_supported. The scope is the Batch-1 endpoint/profile catalogue, not a claim of exhaustive TLS capability under every possible client offer.

[X] `python3 tools/derive_endpoint_labels.py` (source run_id=m7; S1-a derivation) generates eval/ground_truth_batch1.json from runs/m7/labels.jsonl. It checks that those bytes equal m7/labels.jsonl inside runs/m7.tar.gz and records both file and archive SHA-256. It does not read construction expectations or infer labels from endpoint names. Only exact confirmed and confirmed_single_client statuses contribute observations. Duplicate endpoint/profile rows and malformed confirmed observations are rejected.

accepts_classical_from_hybrid_capable_client is descriptive and unscored to avoid double-penalising retry behavior. Both it and retry_behaviour are conditional on hybrid_supported=yes. With hybrid_supported=no both are not_applicable; with unknown hybrid support both remain unknown. The rules below apply after that gate.

The rules are fixed as follows:

| Question | Positive / categorical evidence | Negative / missing evidence |
|---|---|---|
| hybrid_supported | yes if any confirmed P0/P1/P2/P3/P5 row succeeds with group 4588 | no only if all five rows are confirmed and none negotiates 4588; otherwise unknown |
| accepts_classical_from_hybrid_capable_client | yes if either P1 or P3 succeeds with group 29 or 23 | if both confirmed: n.a. when both fail; no when at least one succeeds and every success is 4588; otherwise unknown |
| retry_behaviour | P3 success with 4588 and HRR=true: retries_to_hybrid; P3 success with 29/23 and HRR=false: accepts_classical_share | confirmed failed P3: not_applicable; missing/unconfirmed P3 or other pattern: unknown |
| tls13_supported | yes if any confirmed P0–P3 row succeeds with TLSv1.3 | no only when all four are confirmed without TLSv1.3 success; otherwise unknown |
| tls12_supported | yes if confirmed P5 succeeds with TLSv1.2 | no for confirmed P5 without TLSv1.2 success; unknown if P5 missing/unconfirmed |

Missing rows do not undo a positive witness, but cannot establish a negative answer. Classical groups in this pilot are 23 and 29. Unknown is an evidence state, distinct from not_applicable. KX-01 and PV-01 have not_applicable for both conditional fields.

Software provenance, including CVE-2026-2673, is listed under not_observable and is never a scored question. A handshake outcome does not establish that a software defect caused it. No endpoint-specific CVE assignment is derived from traffic.

## Tracks and inputs

- T1 passive: only the frozen M7 pcaps. Before scoring, record each input bundle and its visible profile set. Never provide construction metadata, endpoint-name hints or ground truth to the scanner/adapter. Report single-capture and aggregated-profile results separately; do not silently pool evidence.
- T2 active: live lab endpoints only on internal pqclab-net, with the scanner's default invocation. Record the exact version, crypto-library version/build, invocation, target mapping and input/output hashes. Allow only necessary target/output-format settings documented in advance; no special probe/group flags tuned to this benchmark. No public services or externally hosted scan APIs.

Pin actual input artefacts and define each scanner's supported track before execution. Required lab PKI/target wiring must be documented uniformly; inability to run is an operational failure, not a negative TLS capability result. Preserve failed runs too.

## Scoring and evidence sufficiency

For each endpoint/question with known ground truth: a matching normalized explicit answer is correct; a different explicit answer is wrong; an unknown, explicitly unsupported or unparseable answer is abstained; absent answers follow the silence rules below. n.a./not_applicable is an explicit categorical answer, not an abstention. Unknown ground truth is excluded from correct/wrong denominators and reported separately. Publish counts and denominators per question and track, including operational failures; do not hide failures in accuracy over only answered cases.

For hybrid_supported, over-attestation is scanner yes versus ground-truth no, and under-attestation is scanner no versus ground-truth yes. Abstention is neither. Report accuracy among answered cases alongside answer coverage, abstention rate and correct/eligible fraction.

Keep correctness and justification distinct: for each declared T1 profile set, compute observational equivalence classes from confirmed outcomes and these derived properties. Mark an abstention justified when the observed class mixes property values or needed evidence is missing. An explicit correct guess in such a class does not count as justified inference. In particular, classical negotiation alone must not be interpreted by an adapter as proof of absent hybrid support. Report this sufficiency assessment separately from the correct/wrong/abstained table. For active tools, archive their evidence where available; do not assume they used a discriminating probe merely because their answer matches.

## Adapters and preservation

Before scoring any scanner, write and unit-test its output-to-label adapter using synthetic or official documentation examples. Freeze that adapter commit before seeing scored lab results. Include examples for explicit positive/negative answers, unsupported fields, malformed output, TLS-version-only output and negotiation-versus-capability ambiguity. Adapters must not consult endpoint identities, manifests, verifier rows or ground truth to fill missing answers. Unstated answers remain unknown/abstained.

Archive each scanner's complete raw output, stderr, exit status, invocation, timestamps, version/build provenance and hashes, plus adapter input/output and commit. Scanner outputs are never overwritten by normalized results. Ground-truth rows and evidence remain frozen; do not revise them to accommodate scanner output.

S1 evaluates third-party scanners only. All participating tools follow the same default-invocation restriction, adapter preregistration, scoring and disclosure rules. Any change after first scoring is versioned with rationale and requires re-running every tool under the revised protocol; retain previous results. No scanner results exist in this S1-a preregistration.

## Proposed active candidates — no installation or execution

[V] The official release pages below were opened on 2026-11-07 and establish the exact proposed versions. These are candidate pins, not claims that they are the newest releases. [P] ML-KEM hybrid support is unverified for each exact candidate/build; lack of verification is not evidence of non-support. Negotiating a hybrid, enumerating it, and correctly reporting endpoint capability are distinct abilities and must be assessed separately before selecting tools.

| Candidate | Exact proposed version and official source | Known ML-KEM hybrid support for this pin | Verification tier |
|---|---|---|---|
| sslscan | [V] 2.2.3 — https://github.com/rbsec/sslscan/releases/tag/2.2.3 | [P] Not established from the opened release page; verify group detection and crypto-library build before selection | [X] Tier 3 source verified; build dependencies pending |
| SSLyze | [V] 6.1.0 — https://github.com/nabla-c0d3/sslyze/releases/tag/6.1.0 | [P] Not established; verify the pinned nassl/OpenSSL stack and exposed group-reporting behavior | [P] pending |
| testssl.sh | [V] v3.2.5 — https://github.com/testssl/testssl.sh/releases/tag/v3.2.5 | [P] Not established; verify bundled/system OpenSSL selection and group-reporting support for this release | [P] pending |

[P] Candidate artefact hashes, dependencies, default command review, adapters and final selection remain pending. No candidate has been installed or run. No source inspection or probe outcome is implied by these proposals. Official documentation reading was the only external access in S1-a.

## Execution record

[X] Source run m7 archive SHA-256: 743624a0b92de997a052d2cc05f91bed7a00fe097864c67b721bce3a5a59035f. `python3 tools/derive_endpoint_labels.py` generated the six-endpoint artefact. `make test` passed 54 tests, including positive/negative, unknown, unconfirmed-status, applicability, malformed and duplicate-input cases. No M7 data was modified, no scanner ran, and no downloads or Docker operations were performed.

## S1-a.2 amendments and calibration gate

Adapters may be developed only from scanner documentation, synthetic examples, and CAL-01 raw output. CAL-01 is an unscored nginx/pinned OpenSSL 3.5.7 endpoint with DEFAULT groups and TLS 1.2 + 1.3, on pqclab-net only. It is outside Batch 1 and has no ground truth. No scanner may connect to a Batch-1 endpoint until the adapters are frozen by commit. Historical adapter freeze v1 (superseded before any scoring): **[X] 68f47e0a14a3e84cdb0a43059bb10765a168cda5**, created with `git commit -m "S1-b: adapter freeze"` after `make test` (80 passed), run_id=S1-b-CAL-01. This documentation-only follow-up records the hash before any scored execution.

Silence rules per scored question:

- hybrid_supported: an asserted supported-groups inventory that omits X25519MLKEM768 is a no claim, even if other groups are listed. Explicit inability to test ML-KEM/hybrid groups overrides that inference and is abstention. No group inventory or capability answer at all is abstention.
- tls13_supported and tls12_supported: omission of that version from an asserted supported-protocol inventory is a no claim. Explicit inability to test that version is abstention. No protocol inventory or answer is abstention.
- retry_behaviour: an asserted inventory of supported retry behaviors that omits retry-to-hybrid claims no retry-to-hybrid; for a hybrid-supported endpoint, explicit classical-share acceptance maps to accepts_classical_share. An exhaustive behavior inventory asserting only classical acceptance has the same mapping. A supported-groups list alone does not answer retry behavior. Explicit inability to test HRR or no behavioral answer is abstention. Do not invent a positive classical-acceptance observation from an ambiguous omission. An explicit denial of the true behavior is wrong even if it cannot be represented as a positive behavior category; retain that denial in adapter evidence. For hybrid_supported=no, the conditional truth is not_applicable.

Runtime crypto evidence is mandatory for each distributed scanner: actual TLS library name and version, static/dynamic linkage, and raw evidence (version output, loader inspection, build metadata as applicable). A compile-time dependency declaration alone is not runtime proof. Do not replace, upgrade or patch a scanner's default crypto stack to improve benchmark performance. Unresolved stack identity remains [P].

## Version history

| Version | Change before first scoring |
|---|---|
| S1-a.1 | Initial preregistration and derivation. |
| S1-a.2 / definition | Gate both behavioral fields on hybrid support; KX-01/PV-01 become not_applicable; schema bumped and ground truth regenerated. |
| S1-a.2 / scoring | Score retry_behaviour only; classical acceptance is descriptive/unscored. |
| S1-a.2 / silence | Inventory omissions are negative claims unless explicit unsupported-test limitations warrant abstention; per-question mapping fixed above. |
| S1-a.2 / calibration | CAL-01-only adapter development; commit freeze required before any Batch-1 scanner contact. |
| S1-a.2 / crypto | Actual distributed runtime TLS stack and linkage evidence required for each scanner. |

## S1-a.3 candidate and onboarding amendment

[V] pqaudit exists as the Rust TLS auditor crate **0.2.0**: https://docs.rs/crate/pqaudit/latest (page identifies version 0.2.0, published 2026-03-19; read 2026-11-07), linked to the official registry https://crates.io/crates/pqaudit. Its published package documentation describes X25519MLKEM768 offers using rustls/aws-lc-rs and HRR reporting. [P] This is documented support, not locally executed validation; exact default behavior and runtime stack remain to be checked on CAL-01. The similarly named PQCWorld/pqaudit project is not substituted for this crate.

[P] sslscan 2.2.3, SSLyze 6.1.0 and testssl.sh v3.2.5 retain pending ML-KEM support status for the exact distributed builds; no new executed evidence is claimed. The sslscan 2.2.3 release notes were read at https://github.com/rbsec/sslscan/releases/tag/2.2.3 (2026-11-07); they are not sufficient to certify ML-KEM behavior.


| Version | Change before first scoring |
|---|---|
| S1-a.3 / candidate | Add pqaudit 0.2.0 from its published Rust package; distinguish documented ML-KEM support from executed validation. |

## S1-a.4 source-verification policy

Every scanner results table records the verification tier actually achieved, with evidence; pending is not an achieved tier. Dependencies fetched during builds follow the same policy and are pinned to exact releases or commits. Resolve upstream ranges, latest refs and unpinned base images once using upstream's own selection logic, record command/output/date, then pin and verify the result. Stop if verification fails, resolution has more than one defensible result, a pin would change the upstream crypto stack, or access beyond approved source/package downloads is required.

- Tier 1: publisher GPG or sigstore signature verified; record signer identity, verification command/result and artifact SHA-256.
- Tier 2: computed checksum matches a publisher-published checksum. Official PyPI or crates.io index hashes qualify when that index actually publishes the digest; record exact index URL, artifact URL and both values.
- Tier 3: publisher signature/checksum unavailable. Pin the release tag's exact commit; obtain both an official git clone checked out at that commit and the official GitHub tag/release tarball. Compare tarball contents file by file against git archive of that commit, including entry types, executable bits and symlink targets. Record tarball and git-archive SHA-256s and comparison result. Integrity is pinned, but authenticity rests only on the upstream GitHub account: trust on first use.

sslscan 2.2.3 is approved for Tier 3 via rbsec/sslscan. Its Windows ZIP is excluded from the Linux build. Apply these tiers equally to SSLyze, testssl.sh and pqaudit; a tier is never inferred merely from an official-looking URL.

| Version | Change before first scoring |
|---|---|
| S1-a.4 / verification | Adopt three source-verification tiers, including exact-commit two-path source comparison and explicit GitHub trust-on-first-use limitation; pin build dependencies and stop on moving refs. |
| S1-a.4 / scope | S1 evaluates third-party scanners only; remove the prior deferred-onboarding commitment. |

## S1-a.5 dependency-resolution amendment

SSLyze uses the newest Python minor explicitly listed by its 6.1.0 release, a digest-pinned base, and the unchanged pip resolution at the pin date. Freeze all selected distributions with PyPI hashes; use official selected wheels and build from source only when pip selects source. Check SSLyze/nassl attestation availability and verify any published attestations. Preserve nassl’s bundled TLS libraries.

| Version | Change before first scoring |
|---|---|
| S1-a.5 / resolution | Resolve upstream moving requirements once, record and verify exact pins; replace the previous moving-ref approval checkpoint with the explicit failure/ambiguity/stack/network stop conditions. |
| S1-a.5 / SSLyze | Pin the latest explicitly supported Python minor and default pip dependency/artifact selection; require hash-locked installation and runtime nassl evidence. |

## S1-a.6 adapter vocabulary and calibration record

Adapters consume only one scanner's raw output. They cannot read endpoint identities, truth, manifests or verifier evidence. Output schema S1-adapter.1 represents every question as value, status (claimed/abstained), and evidence; unknown always means abstained. The classical-acceptance field is retained but unscored. When a scanner claims hybrid=no, both conditional behavior fields become not_applicable by the preregistered applicability rule. A claimed inventory omitting 4588 remains no even if the scanner's older TLS stack explains that omission; the adapter does not add an unsupported-test disclaimer the scanner did not report. Explicit inability to test overrides inventory-based inference.

No default text output from sslscan, SSLyze or testssl.sh supplies the P3 behavioral answer: absent behavior remains abstained for hybrid-positive output. pqaudit's explicit HybridKeyExchangeHrrRequired finding maps to retries_to_hybrid; missing HRR findings are not denial, and its classical-only TLS 1.2 downgrade probe does not establish classical acceptance from a hybrid-capable TLS 1.3 client. A negotiated classical group alone never means hybrid=no; pqaudit's explicit ClassicalKeyExchangeOnly finding does. A successful 4588 negotiation is a positive witness, while named-group inventories use the silence rule.

Operational errors are recorded separately from capability claims. Independent successful subprobes may remain usable: pqaudit's accepted TLS 1.2 probe is retained even if its certificate-validated PQ handshake fails. Missing/failed PQ results remain abstentions, never negative hybrid claims. SSLyze policy noncompliance does not discard its completed capability inventory. Unexpected/malformed formats and ambiguous multi-target JSON abstain.

[X] Run_id=S1-b-CAL-01: default invocations and output are committed under scanners/<tool>@<version>/calibration/. No Batch-1 endpoint was scanned. See docs/scanners_S1b.md for commands, tiers, actual runtime stacks and operational failures. CAL-01 has no ground-truth labels and these adapter outputs are not scored results.

| Version | Change before first scoring |
|---|---|
| S1-a.6 / adapters | Specify claimed/abstained output, conditional applicability, partial operational failure handling, and the limits of pqaudit's HRR/TLS 1.2 reports without changing scored questions or silence rules. |
| S1-a.6 / calibration | Record CAL-only outputs; preserve pqaudit certificate failure and SSLyze policy exit rather than altering defaults. |

| Version | Change before first scoring |
|---|---|
| S1-a.7 / freeze | Record the exact S1-b adapter-freeze commit; no parser, calibration output or scoring rule changes. |

## S1-b2.1 amendments — after freeze v1, before any scoring

These amendments supersede conflicting v1 rules. Freeze v1 (68f47e0a14a3e84cdb0a43059bb10765a168cda5) predates them and must not be used for scoring. Freeze v2 is established by the S1-b: adapter freeze v2 commit; its exact hash is recorded in the next documentation-only commit. No Batch-1 scanner scoring has occurred.

Execution: a fixed 125-second wall-clock budget applies to every scanner invocation (including container creation/start). [X] S1-b-CAL-01 invocation.json timestamps give sslscan 0.641742 s, SSLyze 1.145692 s, testssl.sh 41.648081 s, pqaudit 0.669058 s. Rule: ceil(3 × longest observed duration) = 125 seconds, uniformly across tools. No automatic retries (zero), on timeout, failed execution or interruption; preserve the attempt and require a separately documented decision for a later run. Keep stdout/stderr as they arrive, with terminal status harness_timeout or harness_interrupted; neither status may supply scanner answers, even from partial output. Stop/remove the named container and confirm absence on every exit path, rather than merely terminating the Docker CLI. Cleanup failures are harness_error and halt further execution.

Targets: the calibration runner accepts exactly cal01.lab.test:443, validated before Docker or output-directory creation. S1-c's future scoring runner must accept only kx01.lab.test:443, kx02.lab.test:443, pv01.lab.test:443, rt01.lab.test:443, rt03f.lab.test:443 and rt03c.lab.test:443; no aliases, IP overrides, alternate ports, URLs or additional targets. This does not authorize S1-c or any Batch-1 scanner traffic.

Adapter validation: every tool has labelled real/documentation/synthetic fixtures for explicit hybrid detected, explicit negative, relevant field absent, tool capability unsupported, and timeout/failed execution. Fixtures absent from real CAL output are explicitly synthetic. Entire failed executions, including environment failures, produce abstentions for all questions; their partial subprobe observations remain raw evidence only. A completed scan with a policy-only nonzero exit (SSLyze Mozilla compliance) is distinguished from an execution failure by its completion marker and recorded diagnosis.

Dual interpretation: report every scored question under strict and lenient policies. Explicit positive/negative statements are identical in both. A group or protocol omitted from an actually presented inventory is an omission claim: strict = no, lenient = abstain. A field not reported at all is absent: both abstain. Explicit tool inability overrides inventory omissions and abstains in both. An explicit 'None'/'not offered' denial remains negative in both. Conditional not_applicable behavior is derived separately for each policy; an omission-based hybrid=no under strict cannot become not_applicable under lenient. Missing HRR findings are absent, not an inventory. Keep evidence kind (explicit, inventory_omission, absent, unsupported, execution_failure, conditional) per question, report both result sets, and flag every conclusion or aggregate comparison that differs. Unknown truth remains excluded under both policies.

Attribution: each scored disagreement must record scanner, adapter, environment or interpretation, plus evidence paths and reasoning. If evidence cannot establish responsibility, use unattributed; do not default to scanner. Attribution does not silently alter scores. Policy-dependent conclusions are flagged as interpretation-sensitive. pqaudit's v1 certificate-validation failure is an environment issue, never a scanner answer.

Case selection: choose new cases only from docs/taxonomy_and_labels.md and design-v2 F1–F3, using the stated factors and minimal pairs. Never search for or select cases because a particular scanner fails them; record the taxonomy/family rationale before observing new results.

Trust environment: install the same lab CA into the system trust store of all four scanner images, without tool-specific trust flags or changes to crypto stacks. Rationale: users scanning their own servers trust their own CA. CAL-01 must present an ordinary CA-signed leaf (CA:FALSE, serverAuth, CAL-01 SAN), preserving its original self-signed v1 certificate as evidence. Do not change Batch-1 certificates. A tool that ignores the system trust store is recorded as an environment limitation, not silently patched. If pqaudit still fails for a non-trust reason, stop and report the exact error.

| Version | Change after freeze v1 and before any scoring |
|---|---|
| S1-b2.1 / execution | Fix uniform 125-second timeout, zero retries, partial-output retention, verified container cleanup and exact target allowlists. |
| S1-b2.1 / adapters | Require fixture-backed five-state tests and prohibit answers from failed/timed-out runs. |
| S1-b2.1 / silence | Dual strict/lenient scoring distinguishes inventory omission, explicit denial and absent fields; flag differing conclusions. |
| S1-b2.1 / attribution | Require evidence-backed disagreement attribution, with unattributed when unresolved. |
| S1-b2.1 / selection | Restrict new cases to the existing taxonomy/design-v2 families, independent of tool failures. |
| S1-b2.1 / trust | Add the lab CA uniformly to system trust stores, classify v1 pqaudit failure as environment, and retain original evidence. |

## S1-b2.2 freeze v2

[X] Freeze v1 68f47e0a14a3e84cdb0a43059bb10765a168cda5 is superseded before any Batch-1 scoring. The v2 tree includes the post-v1 amendments, uniform system trust overlays, CAL-only recalibration, 125-second execution budget and verified cleanup, dual interpretations and fixture-backed state tests. `make test` passes 115 tests. V2 implementation/evidence step: 8571fb5; run_id=S1-b2-CAL-01. Freeze-v2 exact commit: [X] **52373a26daadc63a688fb7c3eeb041b537d87c91**, created with `git commit -m "S1-b: adapter freeze v2"`. No Batch-1 scanner execution is authorized here.

| Version | Change after freeze v1 and before any scoring |
|---|---|
| S1-b2.2 / freeze | Supersede v1 and freeze the amended, recalibrated and tested v2 tree; no S1-c execution. |

| Version | Change after freeze v1 and before any scoring |
|---|---|
| S1-b2.3 / hash | Record exact freeze-v2 commit; documentation-only follow-up, no adapter or scoring-rule changes. |

## S1-b3.1 — after freeze v2, before any Batch-1 scoring

These amendments are made after adapter freeze v2 52373a26daadc63a688fb7c3eeb041b537d87c91 and before any Batch-1 scanner run/scoring. They supersede earlier rerun requirements and historical statements that S1-c is unapproved. Adapters remain byte-identical to freeze v2.

[V] pqaudit 0.2.0 has no documented/implemented custom-CA option in its pinned package (source, short documentation quotes and line references in docs/pqaudit_trust_S1b3.md). Under this lab-only private-CA environment it is **not evaluable in a lab-only setting**, because its bundled webpki roots exclude the system CA store. Keep its default invocation in all tables as environment-blocked abstention. No secondary configuration or freeze v2.1 is introduced. Never disable certificate verification. To fulfill the three-repetition execution requirement consistently, still archive three default attempts per endpoint; their failures are environment observations, not TLS capability negatives.

After any adapter or rule change, re-score all archived raw outputs of all tools deterministically, without new scans. Re-run scanners only when the environment changes; a new scanner version is a separate result and never replaces the original. The current three-repetition Batch-1 runs are first measurements, not reruns. Apply the unchanged v2 normalization to archived v1/v2 calibration outputs under this current preregistration in a separate rescore directory, retaining all prior parsed files. Calibration remains unscored.

Each scanner runs three sequential default invocations per Batch-1 endpoint, with the 125-second budget, zero retries, explicit pqclab-net and verified cleanup. Repetitions are independent recorded attempts, not retries. For each question and interpretation, compare normalized (value,status) across repetitions. If they differ, mark unstable, retain all answers and per-repetition correct/wrong/abstained results, and report the unstable row separately; never use a majority vote. Evidence text/timestamps alone do not create instability. Stable abstention remains abstained. Unknown ground truth is excluded explicitly. Over-attestation means hybrid yes against no; under-attestation means no against yes; report repetition-level counts separately for unstable cases.

S1-c authorizes only the six already allowlisted Batch-1 hosts. No construction/ground-truth input goes to scanners or adapters. Scoring compares frozen normalized answers afterward. Every wrong answer records attribution and evidence: inventory-omission-dependent wrong answers (and their derived conditional behavior) are interpretation; explicit mismatches remain unattributed unless reviewed evidence establishes scanner, adapter or environment responsibility. No assumed scanner blame. Environment-blocked abstentions are separately marked environment. If an adapter appears wrong after results, preserve the finding and stop without changing it; any later approved fix requires a new versioned freeze and re-scoring every archived output.

S1 evaluates third-party scanners; any securagen.ai tool would be evaluated under the same frozen rules. Neutral scope wording replaces named-tool references in AGENTS.md, README.md, docs/design_v2_families_and_evidence.md and tools/identify.py's docstring; identify logic is unchanged.

| Version | Change after freeze v2 and before any Batch-1 scoring |
|---|---|
| S1-b3.1 / trust | Record pqaudit's unavailable custom-CA option and retain default environment-blocked abstention; no secondary configuration. |
| S1-b3.1 / rescoring | Re-score all archived outputs after rule/adapter changes; new scans only for environment changes, new tool versions remain separate results. |
| S1-b3.1 / repetitions | Three attempts per tool/endpoint; unstable answers reported separately with all repetition scores, no majority resolution. |
| S1-b3.1 / neutrality | Third-party S1 scope and identical frozen rules for any securagen.ai tool. |
| S1-b3.1 / execution | Authorize allowlisted S1-c first measurements and retain the stop-on-suspected-adapter-error rule. |

## S1-c.2 — correction AFTER reviewing S1-c results

This amendment was identified **AFTER reviewing S1-c results**, applies to every tool and both policies, and supersedes the earlier retry scoring and attribution rules. It is not a prospective prediction. No new scans, adapter changes, ground-truth changes or replacement of original scores are authorized.

[X] Review of `runs/s1c/scores.json` (run_id=s1c) found no direct retry/HRR answers. Scoring conditional hybrid=no → not_applicable and missing hybrid=yes → unknown as retry answers duplicated the hybrid assessment: extra SSLyze penalties and unearned sslscan/testssl.sh credit.

Score retry_behaviour only when the scanner's own output supplies direct retry/HRR evidence: the frozen adapter returns an explicit, claimed, non-unknown retry value with nonempty evidence. Otherwise preserve its normalized value and evidence unchanged, annotate the scorer's assessment as `derived`, and exclude it from correct, wrong and abstained counts. This also covers absent, unsupported and failed-execution retry answers: they supply no direct evidence. Derived counts are reported separately, never interpreted as a scanner claim. Direct answers still use the ordinary truth comparison and repetition-instability rules. Calibration remains unscored but receives the same evidence-eligibility annotations.

Attribution has two independent fields: `cause` = scanner / adapter / environment / unattributed, and `scored_by` = explicit claim / strict omission policy / lenient policy. Omission-based disagreement is not itself a causal explanation. For unsupported responsibility use unattributed. For non-scored derived/absent assessments, scored_by is null rather than implying a claim; lenient omissions record lenient policy. Keep evidence paths and rationale for each disagreement.

[X] SSLyze 6.1.0's ML-KEM inventory omissions have cause=scanner and scored_by=strict omission policy: its nassl 5.4.0 current backend is bundled OpenSSL 1.1.1w, without ML-KEM support. Version evidence: `scanners/sslyze@6.1.0/build/bundled-openssl-by-extension.txt` and `build/runtime.txt` (archived S1-b build inspection); omission evidence: all S1-c SSLyze stdout inventories. Lenient omissions abstain; their cause is still scanner and scored_by=lenient policy. This causal finding is specific to the pinned stack, not a general claim about SSLyze releases.

Re-score all 72 archived S1-c attempts and all eight archived calibration outputs with byte-identical freeze-v2 adapters. Keep scores.json and prior calibration normalization untouched; write scores_v2.json and calibration_rescore_v2. Preserve the original evidence archive and publish no artefacts.

| Version | Change identified AFTER reviewing S1-c results |
|---|---|
| S1-c.2 / retry | Exclude derived retry assessments from scoring for all tools, removing duplicate hybrid penalties/credit. |
| S1-c.2 / attribution | Separate causal responsibility from the strict/lenient scoring policy; document SSLyze's pinned-stack limitation. |
| S1-c.2 / preservation | Offline re-score every archived attempt and calibration; preserve v1 scores, adapters and archive. |
