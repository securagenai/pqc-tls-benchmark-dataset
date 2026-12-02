# Data guide

[X] This guide describes existing field conventions, not new labeling rules. Historical files retain their schemas, field names and values. See [semantic schemas](../schemas/semantic-v1/README.md), [checksum contexts](MANIFESTS.md), and [scoring implementation](../tools/score_scanners_s2.py). Schema validity does not establish label validity.

## Start with the intended view

[X] The plain candidate has committed truth and amended score files but no extracted run evidence. `make fetch-evidence SOURCE=/path/to/local/archives` installs the catalogue's selected snapshots offline. Earlier scanner archives overlap later snapshots; they are history, not extra independent trials. Preserve `(source file, endpoint, profile or question, policy, scanner, repetition)` when joining tables. The label source index and truth `row_sources` describe selected evidence; do not pool all `labels*.jsonl`. In particular, the original contradictions in `runs/m8b-1/labels.jsonl` and its later normalization are separate versions of the same captured evidence.

[X] The example [load_dataset.py](../examples/load_dataset.py) uses only the Python standard library. It reads installed run top-level labels and scores, `eval/ground_truth*.json`, `eval/scores_B1`, and the symmetric exit-rule results into CSV tables. It does not unpack old archives, recompute answers, or choose a preferred score version. Invoke:

```sh
python3 examples/load_dataset.py --root . --out example_tables
```

[X] `loader_summary.json` lists absent run directories so an empty pre-fetch label table is not mistaken for a completed load. `source_file` is always retained. `confirmed_profiles` is exported as metadata, not a truth question. Nested dictionaries/lists use JSON cells; null is `null`, booleans are `true`/`false`, and a missing CSV column value is empty. These spellings differ from the raw JSON source only in CSV serialization. The loader's functions accept individual paths for deliberate historical-view selection.

## Representation and units

| Layer / field | Convention and interpretation |
|---|---|
| Raw client output | [X] OpenSSL text and Go JSON are different formats. A raw Go `outcome: complete` / `version: TLS 1.3` is normalized to `outcome: ok` / `negotiated_version: TLSv1.3`. Raw error text is evidence, not a label enum. |
| Normalized versions | [X] `TLSv1.2` and `TLSv1.3` are the normalized version strings; raw Go uses spaces. Both versions occur. |
| Normalized observations | [X] `client`, `pcap.ours`, and `pcap.tshark` retain separate observations. A ServerHello alone is not proof of completion. Do not infer success merely from a group code. |
| Label `observed` | [X] Four positions: outcome, version, numeric group code, HRR. `['failed', null, null, null]` means failure without a negotiated tuple. A null whole observation means unavailable; it is not a failure tuple. |
| TLS 1.2 HRR | [X] Successful TLS 1.2 labels store `false`, although TLS 1.3 HRR is not applicable. Keep that historical convention when comparing bytes; interpret it as not applicable in analyses of TLS 1.2. |
| Groups, lengths | [X] JSON group codes are decimal integers, aliases are implementation identifiers. Packet and key-share lengths are bytes. A missing/null group differs from an integer group. |
| Timing | [X] `elapsed_seconds` and duration fields use seconds, including fractional values; invocation timeout arguments can use tool-specific units. Do not compare those command arguments as if uniformly seconds. ISO timestamps carry their offset; capture timestamps are epoch-based seconds with capture precision. Durations are execution metadata, not benchmark speed rankings. |
| Repetition | [X] Handshake `rep` is zero-based (0–2); scanner `rep` is one-based (1–3). `n_handshakes` counts source records, including multiple clients, not scanner connections. |
| Truth | [X] `yes` and `no` are strings, not booleans. `unknown` means unavailable; `not_applicable` means the question's prerequisite does not hold. Neither is a negative claim. `fail` is the P1 outcome; normalized handshake failure uses `failed`. |
| Score containers | [X] `endpoint` replaces label `endpoint_id`. `rows` contain cell results; `repetitions` contain assessments of normalized `answer` objects. `runs` are invocation-level metadata, not matrix cells. Different files may supply scanner version or adapter version at file level. SSLyze 6.3.1 run entries omit a per-entry scanner: retain the containing file's tool context. Do not fill missing fields from unrelated files. |
| Pilot versus full-evaluation questions | [X] The pilot uses `tls12_supported`, `tls13_supported`, `accepts_classical_from_hybrid_capable_client`; The full evaluation distinguishes handshake success, P1 outcome, pure PQ and forced classical HRR. A column-name rename alone does not reconcile the question definitions. |
| Historical defaults | [X] Pilot repetitions can omit `status`: use `score` when reading that format. Attribution can be null, a legacy string, or an object; an absent `supporting_evidence` list is not proof that an attribution is justified. `detail` can mix text, comparison tuples and coverage counters. Keep it as diagnostics. |
| Parsing categories | [X] The frozen parser’s `listed` means accepted by that parser. The separate [stricter-view implementation](../tools/analyze_sslscan_malformed.py) distinguishes 36 malformed sslscan hellos. Do not substitute the stricter counts into the historical connection inventory. |
| Encodings and layout | [X] Machine JSON/JSONL is UTF-8; JSONL is one record per line. Raw scanner stdout/stderr can contain terminal control sequences. Paths in manifests have different bases; consult MANIFESTS rather than resolving every path from the repository root. |

[X] Full-evaluation question identifiers are `tls13_handshake_succeeds`, `tls12_handshake_succeeds`, `hybrid_supported`, `pq_pure_supported`, `browser_like_outcome`, `classical_forced_by_hrr`, and `retry_behaviour`. Their exact definitions and prerequisites are in the methodology; the semantic truth schema binds each identifier to its own value vocabulary.

## Enum catalogue

[X] The following namespaces must be kept separate. “Unused” refers to the observed historical dataset, not synthetic negative tests or future allowed records. The versioned schemas encode allowed values; occurrence does not establish a value's correctness. The catalogue distinguishes observed values from reserved values.

| Namespace | Values and meaning | Occurrence |
|---|---|---|
| Label status | `confirmed`: agreement with required clients; `confirmed_single_client`: permitted single-client case; `contradiction`: client/capture observations conflict | [X] All used; original m8b-1 contains contradictions |
| Label diagnostic states | `expectation_mismatch`, `nonconformant_offer`, `parser_disagreement`, `nondeterministic`, `insufficient_evidence`, `harness_error`: the corresponding verifier failure condition | [X] Allowed but unused in archived final label corpus |
| Normalized outcome | `ok`: successful normalized observation; `failed`: failed handshake | [X] Both used |
| Raw Go outcome | `complete`: client completed; `failed`: client failure; `error`: client setup error | [X] Complete/failed occur; error is allowed by the client but unused in this run corpus; normalize before comparisons |
| Policy | `strict`: eligible inventory omission may become a negative claim; `lenient`: missing claims abstain | [X] Both used; eligibility and exceptions remain those in the frozen rules |
| Cell status | `correct`, `wrong`: scored against truth; `abstained`: no eligible answer; `derived`: inferred answer outside direct scoring; `unlinked`: no qualifying same-connection observation; `descriptive_only`: retained descriptive statement without a completed scored handshake | [X] All used |
| Unstable cell answer | [X] An unstable cell can retain an array of per-repetition answers rather than one scalar answer. It is not a majority vote. | [X] Allowed by historical scorer, unused in observed score cells |
| Reserved cell states | `unstable`: repetitions disagree; `excluded`: not eligible for scoring | [X] Allowed but unused in observed score cells |
| Repetition score | Cell vocabulary plus `not_scored`: assessment withheld while repetition `status` explains why | [X] `not_scored` used; unused cell states remain reserved |
| Normalized answer status | `claimed`: explicit/eligible claim; `derived`: inherited inference; `abstained`: no answer | [X] All used |
| Answer kind / origin_kind | `explicit`: direct output; `inventory_omission`: eligible missing inventory entry; `conditional`: conditional statement; `derived`: inference; `absent`: no claim; `execution_failure`: execution did not yield a usable answer | [X] All used across kind/origin namespaces |
| Execution status | `completed`, `scanner_nonzero`: process-level execution classification, independent of handshake success and answer correctness; `harness_timeout` and `harness_error` describe harness failures | [X] Completed/scanner_nonzero used; the harness failure states are unused in archived final scanner attempts |
| Attribution cause | `scanner`, `environment`, `unattributed`: proposed source of disagreement | [X] All used; attribution is an interpretation under written rules |
| Attribution legacy | `environment`, `interpretation`, null | [X] Used in the pilot; do not silently equate `interpretation` with a modern cause |
| Attribution scored_by | `explicit claim`, `strict omission policy`, `lenient policy`, null | [X] All used; scoring basis is distinct from cause |
| Boolean question values | `yes`, `no`, `unknown`; some prerequisite-dependent questions also allow `not_applicable` | [X] Yes/no/not_applicable used; unknown truth is reserved, unknown scanner answers used |
| Pilot legacy unavailable value | `n.a.`: failed P1/P3 pair in the historical acceptance derivation, before capability gating | [X] Permitted only for the historical pilot acceptance truth field; unused in the observed corpus |
| P1 outcome values | `classical`, `hybrid`, `fail`, `unknown` | [X] Classical/hybrid/fail used; unknown scanner answers used |
| Retry values | `accepts_classical_share`, `retries_to_hybrid`, `not_applicable`, `unknown` | [X] First three used; unknown scanner answers used |
| Symmetric exit rule | `discard_nonzero`: discard nonzero-exit statements symmetrically; `retain_completed`: retain only completed-handshake statements symmetrically | [X] Both used; post-result sensitivities, not replacement primary policies |
| Group family | `classical`, `hybrid`, `pq_pure`, `pq_draft_obsolete` | [X] All occur in registry definitions; registry presence does not mean every group was negotiated |
| IANA recommended | `Y`, `N`, `D` | [X] Registry flags; D marks discouraged/obsolete entries, not an implementation alias |

[X] Diagnostic prose and external scanner error strings are open text, not closed enums. For the named nonzero-exit diagnoses (`PQ2` and tool-specific classifications), use the [scoring implementation](../tools/score_scanners_s2.py) and its JSON evidence; those labels describe cases, not a new universal process-exit taxonomy. The [structural schemas](../schemas/README.md) describe file containers; semantic-v1 narrows the named fields above without certifying observations or labels.
