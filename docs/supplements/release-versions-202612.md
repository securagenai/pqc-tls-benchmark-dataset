# December 2026 scanner versions

On 6 December 2026, SSLyze 7.0.0, testssl.sh 3.3dev at commit 8ec2dc23a0d9 and pqaudit 0.4.0 scanned the twelve primary lab endpoints three times per configuration. Each scanner used its default invocation. A separately specified pqaudit configuration used the lab CA. The protocol and mappings were frozen on 5 December before scored acquisition. The freeze SHA-256 is `cc67f41d16659c45095c90199b2bac3c30ed78efb9898c9f21973e29079530be`. The protocol covers seven questions, two inventory policies, three exit rules and agreement across three repetitions. Connection-specific claims use the same-connection rule. All 2,016 answers and statuses agreed across the three repetitions.

The four accuracy questions give 48 cells per configuration and acquisition. All columns use the strict policy. The final column shows correct answers under the retain-completed rule where measured (— otherwise). The other counts use the primary exit rule. Descriptive-only TLS 1.2 observations have their own column.

| Tool | Version | Configuration | Acquisition (UTC) | Correct | Wrong | Abstained | Descriptive only | Correct (retain-completed rule) |
|---|---|---|---|---:|---:|---:|---:|---:|
| pqaudit | 0.4.0 | lab-CA | 2026-12-06 | 23 | 0 | 13 | 12 | 23 |
| pqaudit | 0.4.0 | default | 2026-12-06 | 23 | 0 | 13 | 12 | 23 |
| SSLyze | 7.0.0 | default | 2026-12-06 | 48 | 0 | 0 | 0 | 48 |
| testssl.sh | 3.3dev 8ec2dc23a0d9 | default | 2026-12-06 | 0 | 0 | 48 | 0 | 48 |

testssl.sh 3.3dev exits nonzero after completed scans because it sums individual check return values. The primary rule therefore leaves those runs unscored. pqaudit 0.2.0 abstained because it could not validate the lab certificate.

The authors retain the raw packet captures for this supplement, and the archive includes their SHA-256 digests and decoded connection records.

Place `release-versions-202612.tar.gz` in a local directory, set `SOURCE` to that directory, and choose a new output directory. Run `make replay-release SOURCE="$SOURCE" OUT="$OUT"`. The replay checks every member and reproduces all seven result files byte for byte.

The primary strict and lenient answers are in `eval/scores_B1/`. The earlier supplements are in `eval/newer_versions_20261118/` and `eval/pqaudit_030/`. All three December exit rules, both policies and per-repetition evidence are in `eval/release_versions_202612/supplementary_result.json`.
