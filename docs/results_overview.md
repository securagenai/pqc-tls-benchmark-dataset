# Results at a glance

The four accuracy questions give 48 cells per configuration and acquisition. The table uses the primary exit rule and strict policy. Descriptive-only TLS 1.2 observations have their own column.

| Tool | Version | Configuration | Acquisition (UTC) | Correct | Wrong | Abstained | Descriptive only |
|---|---|---|---|---:|---:|---:|---:|
| pqaudit | 0.2.0 | default | 2026-11-08 | 0 | 0 | 48 | 0 |
| sslscan | 2.2.3 | default | 2026-11-08 | 48 | 0 | 0 | 0 |
| SSLyze | 6.1.0 | default | 2026-11-08 | 35 | 9 | 4 | 0 |
| testssl.sh | 3.2.5 | default | 2026-11-08 | 44 | 0 | 4 | 0 |
| SSLyze | 6.3.1 | default | 2026-11-10 | 35 | 9 | 4 | 0 |
| pqaudit | 0.2.0 | default | 2026-11-10 | 0 | 0 | 48 | 0 |
| sslscan | 2.2.3 | default | 2026-11-10 | 48 | 0 | 0 | 0 |
| testssl.sh | 3.2.5 | default | 2026-11-10 | 44 | 0 | 4 | 0 |
| sslscan | 2.2.4 | default | 2026-11-18 | 48 | 0 | 0 | 0 |
| SSLyze | dev 5401672 | default | 2026-11-18 | 44 | 0 | 4 | 0 |
| testssl.sh | 3.3dev 3edc351 | default | 2026-11-18 | 0 | 0 | 48 | 0 |
| pqaudit | 0.3.0 | lab-CA | 2026-11-21 | 18 | 2 | 16 | 12 |
| pqaudit | 0.3.0 | default | 2026-11-21 | 18 | 2 | 16 | 12 |
| pqaudit | 0.4.0 | lab-CA | 2026-12-06 | 23 | 0 | 13 | 12 |
| pqaudit | 0.4.0 | default | 2026-12-06 | 23 | 0 | 13 | 12 |
| SSLyze | 7.0.0 | default | 2026-12-06 | 48 | 0 | 0 | 0 |
| testssl.sh | 3.3dev 8ec2dc23a0d9 | default | 2026-12-06 | 0 | 0 | 48 | 0 |

The primary strict and lenient answers are in `eval/scores_B1/`. The earlier supplements are in `eval/newer_versions_20261118/` and `eval/pqaudit_030/`. All three December exit rules, both policies and per-repetition evidence are in `eval/release_versions_202612/supplementary_result.json`.
