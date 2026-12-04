[V] Tool identity: pqaudit (Rust crate, github.com/YasogaN/pqaudit). Published crate/tag identity checked 2026-11-11: https://github.com/YasogaN/pqaudit/tree/v0.2.0. This reader note identifies the evaluated tool; retained historical quotations below keep their original wording.

# Offline evidence fetch and replay

[X] The workflow uses [tools/evidence.py](../tools/evidence.py), [tools/replay.py](../tools/replay.py) and [tools/replay_historical.py](../tools/replay_historical.py). It does not invoke Docker or scanners. Use a fresh plain copy, Python 3.11 or later (tested on 3.12.3) and the dependencies checked below; Git history is not required because the authenticated source snapshots are included.

## Commands

Download location: https://zenodo.org/doi/10.5281/zenodo.24372079 (latest version; the evidence archives are identical in every version). Mirror: https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset.

For the full workflow, place the thirteen [original archives](../eval/evidence_archives.json) and both [supplementary archives](../eval/supplementary_archives.json) in the same evidence directory and keep their original names. Then run:

```sh
make check-deps
make fetch-evidence SOURCE=/path/to/evidence
make test SOURCE=/path/to/evidence
make replay
make release-check
make replay-newer SOURCE=/path/to/evidence OUT=/path/to/fresh/output
```

[X] Fetch verifies compressed hashes, rejects unsafe members and compares extracted files with manifests. Existing mismatching evidence is rejected, not overwritten. Versioned archive contents remain separate; canonical run directories select the recorded final views. Overlapping archives must not be counted as independent observations.

[X] Replay authenticates inputs, re-derives labels and question truth, restores frozen scorers, and compares regenerated scores against recorded bytes. It includes the amended descriptive-only interpretation without rewriting the original output or score files. Source snapshots are restored from their authenticated index rather than private Git history.

[X] Outputs are written in a separate replay directory under runs. For a second replay use `make replay OUT=another-replay`; existing output directories are refused. Preserve failed outputs for diagnosis.

[P] HTTP(S) fetching is implemented, but the demonstrated workflow used local files. Network retrieval requires the operator’s authorization. Running `make test` before the archives are fetched produces errors in the tests that need them. See [reproduction levels](reproduction_levels.md), [data guide](DATA_GUIDE.md), and [verification protocol](verification_protocol.md).

## Newer scanner versions

[X] Download both files in the [supplementary catalogue](../eval/supplementary_archives.json) from the Zenodo record. Put `newer-versions-20261118-v3.tar.gz` and `pqaudit-030-supplement.tar.gz` in the same `SOURCE` directory as the thirteen original archives. Run `make replay-newer SOURCE=/path/to/evidence OUT=/path/to/fresh/output`. This command verifies both archive digests and their member hashes and runs offline. Use a fresh output directory.

- The newer scanner versions replay compares 1,512 score rows, the summary, differences from the primary experiment and three scoring-rule views byte for byte. It writes the regenerated scores under the extracted archive’s `replayed` directory and a verification record at the top of `OUT`.
- The pqaudit 0.3.0 replay extracts its evidence under the separate `pqaudit` directory in `OUT`. It recomputes 1,008 rows and the summary for the default and lab-CA configurations in memory, compares the complete result byte for byte with [the shipped result](../eval/pqaudit_030/results.json), and prints a separate pass message.

The original thirteen-archive analysis uses `make replay`. See the [validation inputs](../release/validation_inputs.json).
