# Reproduction levels

[X] L1 verifies the thirteen original archive hashes and manifests and re-derives handshake labels and endpoint ground truth. L2 re-scores archived scanner outputs using authenticated frozen source and compares results with the recorded score versions, including the descriptive-only correction. The two supplementary archives are verified and replayed separately with `make replay-newer`. See [offline replay](replay.md).

[X] The authors reproduced the recorded results offline; no independent lab rebuild is claimed. The [validation summary](validation_summary.md) gives the measured outcomes and the package seal.

[P] L3 rebuilds pinned server and scanner inputs and repeats measurements inside the isolated Docker lab. It requires Docker, authorized downloads and fresh lab certificates. No third party has demonstrated L3. The offline workflow does not rebuild or scan, and no one-command L3 reproduction is claimed. See [build and environment](build_and_environment.md).

[X] Original evidence and scores remain unchanged. Replay writes separate derivations and refuses an existing output directory. Failed or contradictory records remain part of the corpus.
