# v2 handshake supplement

[X] Two independent executions of the nine client profiles produced 990 handshakes each. The 198 profile labels in each execution cover the scored set, calibration services and both demonstration hops. The files are byte-identical across executions. [Labels and reference CBOMs](../../measurements/v2)

[X] The supplementary archive includes the raw captures. Before packaging, each Ethernet/IP frame was checked for TCP traffic on port 443 within the isolated study subnet. Each visible ClientHello name matched the intended endpoint, and the visible certificate chains matched the lab certificates. The compressed archive is 4,368,921 bytes. Each capture has its own SHA-256 in the decoded handshake record. The public records include both decoders, normalized client observations and completion evidence. [Archive digest and size](../../measurements/v2/evidence_archives.json)

Run `make replay-v2 SOURCE=/path/to/archives OUT=/path/to/new-directory` from the dataset. Replay authenticates the archive, decodes each capture again, compares the independent observations, runs the label verifier and derives the twelve-question ground truth and 32 CBOMs. It compares all 35 output files byte for byte with the distributed references. It uses Python's standard library offline. [X] Run `ordinary-v2-replay`.

For example, run `make selfcheck TRUTH=v2 FORMAT=cbom INPUT=measurements/v2/cbom/1.7 OUT=/path/to/new-report`. Both policies give 144 correct expressible accuracy answers across all sixteen endpoints on this reference input. The three behavioural questions are outside the CBOM representation. [X] [Acceptance tests](../../tests/test_v2_release.py)
