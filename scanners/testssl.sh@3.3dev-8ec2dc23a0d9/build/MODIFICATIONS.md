# testssl.sh 3.3dev

[X] The December offline package refresh failed. The build reused the verified openSUSE package runtime and installed the distribution files from commit `8ec2dc23a0d9d81ed125821818362422ae2972d2`. All 23 installed files matched their counterparts from the pinned upstream archive. The script and bundled executable were unmodified. [Source pin](source.json), [package versions](primary-packages-resolved.txt) and [23 matching file digests](runtime-files.json).

[X] Run `release-1.2-builds`, offline no-cache Docker build, `testssl.sh --version` and `/usr/bin/openssl version`. The script reports 3.3dev and selects its bundled OpenSSL 1.0.2-bad. The system OpenSSL is 3.5.0. The six-file trust overlay supplies the historical lab CA as the system bundle and preserves the scanner's own trust data. [Build procedure](../../december-builds.md) and [system trust digests](trust-files.json).
