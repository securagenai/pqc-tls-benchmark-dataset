# pqaudit 0.4.0

[X] Run `release-1.2-builds`, offline no-cache Docker build, `pqaudit --version` and `cargo tree --locked --offline`. The release crate is unmodified. Its [pin](source.json), [Cargo lock](Cargo.lock) and [205 dependency checksums](dependencies.json) identify the build inputs. The binary reports pqaudit 0.4.0. The build uses rustls 0.23.46, aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0.

[X] The trust layer appends the public lab CA to the stock system bundle. The default configuration retains the application's own trust handling. The separately measured lab-CA configuration supplies the lab CA with `--ca-file`. [Build procedure](../../december-builds.md) and [system trust digests](trust-files.json).
