# Third-party notices

[X] The project's Apache-2.0 code grant and CC BY 4.0 data grant apply only to rights held by the project. They do not cover third-party program text appearing in tool outputs. That text is distributed under its applicable upstream licence, with attribution, the licence text and any applicable transformation note. Measured results are distinguished from program text. No upstream scanner or server executable is included.

[S] The distribution basis for reproduced program text is the upstream licence of the applicable tool. This applies to raw outputs, fixtures and documentation excerpts. Excerpts with terminal colour codes removed carry that transformation note. The upstream terms apply separately to any Qualys client-simulation data. The section “Fonts embedded in the accompanying paper” lists the embedded subsets and their licences.

## sslscan 2.2.3

[X] Build recipes and patches derived from [sslscan 2.2.3](https://github.com/rbsec/sslscan/tree/2.2.3) remain under GPL-3.0-or-later. Upstream authors include Ian Ventura-Whiting, Michael Boman, Jacob Appelbaum, the sslscan project and Julian Kornberger. Copyright (c) 2007–2010, The Tor Project, Inc., for credited Tor setup code. The source identifies an [OpenSSL linking exception](LICENSES/sslscan-OpenSSL-exception.txt) and Tor-derived setup code. Applicable original notices remain relevant. Build pinning modifications are dated 7 November 2026. See the accompanying [licence](scanners/sslscan@2.2.3/build/LICENSE-GPL-3.0) and [modification notice](scanners/sslscan@2.2.3/build/MODIFICATIONS.md).

[X] These terms cover every copy of the associated upstream Dockerfile and Makefile diffs, including the combined `upstream.patch` and separately retained Dockerfile and Makefile patches, wherever packaged. Project-authored trust configuration does not replace the upstream terms for derived material.

## testssl.sh 3.2.5

[X] [testssl.sh 3.2.5](https://github.com/testssl/testssl.sh/tree/v3.2.5), by the testssl.sh authors and contributors, is GPL-2.0-only software. Modified upstream build recipes and every copy of their diffs remain under GPL version 2, including both the combined `upstream.patch` and the separately retained Dockerfile patch. See the accompanying [licence](scanners/testssl.sh@3.2.5/build/LICENSE-GPL-2.0) and [modification notice](scanners/testssl.sh@3.2.5/build/MODIFICATIONS.md).

[X] Reproduced client-simulation data is attributed to Qualys SSL Labs under [CC BY 3.0 US](LICENSES/CC-BY-3.0-US.txt) and its [Terms of Use v2.2](https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf). These terms are separate from the benchmark data grant; attribution does not imply endorsement.

## SSLyze and nassl

[X] Outputs were obtained from SSLyze 6.1.0 and 6.3.1 with nassl 5.4.0, the SSLyze and nassl projects, distributed upstream under AGPLv3. Sources: [SSLyze](https://github.com/nabla-c0d3/sslyze) and [nassl](https://github.com/nabla-c0d3/nassl). No upstream program or library executable is included. Third-party expression in outputs retains its applicable rights; measurements do not imply endorsement. The licence's treatment of program output depends on its content, not simply on which executable produced it.

## pqaudit

[X] pqaudit (Rust crate, github.com/YasogaN/pqaudit) version 0.2.0 is [Apache-2.0 software](https://github.com/YasogaN/pqaudit). Copied source excerpts retain upstream rights and attribution. Build wrappers and measured results are distinguished from the upstream program. No crate or dependency binary is included.

## OpenSSL, servers and protocol decoders

[X] OpenSSL 3.x and 4.x are [Apache-2.0 software](https://www.openssl.org/source/license.html). Older OpenSSL 1.x components identified in scanner dependency records have separate OpenSSL/SSLeay terms; Apache-2.0 is not a blanket licence for all TLS libraries. Measurements also used nginx (BSD-2-Clause), Go (BSD-3-Clause) and tshark/Wireshark (GPL-2.0-or-later), by Gerald Combs and contributors, at the versions in the build metadata. Reproduced OpenSSL and tshark diagnostics retain the licence of their respective source. Their licences apply to their software, which is not redistributed as executables here. Captures and extracted protocol fields are measured lab evidence; authored diagnostics retain applicable third-party rights.

## Dependencies and excerpts

[X] Dependency name, version and licence metadata documents the environment. It does not distribute those dependencies or replace their licence texts. Rust and Python dependency declarations are retained in the dependency inventory. Base-image references do not redistribute image layers.

[X] The licence files below accompany the reproduced text and attributed material. References to build-only packages describe the environment. Their source distributions, wheels, executables and image layers are outside the package.

## Supplementary scanner builds

[X] pqaudit 0.3.0 (Apache-2.0, tag v0.3.0, [pinned commit](https://github.com/YasogaN/pqaudit/commit/ea660e0a4d5d31e33a63db1b62c8fe582a982350)) retains the upstream Apache-2.0 licence. This build was measured in default invocation and separately with the lab CA supplied through `--ca-file`.

[X] sslscan 2.2.4 at ff6763d retains GPL-3.0-or-later terms, including its upstream linking exception. Its pinned build recipes and patches retain upstream notices: [source](https://github.com/rbsec/sslscan/tree/ff6763d411e02fbf44a307a0f1492f2f0052807e), [licence](scanners/sslscan@2.2.4/build/LICENSE-GPL-3.0). testssl.sh 3.3dev at 3edc351 retains GPL-2.0-only terms: [source](https://github.com/testssl/testssl.sh/tree/3edc35192d98694bbb65eab1a9df00ef44361dbf), [licence](scanners/testssl.sh@3.3dev-3edc35192d98/build/LICENSE-GPL-2.0). These are separate pinned builds; no executable is distributed.

[X] SSLyze dev at 5401672 and nassl 7.0.0 are AGPL-3.0 software of the SSLyze and nassl projects. Sources: [SSLyze](https://github.com/nabla-c0d3/sslyze/tree/54016721bd60bb3f0556cc6bec4f655d1edbe659), [nassl](https://github.com/nabla-c0d3/nassl/tree/7.0.0). dnspython 2.9.2 is ISC-licensed: [source](https://github.com/rthalley/dnspython), [licence](https://github.com/rthalley/dnspython/blob/v2.9.2/LICENSE). The retained source/wheel metadata identifies these licences; hashes are in [requirements.lock](scanners/sslyze@dev-54016721bd60/build/requirements.lock). These dependencies describe the measurement environment; their binaries are not shipped. The same upstream-text terms apply to retained output from these builds.


## Licence texts

- Project code, pqaudit and applicable OpenSSL 3.x and 4.x diagnostics: [Apache-2.0](LICENSE). The [project data licence](LICENSE-DATA) applies to the project's own data.
- sslscan and testssl.sh: the version-specific GPL texts linked above. tshark/Wireshark uses the [GPL version 2 text](scanners/testssl.sh@3.2.5/build/LICENSE-GPL-2.0) under its own or-later grant.
- SSLyze and nassl: [SSLyze AGPLv3](LICENSES/SSLyze-AGPL-3.0.txt) and [nassl AGPLv3](LICENSES/nassl-AGPL-3.0.txt).
- Qualys SSL Labs: [CC BY 3.0 US](LICENSES/CC-BY-3.0-US.txt).
- Other terms: [OpenSSL/SSLeay](LICENSES/OpenSSL-SSLeay.txt), [nginx BSD-2-Clause](LICENSES/nginx-BSD-2-Clause.txt), [Go BSD-3-Clause](LICENSES/Go-BSD-3-Clause.txt), [pycparser BSD-3-Clause](LICENSES/BSD-3-Clause.txt), [tls_parser MIT](LICENSES/tls_parser-MIT.txt) and [dnspython ISC](LICENSES/dnspython-ISC.txt).

## Patch attribution and modifications

| Shipped patch | SHA-256 | Terms and source | Attribution | Modification |
|---|---|---|---|---|
| [pqaudit@0.2.0-recipe.patch](scanners/build_modifications/pqaudit@0.2.0-recipe.patch) | `ceb0d94f55bd00174ca5e339d9fe9049efd61c00b1fa7821ce93cb8a5b8d8b9c` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for pqaudit. | Retained diff recorded 2026-11-11. Adds the pinned Rust build recipe. |
| [pqaudit@0.2.0-trust.patch](scanners/build_modifications/pqaudit@0.2.0-trust.patch) | `0443ac4d226b8a5d635a5de10a8a6f3f735df5f69b08e5b25998bb68bede7508` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for pqaudit. | Retained diff recorded 2026-11-11. Adds the lab trust overlay recipe. |
| [sslscan-Dockerfile.patch](scanners/build_modifications/sslscan-Dockerfile.patch) | `20f0bf861cf00d0a7041bd9b90aa02579286a0ee9162aa0f490f35e0187d7864` | GPL-3.0-or-later. [2.2.3 source](https://github.com/rbsec/sslscan/tree/2.2.3), [sslscan upstream licence](scanners/sslscan@2.2.3/build/LICENSE-GPL-3.0). | sslscan contributors Ian Ventura-Whiting, Michael Boman, Jacob Appelbaum, the sslscan project and Julian Kornberger. Upstream credits also identify Copyright (c) 2007–2010, The Tor Project, Inc. Upstream warranty disclaimer and OpenSSL linking exception apply as stated in the versioned source. | securagen.ai, 2026-11-07. Separate Dockerfile pinning diff. |
| [sslscan-Makefile.patch](scanners/build_modifications/sslscan-Makefile.patch) | `71a24c398cd4d70a94aed30e23dd10f17b21dacdb1d121290cdde8290651c5f5` | GPL-3.0-or-later. [2.2.3 source](https://github.com/rbsec/sslscan/tree/2.2.3), [sslscan upstream licence](scanners/sslscan@2.2.3/build/LICENSE-GPL-3.0). | sslscan contributors Ian Ventura-Whiting, Michael Boman, Jacob Appelbaum, the sslscan project and Julian Kornberger. Upstream credits also identify Copyright (c) 2007–2010, The Tor Project, Inc. Upstream warranty disclaimer and OpenSSL linking exception apply as stated in the versioned source. | securagen.ai, 2026-11-07. Separate OpenSSL selector diff. |
| [sslscan@2.2.3-trust.patch](scanners/build_modifications/sslscan@2.2.3-trust.patch) | `1ee423ab6acc78a68901e67801529b28c6a90f35c1b5740c1182cb567b040355` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for sslscan. | Retained diff recorded 2026-11-11. Adds the lab trust overlay recipe. |
| [sslyze@6.1.0-recipe.patch](scanners/build_modifications/sslyze@6.1.0-recipe.patch) | `22a02fbaf57f36c68e46c3928f3b364feef7182d32361696cfb54328c553bcea` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for SSLyze. | Retained diff recorded 2026-11-11. Adds the pinned Python build recipe. |
| [sslyze@6.1.0-trust.patch](scanners/build_modifications/sslyze@6.1.0-trust.patch) | `6ad3052f96b7910913d134cb7ee962590dd55b1ddd3669341be1ad434723d2d7` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for SSLyze. | Retained diff recorded 2026-11-11. Adds the lab trust overlay recipe. |
| [sslyze@6.3.1-recipe.patch](scanners/build_modifications/sslyze@6.3.1-recipe.patch) | `6f8678dad910fbc5e47d48d633fddc1d08bfb89e28f36d70b90a6ff2855a4b6d` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for SSLyze. | Retained diff recorded 2026-11-11. Adds the pinned Python build recipe. |
| [testssl-Dockerfile.patch](scanners/build_modifications/testssl-Dockerfile.patch) | `7d2e8ff908a70167a949b12671bdc1d878462df39faa42581cd4145264659758` | GPL-2.0-only. [3.2.5 source](https://github.com/testssl/testssl.sh/tree/v3.2.5), [testssl.sh upstream licence](scanners/testssl.sh@3.2.5/build/LICENSE-GPL-2.0). | the testssl.sh authors and contributors. Contributor and warranty notices are in the versioned upstream source. | securagen.ai, 2026-11-07. Separate Dockerfile pinning diff. |
| [testssl.sh@3.2.5-trust.patch](scanners/build_modifications/testssl.sh@3.2.5-trust.patch) | `ba1bafc15d63c3221a794941183b44fa8a5971a29ffa56afcaaac5fa4f336700` | Apache-2.0. [Project licence](LICENSE). | securagen.ai project recipe for testssl.sh. | Retained diff recorded 2026-11-11. Adds the lab trust overlay recipe. |
| [upstream.patch](scanners/sslscan@2.2.3/build/upstream.patch) | `4902aa06f2c8514975f5724fc37614b572fd6fdbb36b6392be052487741edb92` | GPL-3.0-or-later. [2.2.3 source](https://github.com/rbsec/sslscan/tree/2.2.3), [sslscan upstream licence](scanners/sslscan@2.2.3/build/LICENSE-GPL-3.0). | sslscan contributors Ian Ventura-Whiting, Michael Boman, Jacob Appelbaum, the sslscan project and Julian Kornberger. Upstream credits also identify Copyright (c) 2007–2010, The Tor Project, Inc. Upstream warranty disclaimer and OpenSSL linking exception apply as stated in the versioned source. | securagen.ai, 2026-11-07. Pins the base image, packages and OpenSSL selector. |
| [upstream.patch](scanners/sslscan@2.2.4/build/upstream.patch) | `88460225f798e8bdd7eb4d30685c9733892472648188c8f6326513db916a3c18` | GPL-3.0-or-later. [2.2.4 source](https://github.com/rbsec/sslscan/tree/2.2.4), [licence](scanners/sslscan@2.2.4/build/LICENSE-GPL-3.0). | sslscan contributors Ian Ventura-Whiting, Michael Boman, Jacob Appelbaum, the sslscan project and Julian Kornberger. Upstream credits also identify Copyright (c) 2007–2010, The Tor Project, Inc. Upstream warranty disclaimer and OpenSSL linking exception apply as stated in the versioned source. | securagen.ai, 2026-11-18. Applies the existing image and package pins and pins OpenSSL 3.5.9. |
| [upstream.patch](scanners/testssl.sh@3.2.5/build/upstream.patch) | `a12bbca04bd8bd8710e1a1305d7b4fd373f58205d8c2b099ac062846c0606631` | GPL-2.0-only. [3.2.5 source](https://github.com/testssl/testssl.sh/tree/v3.2.5), [testssl.sh upstream licence](scanners/testssl.sh@3.2.5/build/LICENSE-GPL-2.0). | the testssl.sh authors and contributors. Contributor and warranty notices are in the versioned upstream source. | securagen.ai, 2026-11-07. Pins the base image and packages and records the package list. |
| [upstream.patch](scanners/testssl.sh@3.3dev-3edc35192d98/build/upstream.patch) | `a12bbca04bd8bd8710e1a1305d7b4fd373f58205d8c2b099ac062846c0606631` | GPL-2.0-only. [pinned source](https://github.com/testssl/testssl.sh/tree/3edc35192d98694bbb65eab1a9df00ef44361dbf), [licence](scanners/testssl.sh@3.3dev-3edc35192d98/build/LICENSE-GPL-2.0). | the testssl.sh authors and contributors. Contributor and warranty notices are in the versioned upstream source. | securagen.ai, 2026-11-18. Applies the existing image and package pins. |

## Notices for downloadable evidence

Distribute each sidecar next to its named archive and provide this notice and the referenced licence texts alongside the downloads. The distributed archive bytes match the SHA-256 in each sidecar.

- [m4.tar.gz notice](archive_notices/m4.tar.gz.NOTICE.md)
- [m7.tar.gz notice](archive_notices/m7.tar.gz.NOTICE.md)
- [m8b-1.tar.gz notice](archive_notices/m8b-1.tar.gz.NOTICE.md)
- [m8b-2.tar.gz notice](archive_notices/m8b-2.tar.gz.NOTICE.md)
- [m9-currency-1.tar.gz notice](archive_notices/m9-currency-1.tar.gz.NOTICE.md)
- [m9-currency-2.tar.gz notice](archive_notices/m9-currency-2.tar.gz.NOTICE.md)
- [newer-versions-20261118-v3.tar.gz notice](archive_notices/newer-versions-20261118-v3.tar.gz.NOTICE.md)
- [s1c.tar.gz notice](archive_notices/s1c.tar.gz.NOTICE.md)
- [s1c_rescore.tar.gz notice](archive_notices/s1c_rescore.tar.gz.NOTICE.md)
- [s2b-final.tar.gz notice](archive_notices/s2b-final.tar.gz.NOTICE.md)
- [s2b-scoring-review.tar.gz notice](archive_notices/s2b-scoring-review.tar.gz.NOTICE.md)
- [s2b.tar.gz notice](archive_notices/s2b.tar.gz.NOTICE.md)
- [s3_currency_scanners.tar.gz notice](archive_notices/s3_currency_scanners.tar.gz.NOTICE.md)
- [s3_sslyze631.tar.gz notice](archive_notices/s3_sslyze631.tar.gz.NOTICE.md)

- [pqaudit 0.3.0 supplementary archive notice](archive_notices/pqaudit-030-supplement.tar.gz.NOTICE.md). The scanner output is Apache-2.0. The [build dependency inventory](eval/pqaudit_030/dependencies.json) lists every resolved package, version, digest and declared licence and identifies versions present in the 0.2.0 lock. Dependencies are recorded as metadata.

## Fonts embedded in the accompanying paper

[X] The paper embeds subsets of Latin Modern by Bogusław Jackowski and Janusz M. Nowacki (GUST Font License) and the American Mathematical Society's MSBM10 (SIL Open Font License 1.1, copyright 1997, 2009 American Mathematical Society). See the [Latin Modern distribution](https://ctan.org/pkg/lm) and the [AMSFonts distribution](https://ctan.org/pkg/amsfonts).

[December scanner supplement notice](archive_notices/release-versions-202612.tar.gz.NOTICE.md)
