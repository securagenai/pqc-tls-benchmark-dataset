# Third-party build modifications

[V] Upstream sslscan 2.2.3: https://github.com/rbsec/sslscan/tree/2.2.3, local pinned source and full LICENSE read 2026-11-09. The upstream licence text is copied verbatim as LICENSE-GPL-3.0; SHA-256 8c75a9231db8906865e29706ed63aad18fd918c92c15dbefbb13c25fe42850b4.

[X] securagen.ai modified these build inputs on 2026-11-07 to pin the base image and dependency versions and record build provenance. These are modifications of GPL-3.0 software and are distributed under GPL-3.0, not the project’s proposed Apache-2.0 code licence. Original upstream copyright and warranty notices remain in the source/patch context and the accompanying licence. The generated snapshot does not claim the upstream scanner was authored by this project.

[X] upstream.patch changes the Makefile OpenSSL ref selection and Dockerfile pins/assertions; it leaves the selected static-build options unchanged. Patch SHA-256: 4902aa06f2c8514975f5724fc37614b572fd6fdbb36b6392be052487741edb92.
