# Build modifications

[X] 2026-11-18: copied the original experiment's digest/package pins to the unchanged upstream Dockerfile for sslscan 2.2.4. The Makefile OpenSSL selector is fixed to 3.5.9, as in the original build. No scanner implementation source is modified. The adjacent patch is the complete upstream build-file diff; the upstream GPL terms continue to apply.
