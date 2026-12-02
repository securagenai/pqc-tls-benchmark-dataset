# Group identifiers and IANA display names

[V] The table transcribes the IANA TLS Supported Groups registry as fetched on 2026-11-12 (HTTP Date 10:32:42 GMT). [Registry page](https://www.iana.org/assignments/tls-parameters#tls-parameters-8). The fetched page SHA-256 is `34313ef674e716dcc3510004f6a1327e050bd0d1d6140767c354a62545b70e84`. This is a dated registry view, not a claim about later changes.

[X] The self-audit compared all entries in `groups.json` to that page. The machine file remains unchanged. Its `name` and `aliases` are identifiers used by implementations and historical normalization; the IANA display column is separate documentation. In particular, `(OBSOLETE)` is a registry annotation, not a suffix to pass to a TLS library or use as a replacement machine identifier. Display names follow the [public IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) as accessed on 2026-11-12.

| Decimal code | Implementation identifier (`groups.json` name) | IANA display name |
|---|---|---|
| 23 | `secp256r1` | secp256r1 |
| 24 | `secp384r1` | secp384r1 |
| 25 | `secp521r1` | secp521r1 |
| 29 | `x25519` | x25519 |
| 30 | `x448` | x448 |
| 512 | `MLKEM512` | MLKEM512 |
| 513 | `MLKEM768` | MLKEM768 |
| 514 | `MLKEM1024` | MLKEM1024 |
| 4585 | `SecP256r1MLKEM512` | SecP256r1MLKEM512 |
| 4586 | `MLKEM512X25519` | MLKEM512X25519 |
| 4587 | `SecP256r1MLKEM768` | SecP256r1MLKEM768 |
| 4588 | `X25519MLKEM768` | X25519MLKEM768 |
| 4589 | `SecP384r1MLKEM1024` | SecP384r1MLKEM1024 |
| 4590 | `curveSM2MLKEM768` | curveSM2MLKEM768 |
| 4591 | `MLKEM1024X448` | MLKEM1024X448 |
| 25497 | `X25519Kyber768Draft00` | X25519Kyber768Draft00 (OBSOLETE) |
| 25498 | `SecP256r1Kyber768Draft00` | SecP256r1Kyber768Draft00 (OBSOLETE) |

[X] Numeric codepoints are the join key. Do not strip or add annotations in archived records. Existing aliases (for example OpenSSL `prime256v1` and Go `CurveP256`) remain in the machine registry. The `recommended` flags and family definitions are separate from these display names.
