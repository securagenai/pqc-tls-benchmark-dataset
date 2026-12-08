# What an external handshake shows in a two-hop service

The demonstration has two TLS connections. A client connects to the edge, which terminates TLS and opens a separate, certificate-verified TLS connection to the origin. The edge accepts only X25519MLKEM768. The origin accepts X25519 and prime256v1. [Definition] See the [edge configuration](../lab/v2/configs/demo-edge/nginx.conf) and [origin configuration](../lab/v2/configs/demo-origin/nginx.conf).

| Observation point | Connection | Observed TLS group |
|---|---|---|
| External client | Client to edge | X25519MLKEM768 (4588) |
| Internal origin capture | Edge to origin | X25519 (29) |

[X] In lab transaction `demo-route-1`, one HTTPS request through the edge returned the origin response. Captures on the two services showed the groups in the table. In `ordinary-matrix-1` and `ordinary-matrix-2`, the internal client matrix independently confirmed all nine profile outcomes on each service. The demonstration is unscored.

[Definition] An external client can identify the group negotiated on its connection to the edge. That handshake offers no observation of the TLS connection to the origin. From the external connection alone, the supported answer for the origin is **unknown**.
