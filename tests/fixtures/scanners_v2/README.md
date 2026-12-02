# S1-b2 adapter-state fixtures

[X] Generated and exercised by `make test`, run_id=S1-b2-CAL-01. Every JSON case here is explicitly synthetic; real v1/v2 outputs remain under scanners/<tool>@<version>/calibration[-v2]/. No synthetic fixture is claimed to be a tool execution.

The positive, inventory and version-denial templates follow the pinned output grammar documented in docs/scanners_S1b.md. sslscan/SSLyze do not expose an explicit hybrid-negative scalar in the default grammar: their explicit-negative fixture checks a TLS 1.3 denial; a separate inventory-omission fixture checks strict hybrid=no versus lenient abstention. testssl.sh's None and pqaudit's ClassicalKeyExchangeOnly are explicit hybrid-negative claims. pqaudit's empty findings are absence, not an exhaustive groups list.

Unsupported-tool messages are hypothetical minimal examples, not claims of real CAL-01 output. Timeout/failed-execution fixtures deliberately contain positive partial output, verifying that the execution gate suppresses all answers. Both interpretations are checked for every state.
