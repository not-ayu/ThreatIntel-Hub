# ThreatIntel Hub â€” Demo Script Draft

Target duration: 6â€“8 minutes. This is a draft based on plan Â§12.4; it has not been rehearsed. Use only data from the mode visibly shown by the application. If live credentials or providers are unavailable, use deterministic DEMO fixtures with the persistent synthetic-data banner. Never label fixtures as live intelligence.

## Walkthrough

1. **About page â€” 30 seconds.** Explain that the tool enriches IPv4, domains, URLs, and SHA-256 hashes. State that it reports source evidence and an explainable V0.1 score; it does not claim calibrated accuracy, attribution, scanning, or independently verified threat status.
2. **Submit `185.220.101.1` — 2 minutes.** Identify whether the application is in LIVE or DEMO mode before submitting. In LIVE mode, narrate only the providers that actually responded. In DEMO mode, identify the result as synthetic. Do not use `203.0.113.10`; the validator correctly rejects this documentation-reserved address.
3. **Explain score â€” 1.5 minutes.** Walk through the displayed score, band, signal values, weights, and contributions. Describe 0.60/0.40 as provisional design weights, not a validated probability.
4. **Coverage and confidence â€” 1 minute.** Show provider status, missing evidence, and the source-count breadth note. Explain that missing evidence is not scored as zero and confidence is separate from risk.
5. **ATT&CK â€” 45 seconds.** Show source and date for any provider-asserted technique. If no mapping is available, use the explicit empty state; do not infer a technique.
6. **History â€” 45 seconds.** Reopen the investigation and, if this is a disposable demo record, delete it. Explain the recorded result is unchanged on reopen.
7. **Validation â€” 30 seconds.** Submit `10.0.0.1` and `not-an-ioc`; show clear validation errors and explain that no provider request is made for rejected input.
8. **Close â€” 45 seconds.** State the current provider coverage, known limitations, and deferred features based on the build. Do not claim tests or features that have not been verified.

## Rehearsal record

- Draft prepared: 25 November 2026.
- Rehearsed: No.
- Actual duration: Not measured.
- Mode and build: To be recorded after an application exists.
