# Provider response shape observations

Captured 28 November 2026 with one LIVE lookup per provider for the public
documentation domain `example.com`. API keys were read from local environment
variables and are not included here. Full response bodies were not retained.

## VirusTotal API v3

- Request: `GET /api/v3/domains/example.com`
- HTTP status: `200`
- Top-level fields: `data`
- `data` fields: `id`, `type`, `links`, `attributes`
- Observed `data.attributes` fields included `last_analysis_stats`,
  `last_analysis_date`, `last_modification_date`, `last_analysis_results`,
  `reputation`, `categories`, `tags`, and domain registration/DNS metadata.
- Observed `last_analysis_stats`: `malicious: 0`, `suspicious: 0`,
  `harmless: 61`, `undetected: 31`, `timeout: 0`.
- `last_analysis_date` was present as a Unix timestamp (`1795879660`).

The adapter's detection ratio uses the four engine-result counters
(`malicious`, `suspicious`, `harmless`, `undetected`); `timeout` is excluded.
This sample produced no malicious or suspicious detections.

## AlienVault OTX API v1

- Request: `GET /api/v1/indicators/domain/example.com/general`
- HTTP status: `200`
- Top-level fields included `sections`, `whois`, `alexa`, `indicator`,
  `type`, `type_title`, `validation`, `base_indicator`, `pulse_info`, and
  `false_positive`.
- `pulse_info` fields: `count`, `pulses`, `references`, `related`.
- Observed `pulse_info.count`: `50`; the response contained 50 pulse entries.
- Pulse fields included `id`, `name`, `description`, `modified`, `created`,
  `tags`, `references`, `public`, `adversary`, `targeted_countries`,
  `malware_families`, and `attack_ids`.
- The sampled first pulse had an empty `attack_ids` array. Other pulse entries
  may contain asserted technique IDs; the adapter extracts only IDs matching
  the documented technique-ID format.

These observations are one-time samples, not a guarantee that provider fields
or account behavior will never change. The 12 December OTX viability gate
remains in force. No credentials or full provider payloads are stored in this
document.
