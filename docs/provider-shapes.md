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
or account behavior will never change. The OTX viability gate was decided early
on 30 November 2026 (see below), so this note is historical context for it. No
credentials or full provider payloads are stored in this document.

## Additional LIVE normalizer checks

Captured from the application result cards on 30 November 2026. These are
normalized UI outcomes only; raw provider bodies and credentials were not
retained.

| IOC type and sample        | VirusTotal    | AlienVault OTX          | Application result                                         |
| -------------------------- | ------------- | ----------------------- | ---------------------------------------------------------- |
| IPv4 `185.220.101.1`       | Returned data | `TIMEOUT` on 3 attempts | `PARTIAL`, score 17, confidence 66% on the captured result |
| URL `https://example.com/` | Returned data | Returned data           | `COMPLETE`, score 26, confidence 86%                       |
| SHA-256 EICAR test hash    | Returned data | Returned data           | `COMPLETE`, score 92, confidence 94%                       |

The OTX IPv4 path timed out on three attempts, while the previously recorded
LIVE `example.com` domain sample and the URL and SHA-256 samples returned data
from both providers. This makes OTX unreliable for the complete four-type V0.1
workflow; no more retries are recommended for this sample. The approved G2
fallback is therefore required: AbuseIPDB for IP only, VirusTotal alone for
domain/URL/hash, and curated heuristic ATT&CK mapping. The AbuseIPDB live
adapter and stubbed contract tests are implemented. The fallback IP path was
live-verified on 2 December 2026 using `185.220.101.1`: the UI showed both
VirusTotal and AbuseIPDB as `Returned data`, with `COMPLETE`, `SUSPICIOUS 50`,
and `MEDIUM` confidence at 85%. The displayed score contribution was 10.1
points from VirusTotal (17% signal, 60% weight) and 40 points from AbuseIPDB
(100% signal, 40% weight). No ATT&CK techniques were asserted. This confirms
the provider fallback path; AbuseIPDB's score alone does not identify ATT&CK
techniques, so a defensible fallback heuristic still needs to be specified
before one can be shown.
