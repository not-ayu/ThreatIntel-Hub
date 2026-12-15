# ThreatIntel Hub - WhatsApp Showcase Script

**Suggested length:** 2-3 minutes

## WhatsApp caption

**ThreatIntel Hub - Final Project Showcase**

Our team built a private, explainable threat intelligence workspace that checks an indicator and explains its risk score, confidence, provider evidence, and MITRE ATT&CK context.

**Supported indicators:** IPv4, domain, HTTP(S) URL, and SHA-256 hash
**Live app:** https://threatintel-hub.onrender.com
**GitHub repository:** https://github.com/not-ayu/ThreatIntel-Hub

The live workspace is passphrase protected. Please do not submit confidential indicators.

**Team members:**
- Teammate 1
- Teammate 2
- Teammate 3
- Teammate 4

## Spoken script

**0:00-0:20 - Teammate 1: Introduction**

"Hello teacher and classmates. Our project is ThreatIntel Hub, a private threat intelligence workspace. The system accepts an IPv4 address, domain, HTTP(S) URL, or SHA-256 hash. It does not execute or scan the submitted indicator; it gathers evidence from configured security providers and presents that evidence in an understandable way."

**0:20-0:45 - Teammate 2: Problem and purpose**

"The problem is that threat intelligence results can be difficult to understand because a verdict may not show where it came from or how reliable it is. ThreatIntel Hub separates risk from confidence, lists missing evidence, shows the provider for each signal, and keeps provider results explainable."

**0:45-1:15 - Teammate 3: Demonstration**

"In the demo, we enter `185.220.101.1` or `example.com`. We first check the persistent mode badge so the audience knows whether the application is using live providers or deterministic demo data. The result shows a 0-100 risk score, a risk band, provider signals, source coverage, confidence, and the ATT&CK techniques associated by providers."

"We will explain the score by showing the value, weight, and contribution of each available signal. Missing evidence is listed instead of being silently treated as zero."

**1:15-1:45 - Teammate 4: Scoring and limitations**

"The current score uses provisional weights of 0.60 for VirusTotal and 0.40 for the secondary provider. These weights are explainable design choices, not statistically validated probabilities. Confidence is separate from risk and considers coverage, source agreement, and source quality."

"The ATT&CK information comes from provider assertions and is linked to its source and date. The system does not independently verify those mappings or infer a technique when evidence is missing."

**1:45-2:15 - Teammate 1: System and security**

"Technically, the application uses TypeScript and Fastify for the API, Prisma and PostgreSQL for storage, and a browser frontend that requires no build step. Provider responses are normalised, cached, and stored as evidence rather than raw payloads."

"The workspace is passphrase protected. Provider keys and database credentials remain on the server, and sensitive indicators are not included in the session cookie."

**2:15-2:35 - Teammate 2: Testing and close**

"The project includes automated tests, end-to-end browser verification, CI build and lint checks, and clear validation for invalid indicators. It is also important to mention known limitations: provider coverage can vary, live results depend on provider availability, and the score should not be considered a calibrated probability."

"Thank you. ThreatIntel Hub is not an oracle or an automated verdict; it is an analyst aid that makes evidence, confidence, and limitations visible."

## 30-second WhatsApp voice-note version

"We made ThreatIntel Hub, a private threat intelligence workspace for analysing an IPv4 address, domain, HTTP(S) URL, or SHA-256 hash. The application separates risk and confidence, explains every score contribution, lists missing evidence, and shows provider-asserted MITRE ATT&CK context. It uses TypeScript, Fastify, Prisma, PostgreSQL, and VirusTotal or OTX provider adapters. The score weights are provisional and provider mappings are not independently verified. In our demo, we will show indicator validation, a result, evidence coverage, history, and the live or demo mode. Our live link is https://threatintel-hub.onrender.com."

## Recording checklist

- Replace the four placeholders with the teammate names.
- Record only in the application's visible LIVE or DEMO mode.
- In DEMO mode, describe every result as synthetic.
- Do not submit confidential indicators to the live app.
- One teammate introduces the project, one explains the problem and features, one demonstrates it, and one explains limitations and closes.
