<div align="center">

# ThreatIntel Hub

**A private, explainable threat intelligence workspace.**
Look up an indicator, see where each signal came from, and understand exactly why it got its score.

[![CI](https://github.com/not-ayu/ThreatIntel-Hub/actions/workflows/ci.yml/badge.svg)](https://github.com/not-ayu/ThreatIntel-Hub/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Node.js](https://img.shields.io/badge/node-24.11-339933?logo=nodedotjs&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![Fastify](https://img.shields.io/badge/Fastify-5-000000?logo=fastify&logoColor=white)
![Prisma](https://img.shields.io/badge/Prisma-7-2D3748?logo=prisma&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Neon-4169E1?logo=postgresql&logoColor=white)

[**Live app**](https://threatintel-hub.onrender.com) · [Setup](#getting-started) · [How scoring works](#how-scoring-works) · [Deployment](docs/deployment.md) · [Docs](docs/README.md)

</div>

---

## What it does

Paste one **IPv4 address, domain, HTTP(S) URL, or SHA-256 hash**. ThreatIntel Hub
asks the configured intelligence providers, normalises what they say, and shows:

- **An explainable risk score (0–100)** with a per-signal breakdown: value, weight,
  contribution, and the provider each signal came from.
- **Confidence and coverage** so a score from one weak source is never presented
  as if it were a verdict.
- **Missing evidence**, listed explicitly instead of being silently scored as zero.
- **MITRE ATT&CK context** from a curated catalogue of 38 Enterprise techniques,
  labelled as provider-asserted and not independently verified.
- **History**: every investigation is saved, searchable, reopenable, and deletable.

> It is an analyst aid, not an oracle. Provider assertions are not independently
> verified, and the provisional score is not a calibrated probability.

## Screenshots

<p align="center">
  <img src="docs/assets/result.png" alt="Result page for example.com showing a risk score of 34, medium confidence, and the per-signal score contribution" width="900">
</p>

<p align="center">
  <img src="docs/assets/attack-context.png" alt="MITRE ATT&CK context panel with provider-asserted techniques and provider coverage" width="900">
</p>

<details>
<summary>More screenshots: dashboard, dark mode, analytics</summary>

<p align="center">
  <img src="docs/assets/dashboard.png" alt="Dashboard with the investigation form and verdict summary cards" width="900">
  <img src="docs/assets/dashboard-dark.png" alt="Dashboard in dark mode" width="900">
  <img src="docs/assets/analytics.png" alt="Analytics: indicator types, provider response rate and verdict flow" width="900">
</p>

</details>

## Current status

| | |
| --- | --- |
| **Version** | V0.1 submission edition |
| **Deployment** | Live on Render, backed by a Neon PostgreSQL database |
| **Mode** | `LIVE`: real provider lookups. `DEMO` mode (synthetic fixtures, no keys) is available for local runs |
| **Providers** | VirusTotal + AlienVault OTX (`INITIAL` profile). A documented AbuseIPDB fallback profile for IPs is built in but not the active profile, see [provider notes](docs/provider-shapes.md) |
| **Access** | Single-owner workspace, passphrase protected |
| **Tests** | 49 automated tests, plus a recorded 15-step browser end-to-end run |
| **CI** | Build, tests, lint and format checks on every push and pull request |

The public site is a private workspace: you need the owner's passphrase to sign in.
To try the app yourself, [run it locally in DEMO mode](#getting-started); it needs no
provider keys. Because the live service sends submitted indicators to third-party
providers, do not submit confidential indicators.

Progress against the project plan is tracked in the
[execution checklist](docs/planning/ThreatIntel-Hub-Submission-Checklist.md).

## Supported indicators

| Type | Example | Notes |
| --- | --- | --- |
| IPv4 | `185.220.101.1` | Private, loopback, link-local and reserved ranges are rejected with a clear reason |
| Domain | `example.com` | Lower-cased, trailing dot removed |
| URL | `https://example.com/` | HTTP(S) only; credentials and fragments are stripped |
| SHA-256 | 64 hex characters | MD5 and SHA-1 are out of scope for V0.1 |

Email addresses and other types are rejected with a V0.1 scope message.

## How scoring works

```text
IOC ─▶ validate ─▶ normalise ─▶ collect (cache + usage guard) ─▶ score ─▶ explain ─▶ save
```

- Each provider returns normalised **signals**. The final score is a weighted sum
  over the signals that are actually available; **missing signals renormalise the
  weights instead of counting as zero**.
- Weights are **provisional**: VirusTotal 0.60 and a secondary provider 0.40
  (OTX, or AbuseIPDB for IPs under the fallback profile). They are explainable,
  not statistically validated.
- **Bands:** `CLEAN` (0–19), `LOW RISK` (20–39), `SUSPICIOUS` (40–59),
  `HIGH RISK` (60–79), and `CRITICAL` (80–100). No evidence at all gives
  `UNKNOWN`, never `CLEAN`.
- **Confidence** combines coverage, agreement between sources, and source quality.
  It is capped at `MEDIUM` below three sources, and results with low coverage are
  marked `PROVISIONAL`.
- Scoring is deterministic and every investigation stores its `scoring_version`.

## Architecture

```text
┌──────────────┐    HTTPS     ┌───────────────────────────────────────────────┐
│  Browser UI  │ ───────────▶ │  Fastify API (TypeScript)                     │
│ public/*.js  │ ◀─────────── │  helmet · CSRF origin check · rate limiting   │
└──────────────┘              │  signed-cookie session · problem+json errors  │
                              ├───────────────┬───────────────────────────────┤
                              │ Validation    │ Provider collection           │
                              │ IOC rules     │ VirusTotal · OTX · AbuseIPDB  │
                              ├───────────────┤ cache · daily usage guard     │
                              │ Scoring       │ 5 s per call · 12 s budget    │
                              │ + ATT&CK      │                               │
                              └───────┬───────┴───────────────────────────────┘
                                      │ Prisma
                              ┌───────▼───────────────┐
                              │ PostgreSQL (Neon)     │
                              └───────────────────────┘
```

```text
src/
├── app.ts, server.ts        HTTP server and routes
├── config/env.ts            Environment validation (fails fast at startup)
├── http/problem.ts          RFC 7807 problem+json responses
└── modules/
    ├── auth/                Passphrase login, signed session cookie, login throttling
    ├── validation/          IOC parsing, typing and normalisation
    ├── providers/           VirusTotal, OTX, AbuseIPDB adapters, mock fixtures, cache, usage guard
    ├── scoring/             Weights, bands, confidence, explanation payload
    ├── attack/              Curated ATT&CK catalogue and seed
    └── investigations/      Create, list, reopen and delete
prisma/                      Schema, migration and seed
public/                      Frontend (no build step)
tests/                       Node test runner suites
```

## Security

Built to be safe to host, not just to demo:

- Provider keys, the database URL, and the session secret live only in server
  environment variables. They never reach the browser, logs, or Git.
- Signed session cookie: `HttpOnly`, `Secure`, `SameSite=Lax`, 7-day expiry, no sensitive payload.
- Login brute-force protection returns `429` with `Retry-After`.
- Same-origin check on every state-changing request.
- Strict Content Security Policy, `nosniff`, `frame-ancestors 'none'`, and a no-referrer policy.
- Errors use `application/problem+json` with stable codes and never include stack traces.
- Provider text is rendered with `textContent`; there are no `innerHTML` sinks.
- Raw provider payloads are not stored or returned, only normalised signals.
- Deleting an investigation leaves the shared provider cache intact and writes an
  audit tombstone that contains no IOC value.
- Daily provider call caps fail closed if the usage guard is unavailable.

Found something? See [SECURITY.md](SECURITY.md).

## Getting started

**Requirements:** Node.js 24.11.x, npm 11.6.x, and a PostgreSQL 16+ database
(the project uses [Neon](https://neon.tech)). Exact versions are pinned in `package.json`.

```sh
# 1. install
npm ci

# 2. configure
cp .env.example .env     # then fill in the required values (see below)

# 3. generate the Prisma client and compile
npm run build

# 4. create tables and seed the ATT&CK catalogue
npm run prisma:deploy
npm run prisma:seed

# 5. run
npm run dev              # http://127.0.0.1:3000
```

Set `APP_ORIGIN` to the exact origin you open in the browser, because the app
checks same-origin requests. To try the synthetic demo, keep `DEMO_MODE=true` and
leave the provider keys unset.

### Configuration

| Variable | Required | Purpose |
| --- | :---: | --- |
| `DATABASE_URL` | yes | PostgreSQL connection string (TLS enabled) |
| `SESSION_PASSPHRASE` | yes | Workspace login passphrase, 16+ characters |
| `SESSION_SECRET` | yes | Cookie signing secret, 32+ characters |
| `DEMO_MODE` | no | `true` (default) uses synthetic fixtures, `false` calls real providers |
| `PROVIDER_PROFILE` | no | `INITIAL` (VirusTotal + OTX) or `OTX_FALLBACK` (VirusTotal + AbuseIPDB for IPs) |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY` | LIVE only | Provider keys |
| `*_DAILY_REQUEST_LIMIT` | no | Per-provider daily call caps (400 / 100 / 100) |
| `APP_ORIGIN`, `HOST`, `PORT`, `NODE_ENV`, `LOGIN_RATE_LIMIT_MAX` | no | Server settings, defaults in `src/config/env.ts` |

Never put keys, passphrases, or connection strings in browser code, screenshots,
issues, or Git.

### LIVE mode

Set `DEMO_MODE=false`, add the keys for your chosen profile, and restart.
LIVE mode never silently falls back to demo data: a failing provider is reported
as a failure, not replaced with fixtures.

## Scripts

| Command | What it does |
| --- | --- |
| `npm run dev` | Start the server with file watching |
| `npm run build` | Generate the Prisma client and compile TypeScript |
| `npm start` | Run the compiled server |
| `npm run check` | Type-check without emitting |
| `npm test` | Run the test suite (no live provider calls) |
| `npm run lint` / `npm run format:check` | ESLint and Prettier checks |
| `npm run prisma:deploy` / `prisma:seed` | Apply migrations and seed the ATT&CK catalogue |

## API

All routes except `/health`, `/api/config`, and the login and session routes
require a session.

| Method | Route | Description |
| --- | --- | --- |
| `GET` | `/health` | Health check |
| `GET` | `/api/config` | Current data mode (`DEMO` or `LIVE`) |
| `POST` | `/api/auth/login` | Sign in with the workspace passphrase |
| `GET` | `/api/auth/session` | Whether the current session is valid |
| `POST` | `/api/auth/logout` | Sign out |
| `POST` | `/api/investigations` | Investigate an indicator (`{ "ioc": "..." }`) |
| `GET` | `/api/investigations` | List history (`limit`, `cursor`, `q`) |
| `GET` | `/api/investigations/:id` | Reopen a saved investigation |
| `DELETE` | `/api/investigations/:id` | Delete an investigation |
| `GET` | `/api/techniques` | Curated ATT&CK catalogue |

## Deployment

The app runs as a single Render web service defined by [`render.yaml`](render.yaml),
with Neon for PostgreSQL. See the [deployment guide](docs/deployment.md) for the
Blueprint, environment variables, switching to LIVE, and rollback.

## Limitations

Stated plainly, because they matter:

- One or two intelligence sources per lookup, so confidence is capped at `MEDIUM`.
- Scoring weights are provisional and not calibrated against a labelled dataset.
- ATT&CK mappings come from provider assertions only (OTX pulses). Under the
  fallback profile there is no technique mapping yet.
- OTX can time out on IP lookups. That produces a `PARTIAL` result with the
  missing evidence shown, never a silent zero (see [provider notes](docs/provider-shapes.md)).
- Single-owner access (no multi-user accounts) and no job cancellation in the
  synchronous V0.1 flow.
- Third-party providers receive submitted indicators in LIVE mode.

## Documentation

- [Documentation index](docs/README.md)
- [Deployment guide](docs/deployment.md)
- [Provider response shapes](docs/provider-shapes.md) and [provider cache](docs/phase-2-provider-cache.md)
- [Owner-provided inputs and evidence](docs/owner-provided-inputs.md)
- [Submission plan](docs/planning/ThreatIntel-Hub-Submission-Plan-31-Dec-2026.md) and
  [execution checklist](docs/planning/ThreatIntel-Hub-Submission-Checklist.md)

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Note that V0.1 scope is frozen for the submission deadline, so bug fixes and
documentation improvements are the best fit right now.

## License

Released under the [MIT License](LICENSE).
