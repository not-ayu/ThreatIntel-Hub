# ThreatIntel Hub — Submission Edition V0.1

ThreatIntel Hub accepts one IPv4 address, domain, HTTP(S) URL, or SHA-256 hash
and presents provider evidence, an explainable risk score, confidence, history,
and ATT&CK context. It is an analyst aid; provider assertions are not
independently verified and the provisional score is not a calibrated
probability.

## Current state

- Phases 0–4 implementation tasks are marked complete in
  [`ThreatIntel-Hub-Submission-Checklist.md`](ThreatIntel-Hub-Submission-Checklist.md).
- Phase 5 testing and stabilisation is underway; later submission items remain.
- The app supports DEMO mode and LIVE VirusTotal + OTX, with the documented
  AbuseIPDB fallback profile for IPs.
- The configured Neon database migration and manual owner checks are recorded
  in [`docs/owner-provided-inputs.md`](docs/owner-provided-inputs.md).
- Local run is the primary demo path. Public deployment is optional in the
  project plan; a Render Blueprint is included for owners who choose to deploy.

## Requirements

- Node.js 24.11.x
- npm 11.6.x
- PostgreSQL 16+ (the owner currently uses Neon)

The exact supported tool versions are recorded in `package.json`.

## Local setup

1. Clone the repository and install dependencies:

   ```sh
   npm ci
   ```

2. Copy `.env.example` to `.env` and set `DATABASE_URL`,
   `SESSION_PASSPHRASE` (at least 16 characters), and `SESSION_SECRET` (at least
   32 characters). Keep `.env` out of Git. To try the synthetic demo, keep
   `DEMO_MODE=true` and leave provider keys unset.
3. Generate the Prisma client and compile:

   ```sh
   npm run build
   ```

4. Apply migrations and seed the curated ATT&CK catalog:

   ```sh
   npm run prisma:deploy
   npm run prisma:seed
   ```

5. Start the app and open `http://127.0.0.1:3000`:

   ```sh
   npm run dev
   ```

Set `APP_ORIGIN` to the exact origin you use in your browser. The app checks
same-origin requests, so use the same hostname and port consistently.

## LIVE provider mode

LIVE mode sends submitted indicators to the configured providers. Set
`DEMO_MODE=false` and the relevant API keys in the server environment, then
restart the service. The initial profile is VirusTotal + OTX. The fallback
profile uses VirusTotal + AbuseIPDB for IP indicators and VirusTotal alone for
other types. Never put provider keys in browser code, screenshots, or Git.
Avoid submitting confidential indicators to third-party providers.

## Checks

```sh
npm run check
npm run build
npm test
npm run lint
npm run format:check
```

GitHub Actions runs the build, tests, lint, and formatting checks for pushes
and pull requests. `npm audit` needs access to the npm registry.

## Public deployment

`render.yaml` and [`docs/deployment.md`](docs/deployment.md) describe an
optional Render web service. It starts in DEMO mode. Add your own Neon URL and
passphrase through Render’s private environment settings; keep provider keys
unset until you deliberately decide to enable LIVE lookups.

## Project documents

- [Submission plan](ThreatIntel-Hub-Submission-Plan-31-Dec-2026.md)
- [Execution checklist](ThreatIntel-Hub-Submission-Checklist.md)
- [Technical planning report](Md/ThreatIntel-Hub-Technical-Planning-Report.md)
- [Final planning report v1.1](Md/ThreatIntel-Hub-Final-Planning-Report-v1.1.md)
- [Project report outline](Md/ThreatIntel-Hub-Project-Report-Outline.md)
- [Presentation outline](Md/ThreatIntel-Hub-Presentation-Outline.md)
- [Demo script](Md/ThreatIntel-Hub-Demo-Script.md)
- [Owner-provided inputs and evidence](docs/owner-provided-inputs.md)
