# ThreatIntel Hub - Submission Edition V0.1

Deadline: 31 December 2026.

## Project status

The owner authorized implementation on 25 November 2026. The local application and Neon setup are in place. VirusTotal and OTX live adapters are implemented; live lookups stay disabled until `DEMO_MODE=false` and their API keys are configured in the local `.env` file.

## Planned stack

- Node.js v24.11.1
- npm v11.6.2
- Fastify + TypeScript
- PostgreSQL + Prisma
- Local demo database: Neon development branch (selected; provisioning pending)

Keep provider keys, passphrases, and signing secrets in a password manager and server-side environment variables; never add secret values to this README or commit them.

## Kickoff references

- `ThreatIntel-Hub-Submission-Plan-31-Dec-2026.md`
- `ThreatIntel-Hub-Submission-Checklist.md`
- `ThreatIntel-Hub-Project-Report-Outline.md`
- `ThreatIntel-Hub-Presentation-Outline.md`
- `ThreatIntel-Hub-Demo-Script.md`

Original planning reports are preserved. Setup, migration, and run instructions will be completed with the implementation. Quality-phase checks remain scheduled for P5.

## Current backend foundation

The workspace has a strict TypeScript/Fastify backend, a PostgreSQL/Prisma data model and initial migration, single-principal cookie authentication, IOC normalization, provisional scoring, a synthetic DEMO collector, VirusTotal and OTX live adapters, and an analyst UI. AbuseIPDB remains gated to the documented 12 December decision point. In LIVE mode the app sends indicators to configured providers; VirusTotal states that queried indicators may be added to its community dataset, so do not submit confidential indicators.

To prepare a local run once the Neon development branch is provisioned:

1. Install packages with `npm install`.
2. Copy `.env.example` to `.env` and set `DATABASE_URL`, `SESSION_PASSPHRASE`, and `SESSION_SECRET`. To enable LIVE lookups, also set `DEMO_MODE=false`, `VIRUSTOTAL_API_KEY`, and `OTX_API_KEY`. Keep secrets and the database URL only in `.env`.
3. Generate the Prisma client and compile with `npm run build`.
4. Apply the initial database migration with `npm run prisma:deploy`.
5. Start the local server with `npm run dev` and open `http://127.0.0.1:3000`.

The V0.1 login passphrase is `SESSION_PASSPHRASE`; use a unique value at least 16 characters long. `SESSION_SECRET` must be a different random value with at least 32 characters. `DEMO_MODE=true` uses synthetic fixtures and does not contact providers. After changing `.env`, restart the server. The UI displays a LIVE data-sharing warning before an investigation can be submitted.

## Local quality checks

Run these before sharing a change:

```sh
npm run build
npm test
npm run lint
npm run format:check
```

The GitHub Actions workflow runs the same build, test, lint, and formatting checks on pushes and pull requests.
