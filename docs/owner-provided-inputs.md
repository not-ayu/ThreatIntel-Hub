# Owner-provided project inputs and evidence

**Last reviewed:** 15 December 2026

This note records the project resources, decisions, design direction, and manual
evidence supplied by the project owner. It does not contain credentials or
attribute application code to the owner. Owner-provided screenshots and manual
checks are recorded as reported evidence; they are not a substitute for the
automated tests listed in the project checklist.

## Phase status

The execution checklist marks all tasks in Phases 0–4 complete and Phase 5
mostly complete:

| Phase | Checklist items checked | Open items in phase |
| --- | ---: | ---: |
| 0 — Scope freeze | 23 | 0 |
| 1 — Core backend and data foundation | 30 | 0 |
| 2 — Threat intelligence integrations | 23 | 0 |
| 3 — Scoring, history, ATT&CK | 25 | 0 |
| 4 — Frontend and integration | 22 | 0 |
| 5 — Testing and stabilisation | 16 | 4 |

Phase 5 evidence recorded in the checklist includes 49 passing automated
tests, a clean `npm audit`, and the fifteen-step end-to-end browser run,
executed on 6 December 2026 in DEMO mode with all fifteen steps recorded as
passed (checklist §10). The four open Phase 5 items are the fresh-clone test,
a timed demo rehearsal, screenshots captured from the running app, and bug
triage. Gate G5 is therefore not yet marked as passed, and the final run of the
fifteen-step test on the submission build remains a Phase 7 item. Phase 6
(documentation and package) and Phase 7 (submission) are not complete.

The checklist describes Gate G4 as the browser workflow from login through
delete. Its Phase 4 items, and the browser run above, cover that workflow, but
the gate itself is not separately marked as passed. See
[`planning/ThreatIntel-Hub-Submission-Checklist.md`](planning/ThreatIntel-Hub-Submission-Checklist.md)
for the live status and evidence.

## Public deployment (owner-reported)

- The owner deployed the app to Render from the repository's Blueprint, backed
  by Neon, at <https://threatintel-hub.onrender.com>. See the
  [deployment guide](deployment.md) for the configuration.
- The owner set `DEMO_MODE=false` in Render and the service runs the `INITIAL`
  provider profile (VirusTotal + OTX). Owner screenshots from 15 December 2026
  show the LIVE MODE badge and a LIVE `example.com` result (score 34, LOW RISK,
  MEDIUM confidence 83%, both providers returned data).
- This is reported evidence from the owner. The checklist has not yet been
  updated with a dated deployment record, so deployment is not counted among
  the checklist items above.

## Accounts and environment supplied by the owner

- Created or obtained access to the Neon project and selected the development
  branch for local testing. The owner supplied migration and SQL Editor
  screenshots and ran database verification queries.
- Created VirusTotal and AlienVault OTX accounts, obtained API keys, and
  configured the corresponding variables in the ignored local `.env` file.
- Supplied a successful LIVE fallback result using VirusTotal and AbuseIPDB for
  `185.220.101.1`; the checklist records the observed status and assessment.
- Created and manages the GitHub repository and invited three teammates as
  collaborators.
- Configured the local workspace passphrase and session signing secret in the
  local environment. Their values are intentionally excluded from this file
  and from Git.

## Manual database checks supplied by the owner

- Confirmed the initial Prisma migration in Neon and shared the migration
  history result.
- Queried `provider_usage` after LIVE lookups and shared the VT and OTX usage
  counts.
- Re-ran the ATT&CK seed and confirmed that `attack_techniques` contained 38
  rows.
- Inserted a temporary provider-cache sentinel, deleted a DEMO investigation,
  confirmed the sentinel remained (`1` row), and then removed the sentinel
  (`0` rows).

## Manual application checks and screenshots supplied by the owner

- Shared a LIVE `example.com` result from VirusTotal and OTX. The checklist
  records the displayed assessment and the OTX-attributed techniques.
- Shared a LIVE `185.220.101.1` result from VirusTotal and AbuseIPDB after the
  fallback path was selected.
- Confirmed the passphrase login flow, readable invalid-indicator feedback,
  investigation submission, history open/delete flow, keyboard focus, and
  responsive layouts at 360, 768, and 1366 pixels. The detailed checklist is
  the source of truth for the recorded dates and outcomes.
- Shared browser screenshots and recordings used to guide the result card,
  dashboard, login screen, dark orange theme, glass treatment, and pill-shaped
  navigation. These are design references; they do not change the approved
  V0.1 application scope by themselves.

## Decisions and scope approved by the owner

- Approved the five planning decisions recorded in the checklist: deadline-
  driven schedule buffer, deferred cancellation for synchronous V0.1, the
  single-principal signed-cookie model and safeguards, provisional 0.60/0.40
  weights, and VirusTotal + OTX as initial providers with the documented
  AbuseIPDB fallback.
- Approved implementation within the V0.1 scope and later supplied detailed
  design feedback for the frontend.
- Confirmed that provider credentials and database connection values must stay
  in local environment configuration and must not be committed.

## Secret-handling note

This document intentionally contains no API key values, database connection
string, workspace passphrase, or signing secret. Keep those values in the
ignored local `.env` file or an appropriate secret manager; never copy them into
this document, the README, screenshots, or Git history.
