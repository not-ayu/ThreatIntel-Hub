# ThreatIntel Hub — Submission Checklist

**Companion to:** `ThreatIntel-Hub-Submission-Plan-31-Dec-2026.md`
**Deadline:** 31 December 2026
**Status (26 November 2026):** Implementation is in progress. Neon is configured locally, and one LIVE domain lookup has been visually verified against VirusTotal and OTX. Other IOC types, provider failure modes, cache/usage controls, and submission evidence remain to be verified.

**Five planning decisions approved on 25 November 2026:** (1) D19 uses the deadline-driven schedule buffer instead of 15% contingency; (2) D25 cancellation is deferred for synchronous V0.1; (3) D28 uses one principal and no `users` table, with a signed cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, 7-day expiry), signing secret in environment variables, login brute-force protection, and no sensitive cookie payload; (4) VT 0.60 / OTX 0.40 weights are provisional, explainable, and not statistically validated; (5) VirusTotal + OTX are initial providers, with AbuseIPDB replacing OTX only if OTX is not viable at the 12 December gate. Implementation was authorized on 25 November. A single LIVE provider smoke check was authorized and verified on 26 November; the broader P2 validation and 12 December OTX viability gate remain open.

Use this file as the working control sheet. Tick items as they are genuinely completed. Do not tick an item because it is "mostly done" — an unticked item is information, a wrongly ticked item is a false claim in the submission.

---

## 0. Rules of use

| Rule                              | Meaning                                                                                     |
| --------------------------------- | ------------------------------------------------------------------------------------------- |
| Tick only with evidence           | Every tick should be reproducible: a test name, a screenshot, a command output, a file path |
| One owner                         | One person ticks. No parallel edits to the checklist                                        |
| Gate dates are hard               | A missed gate triggers a cut from §23 of the plan, not a schedule extension                 |
| No new features after 23 Dec      | After that date, bug fixes only                                                             |
| Nothing is "live" unless verified | LIVE mode means real provider responses, confirmed by eye at least once                     |

---

## 1. Phase 0 — Scope freeze (25–28 November)

- [x] Submission plan read end to end; kickoff instruction confirms the frozen P0 baseline (25 Nov)
- [x] V0.1 scope confirmed: IPv4, domain, URL, SHA-256 required; MD5/SHA-1 only if provider support is confirmed with no schedule cost (§3; 25 Nov)
- [x] Email IOC confirmed out of scope, with the `422` message wording recorded in AC-06 (§18; 25 Nov)
- [x] Providers confirmed: VirusTotal + AlienVault OTX (approved 25 Nov; no accounts or calls implied)
- [x] Fallback provider confirmed: AbuseIPDB, triggered only if the 12 Dec gate finds OTX not viable (approved 25 Nov)
- [x] Risk weights approved: VT 0.60 / OTX 0.40, provisional and not statistically validated (25 Nov)
- [x] D19 approved: use the deadline-driven schedule buffer instead of 15% contingency (25 Nov)
- [x] D25 approved: defer cancellation in synchronous V0.1 (25 Nov)
- [x] D28 approved: single principal/no `users` table with the signed-cookie safeguards above (25 Nov)
- [x] Optional list confirmed as out: AI, graph, SSE, dashboard analytics, Markdown, multi-user (§5; 25 Nov)
- [x] Acceptance criteria (§18 of the plan) copied into the project tracker (this checklist §9; all 48 AC IDs matched, 25 Nov)
- [x] Report skeleton file created with all 18 sections as empty headings (`ThreatIntel-Hub-Project-Report-Outline.md`, 25 Nov)
- [x] PPT outline file created with 13 slide titles (`ThreatIntel-Hub-Presentation-Outline.md`, 25 Nov)
- [x] Demo script draft written (§12.4 of the plan); rehearsal remains pending (`ThreatIntel-Hub-Demo-Script.md`, 25 Nov)
- [x] Provider documentation read: [VirusTotal API v3 overview](https://docs.virustotal.com/reference/overview), [VirusTotal Getting Started](https://docs.virustotal.com/reference/getting-started), [OTX DirectConnect API](https://otx.alienvault.com/api), and the [official AlienVault OTX SDK](https://github.com/AlienVault-OTX/OTX-Python-SDK) (25 Nov; documentation review only, before the first provider call)
- [x] Provider accounts created and keys obtained for VT and OTX (owner confirmed 25 Nov; keys not recorded here)
- [x] VT and OTX key variables configured in the ignored local `.env`; no key values are recorded here. `.env` is confirmed ignored by Git (26 Nov). Password-manager backup is not confirmed.
- [x] Local environment selected and Neon connection configured for the development branch (25 Nov; migration/query evidence was later provided by the owner)
- [x] Node and package manager versions recorded in the README stub (Node.js v24.11.1, npm 11.6.2; 25 Nov)
- [x] Risk register reviewed; R1 and R3 acknowledged as the top two (§16; 25 Nov)

**Gate P0 exit:** scope frozen, acceptance criteria written, keys available, environment decided.

---

### P0 kickoff record - 25 November 2026 (initial snapshot; later status supersedes pending items below)

- **Completed:** reviewed the frozen documents; confirmed scope and exclusions; matched all 48 acceptance-criterion IDs; created the report outline, 13-slide outline, demo draft, and README stub; read provider documentation and reviewed risks R1/R3.
- **Environment:** Neon development branch selected; provisioning pending. Local PostgreSQL tools were not present. Tool versions: Node.js v24.11.1, npm 11.6.2.
- **Pending at initial snapshot:** provider key availability had not been verified. The owner later confirmed VT/OTX keys are available. Their secure storage remains for the owner to confirm. P0 exit has since advanced to implementation.
- **Boundary at initial snapshot:** no Git repository, application code, dependencies, database, account setup, or live provider request had been started. Original planning reports are preserved.
- **Hours:** actual kickoff time was not reliably tracked; no estimate has been backfilled. Track actual time prospectively.
- **Next:** confirm or obtain VT and OTX keys and provision Neon, then update the P0 gate before P1 starts on 29 November.

### Implementation progress snapshot - 25 November 2026 (historical)

- Git was initialized, dependencies installed, and `package-lock.json` generated.
- Backend and UI foundation files, Prisma schema, and initial migration are present. The Prisma client generated successfully and `npm run build` passed.
- JavaScript browser behavior, runtime routes, and database migration have not been verified. The app has not been started.
- At this 25 November snapshot, Neon development branch provisioning and secure local key storage remained pending. No live VT, OTX, or AbuseIPDB calls had yet been made; provider collection was synthetic DEMO only.
- Implementation was authorized within the approved V0.1 scope. The later 26 November LIVE smoke check is recorded below; remaining provider validation belongs to P2.

Documentation read on 25 November: [VirusTotal API v3 overview](https://docs.virustotal.com/reference/overview), [VirusTotal Getting Started](https://docs.virustotal.com/reference/getting-started), [OTX DirectConnect API](https://otx.alienvault.com/api), and the [official AlienVault OTX SDK](https://github.com/AlienVault-OTX/OTX-Python-SDK). No provider calls had been made at that snapshot.

### LIVE provider smoke check - 26 November 2026

- [x] The owner-supplied local UI screenshot shows a successful `example.com` investigation in LIVE mode with status COMPLETE.
- [x] VirusTotal and AlienVault OTX both returned data. VirusTotal detection ratio: 0%; OTX pulse pressure: 85%.
- [x] Displayed assessment: score 34, LOW RISK; confidence MEDIUM (83%); ATT&CK techniques T1071 and T1566 attributed to OTX.
- **Evidence:** screenshot supplied in the conversation on 26 November 2026. No provider API keys or raw provider payloads are included in this checklist.
- **Scope of verification:** confirms one real domain lookup through both providers. It does not verify IPv4, URL, or SHA-256 lookups, provider error paths, cache/usage controls, or the full P2 gate. Do not treat the score as a ground-truth verdict.

## 2. Phase 1 — Core backend and data foundation (29 Nov – 7 Dec)

- [x] Repository initialised with `.gitignore` excluding `.env`, `node_modules`, build output (26 Nov; `.env` confirmed ignored)
- [x] TypeScript strict mode enabled; `npm run check` passes (26 Nov)
- [x] ESLint and Prettier configured; lint and format checks pass (26 Nov)
- [x] Node test runner configured; 8 focused tests pass (26 Nov)
- [x] GitHub Actions CI configured to run build/type check, tests, lint, and format checks on pushes and pull requests; local equivalents pass (26 Nov)
- [x] First hosted CI run passes (28 Nov; GitHub shows a green success status on initial commit `28d00c7`)
- [x] `.env.example` lists variable names only, with no values; includes `SESSION_SECRET`
- [x] Config module validates required environment variables, including `SESSION_SECRET`, at startup
- [x] Prisma schema defines the six planned tables
- [x] Initial migration applied on the Neon development branch (owner-provided Neon migration screenshot, 25 Nov)
- [x] Initial migration SQL applied twice from blank, isolated temporary Neon schemas; all six tables and required unique keys verified, then temporary schemas removed (26 Nov)
- [x] `provider_results(investigation_id, provider_key)` unique constraint present in Prisma schema and migration
- [x] `provider_cache(ioc_type, ioc_normalised, provider_key)` unique constraint present in Prisma schema and migration
- [x] `provider_usage` composite primary key present in Prisma schema and migration
- [x] Cascade delete verified in the owner-provided end-to-end report shared 26 Nov
- [x] Validator handles IPv4, domain, HTTP(S) URL, and SHA-256; MD5/SHA-1 remain out of scope (unit tests, 26 Nov)
- [x] Validator rejects private, loopback, link-local, and reserved IPv4 examples (unit tests, 26 Nov)
- [x] Validator rejects email with the agreed out-of-scope error (unit test, 26 Nov)
- [x] Validator rejects non-HTTP(S) URL schemes (unit test, 26 Nov)
- [x] Normalisation verified: lowercase, trailing dot removed, URL credentials and fragment stripped (unit tests, 26 Nov)
- [x] Input length cap enforced before provider calls (unit test, 26 Nov)
- [x] Provider adapter interface exposes provider key, `supports`, and `fetch`; shared IOC validation and adapter response parsers handle normalization
- [x] Mock adapter returns deterministic fixtures (unit test, 26 Nov)
- [x] Investigation create/get/list/delete routes verified against Neon with DEMO evidence in the owner-provided end-to-end report (26 Nov)
- [x] Auth uses one principal and no `users` table; signed-cookie safeguards verified in source and login response test (26 Nov)
- [x] Login brute-force limit verified: five failed attempts allowed, sixth returns 429 (test, 26 Nov)
- [x] Cookie inspection confirms no IOC or provider payload is included; expiry and required attributes checked (test, 26 Nov)
- [x] Anonymous list, detail, create, delete, and technique routes return 401 (test, 26 Nov)
- [x] Error handler returns problem+json with a code and no stack trace (verified 26 Nov using an unauthenticated Fastify injection: HTTP 401, `application/problem+json`, safe `UNAUTHENTICATED` response, no stack trace)
- [x] Unit tests cover validation and normalisation edge cases (26 Nov)

**Gate G1 status (26 Nov): PASS.** The migration applied in isolated blank schemas, validation tests pass, and the owner-provided Neon DEMO end-to-end report confirms create/list/reopen/delete. Local build, type check, tests, lint, formatting, and dependency audit pass. The first hosted GitHub Actions run passed on 28 Nov for initial commit `28d00c7`.
**Gate G1 (7 Dec):** migration applies cleanly, validation tests pass, mock end-to-end flow works.
**If G1 fails:** drop optional scope immediately; simplify the UI plan.

---

## 3. Phase 2 — Threat intelligence integrations (8–14 December)

- [x] One end-to-end LIVE domain lookup confirmed by eye: `example.com` returned data from VT and OTX (26 Nov; evidence recorded in §1, LIVE provider smoke check)
- [x] One LIVE VirusTotal response shape captured for `example.com`; keys and full response are not recorded (`docs/provider-shapes.md`, 28 Nov)
- [x] One LIVE OTX response shape captured for `example.com`; keys and full response are not recorded (`docs/provider-shapes.md`, 28 Nov)
- [x] Actual VT and OTX field names recorded from observed responses (`docs/provider-shapes.md`, 28 Nov); remaining unsupported assumptions still require review at G2
- [x] VirusTotal adapter returns `signals` for IP, domain, URL, and hash (stubbed fixture response tests, 28 Nov)
- [x] OTX adapter returns `signals` and valid `attack_ids` for the same four types (stubbed fixture response tests, 28 Nov)
- [x] VT and OTX response normalizers are pure functions with tests against recorded field-shape snippets (`tests/provider-failures.test.js`, 28 Nov)
- [x] Fallback capability matrix verified: AbuseIPDB is selected only for IP; non-IP indicators use VT only (unit test, 28 Nov)
- [x] Per-provider timeout set to 5 s; typed timeout verified with a slow transport stub (28 Nov)
- [x] Provider collection has a 12 s total budget and returns `TOTAL_BUDGET_EXCEEDED` (stubbed timeout test, 28 Nov; investigation persistence may still take additional time)
- [x] 429 handled: recorded with status `RATE_LIMITED` and code `PROVIDER_RATE_LIMITED` (stubbed response test, 28 Nov)
- [x] 401/403 handled: recorded as safe provider errors (`AUTH_FAILED` / `FORBIDDEN`), not a crash (stubbed tests, 28 Nov)
- [x] 5xx handled: recorded, other provider still scored (stubbed two-provider collection, 28 Nov)
- [x] Malformed response handled: recorded as `PROVIDER_BAD_RESPONSE`, no exception escapes (stubbed tests, 28 Nov)
- [x] Cache read/write implemented with per-provider TTL (VT 12 h; OTX 6 h; implementation in `5b136cf`, 28 Nov; see `docs/phase-2-provider-cache.md`)
- [x] Cache hit verified to make zero additional provider calls (stubbed cache/provider unit test, 28 Nov; see `tests/provider-cache.test.js`)
- [x] Cache maximum TTL enforced at 24 h (implementation in `5b136cf`; stubbed expiry tests pass, 28 Nov; see `tests/provider-cache.test.js`)
- [x] `provider_usage` counter reservation is implemented atomically before uncached VT/OTX calls; cache hits do not count (Neon development branch showed one VT and one OTX use after LIVE lookup, 28 Nov)
- [x] Usage guard blocks when the configured daily limit is reached; unavailable guard fails closed (stubbed tests, 28 Nov; see `tests/provider-cache.test.js`)
- [x] `PARTIAL` status produced when a score exists and a provider is not `OK_WITH_DATA` (unit test, 28 Nov)
- [x] `FAILED` status produced when no score is available (unit test, 28 Nov)
- [x] V0.1 does not persist full raw provider payloads; it stores only normalized signals to minimize retained provider data. The nullable `raw_payload`/`raw_expires_at` columns remain unused for this release. API projection test confirms raw fields are never returned (`tests/provider-failures.test.js`, 28 Nov)
- [x] Contract tests cover stubbed provider fixtures and all four IOC types; CI tests make no live provider calls (28 Nov)

**Gate G2 (12 Dec, hard):** verify real responses and normalisation for the initial providers and decide whether OTX is viable for the planned workflow.
**G2 decision (30 Nov, advanced from 12 Dec):** LIVE domain, URL, and SHA-256 lookups returned data from both VT and OTX. The IPv4 sample returned VT data but OTX timed out on three attempts, so OTX is not viable across all required types. Trigger the approved fallback: AbuseIPDB for IP only; VT alone for domain/URL/hash; curated heuristic ATT&CK mappings. The AbuseIPDB adapter and stubbed contract tests are implemented, and the fallback IP path was live-verified on 2 Dec: VT + AbuseIPDB returned data for `185.220.101.1` (COMPLETE, SUSPICIOUS 50, MEDIUM confidence 85%). The fallback ATT&CK heuristic remains unimplemented because the approved AbuseIPDB signal contains no technique evidence to map; keep that as an open limitation. Outcomes are recorded in `docs/provider-shapes.md`.
**If OTX is not viable at G2:** swap OTX for AbuseIPDB (IP only), switch ATT&CK to the curated heuristic table, update type-specific acceptance checks to reflect the reduced provider coverage, and record the limitation. Do not keep claiming two-source domain, URL, or hash coverage.

---

## 4. Phase 3 — Scoring, history, ATT&CK (15–19 December)

- [x] Signal definitions and weights held in one constant module (`src/modules/scoring/constants.ts`, verified 30 Nov)
- [x] Score formula implemented with renormalisation over available signals (unit-tested 30 Nov)
- [x] One-signal case verified: the available signal carries the full weight (`tests/scoring.test.js`, 30 Nov)
- [x] No-signal case returns `null` score and `UNKNOWN` verdict (`tests/scoring.test.js`, 30 Nov)
- [x] Band boundaries tested at 19/20, 39/40, 59/60, 79/80 (`tests/scoring.test.js`, 30 Nov)
- [x] Confidence computed from coverage, agreement, and source quality (`tests/scoring.test.js`, 30 Nov)
- [x] Confidence capped at MEDIUM below three sources (`tests/scoring.test.js`, 30 Nov)
- [x] `PROVISIONAL` applied when coverage < 0.5 or confidence is LOW (low-coverage case tested 30 Nov)
- [x] `CLEAN` requires coverage ≥ 0.5 and at least one source with data (`tests/scoring.test.js`, 30 Nov)
- [x] Explanation payload stored with signal, value, weight, contribution, provider (`tests/investigation-service.test.js`, injected-store contract test, 30 Nov)
- [x] Contributions sum to the score within rounding, asserted in a test (`tests/scoring.test.js`, 30 Nov)
- [x] `scoring_version` stored on every investigation (`tests/investigation-service.test.js`, injected-store contract test, 30 Nov)
- [x] Identical input produces an identical score (`tests/scoring.test.js`, 30 Nov)
- [x] History list orders saved investigations newest first (`tests/investigation-service.test.js`, query contract test, 30 Nov)
- [x] Detail projection reopens the stored result without collecting evidence (`tests/investigation-service.test.js`, injected-store contract test, 30 Nov)
- [x] Delete requests investigation removal; schema cascade removes provider results (`tests/investigation-service.test.js`; `prisma/schema.prisma`, 30 Nov)
- [x] Delete leaves `provider_cache` untouched (Neon dev-branch check: sentinel row count stayed 1 after deleting a DEMO investigation; temporary row cleanup returned count to 0, 30 Nov)
- [x] Delete writes an audit tombstone containing no IOC value (`tests/investigation-service.test.js`, injected-store contract test, 30 Nov)
- [x] ATT&CK seed file created with 20–40 Enterprise techniques (`src/modules/attack/techniques.ts`, 38 curated records, 30 Nov)
- [x] Seed loaded into `attack_techniques` idempotently (Neon dev-branch seed run repeated; count remained 38, 30 Nov)
- [x] Each seeded technique carries at least one tactic and a valid MITRE URL (`tests/attack.test.js`, 30 Nov)
- [x] OTX `attack_ids` map to seeded techniques only; unknown IDs are dropped (`tests/attack.test.js`, 30 Nov)
- [x] Maximum 10 techniques per investigation, deduplicated (`tests/attack.test.js`, 30 Nov)
- [x] ATT&CK panel labelled "provider-asserted, not independently verified" (`public/app.js`, 30 Nov)
- [x] Empty ATT&CK state displays an explicit no-assertion message (`public/app.js`, 30 Nov)

**Database verification passed (30 Nov, Neon development branch):** ATT&CK seed rerun kept `attack_techniques` at 38 rows; a cache sentinel remained after deleting a DEMO investigation and was then cleaned up (count 1 → 0).

**Gate G3 — PASSED early (30 Nov):** in DEMO mode, one IPv4 (`185.220.101.1`), domain (`example.com`), URL (`https://example.com/`), and SHA-256 (EICAR test hash) each completed create → collect → score → persist over the app's HTTP flow; all four were found in history and reopened successfully.
**If G3 fails:** drop filters, export, and dashboard counters; simplify the UI to three screens.

---

## 5. Phase 4 — Frontend and integration (20–24 December)

- [x] Frontend shell builds and serves from the backend (`http://127.0.0.1:3000/`, DEMO; browser smoke check, 2 Dec)
- [x] Design tokens fixed: colour, spacing, type scale, one accent colour (current visual system reviewed and frozen per user; 2 Dec)
- [x] Login screen works against the real auth endpoint (wrong-passphrase message and successful login verified by user; 2 Dec)
- [x] Search screen accepts input and submits a real investigation (valid `example.com` and invalid `not-an-ioc` checked by user in DEMO mode; 2 Dec)
- [x] Progress state shown while the request is in flight (submit button disables and reads “Checking…”; user-confirmed browser check, 2 Dec)
- [x] Result screen shows score, band, confidence, and breadth note (saved `https://example.com/` result reopened from history; browser smoke check, 2 Dec)
- [x] Breakdown table shows signal, value, weight, contribution, provider (same saved result; browser smoke check, 2 Dec)
- [x] Missing-evidence panel always renders, including when empty (user confirmed result display; both missing and no-missing states render; 2 Dec)
- [x] Provider panel shows status, latency, and source mode (user confirmed result display; fields read from saved provider results; 2 Dec)
- [x] ATT&CK panel renders technique cards or the empty state (provider-asserted cards rendered in saved result; browser smoke check, 2 Dec)
- [x] History list renders and links to stored investigations (24 records rendered; filtering `example.com` returned 9; browser smoke check, 2 Dec)
- [x] Reopened investigation renders identically to the original (user confirmed opened history result matches original; same renderer is used; 2 Dec)
- [x] Delete confirmation works and refreshes the list (user confirmed delete flow; DELETE route integration test passes; 2 Dec)
- [x] DEMO badge is visible and cannot be dismissed (shown as non-interactive mode text; browser smoke check, 2 Dec)
- [x] Validation errors render as readable messages, not raw JSON (user confirmed invalid-indicator message; API error text uses `textContent`; 2 Dec)
- [x] Four states implemented per async section: loading, empty, error, success (user confirmed full workflow; code review confirms loading, empty, error, and success paths; 2 Dec)
- [x] Keyboard-only completion of the primary journey verified (user confirmed; 2 Dec)
- [x] Focus visible on every interactive control (user confirmed keyboard focus; CSS `:focus-visible` present; 2 Dec)
- [x] Colour is never the only carrier of meaning (saved result displayed the text band `LOW RISK`; browser smoke check, 2 Dec)
- [x] Responsive layout checked at desktop and mobile widths (user confirmed 360, 768, and 1366 px; 2 Dec)
- [x] No `dangerouslySetInnerHTML` or `innerHTML` sinks in application code (source scan, 2 Dec)
- [x] Provider text rendered as text, verified with a fixture containing angle brackets (angle-bracket fixture passed through the shared `textContent` node helper; 2 Dec)

**Gate G4 (23 Dec):** the complete workflow runs in a browser, from login to delete.
**If G4 fails:** freeze features, drop optional UI, and move to the manual demo path.

---

## 6. Phase 5 — Testing and stabilisation (25–27 December)

- [x] Unit tests cover validation, normalisation, scoring, confidence, and bands (49 automated tests pass, 6 Dec)
- [x] HTTP route integration tests cover authenticated create, get, list, delete, invalid input/query/ID, not-found, and unauthenticated paths using injected service fakes (6 Dec; Neon-backed route integration remains manual)
- [x] Timeout, mixed-provider failure, and collection-budget tests verify typed results and graceful handling (6 Dec)
- [x] Investigation status logic returns `FAILED` when no provider produced usable evidence (6 Dec)
- [x] Login rate-limit test returns `429` with a positive `Retry-After` header (6 Dec)
- [x] Anonymous requests to all protected API routes, including logout, return `401` (6 Dec)
- [x] Browser-output scan confirms no provider-key, passphrase, session-secret, or database-URL variable names in `public/` (6 Dec)
- [x] Log inspection confirms no key, cookie, or raw payload at info level (owner-provided runtime INFO sample contains request metadata/status/timing only; source redaction covers cookie, authorization, passphrase, and IOC fields; no provider payload logging found, 6 Dec)
- [x] Error responses confirmed free of stack traces in route tests (6 Dec)
- [x] Security headers confirmed present (CSP with `frame-ancestors 'none'`, `nosniff`, frame guard, referrer policy) (6 Dec)
- [x] CSRF check confirmed on login and authenticated state-changing requests (6 Dec)
- [x] Deletion test confirms cache rows remain and the tombstone has no IOC (owner's Neon check: sentinel count remained `1` after DEMO deletion and was then cleaned up; service test confirms the tombstone excludes IOC data, 30 Nov)
- [x] `npm audit` run; no high or critical findings unresolved (audit found 0 vulnerabilities after compatible lockfile fixes for `cross-spawn` and `minimatch`, 6 Dec)
- [ ] Fresh-clone test: install, configure, migrate, run, investigate — using only the setup guide
- [x] DEMO provider fixtures return synthetic results with all provider keys unset (automated test, 6 Dec)
- [x] LIVE mode never substitutes DEMO fixtures; automated test verifies LIVE-tagged failure with usage guard unavailable and provider adapters have explicit missing-key outcomes (6 Dec)
- [x] Full 15-step end-to-end test executed and recorded (6 Dec; observations in §10, with owner confirmations for fresh login, Neon dev-branch deletion, offline error, and private-IP validation)
- [ ] Demo rehearsed once, timed, including the DEMO-mode fallback
- [ ] Screenshots captured from the running app (not mocked)
- [ ] Bug list triaged: only demonstration-blocking bugs fixed from here

**Gate G5 (27 Dec):** core tests pass, end-to-end test passes, demo rehearsed.
**If G5 fails:** cut Playwright, cut optional features, keep the manual script.

---

## 7. Phase 6 — Documentation and package (28–30 December)

### Report

- [ ] Title page complete with name, institution, date, version
- [ ] Abstract written last, 200 words, matching actual results
- [ ] Problem statement and motivation complete
- [ ] Objectives numbered and measurable
- [ ] Scope section states V0.1 inclusions and exclusions explicitly
- [ ] Background covers CTI, IOC types, ATT&CK, risk vs confidence
- [ ] Architecture section includes the diagram from §6 of the plan
- [ ] Methodology explains provider choice, normalisation, and the scoring formula
- [ ] Technology stack section justifies each choice with a trade-off
- [ ] Implementation section describes what was actually built
- [ ] Testing section reports real counts and real outcomes
- [ ] Results section shows real investigation outputs
- [ ] Limitations section states: one or two sources depending on provider path, MEDIUM cap, no AI/graph, and provider-asserted or curated heuristic ATT&CK as applicable
- [ ] Future scope lists the deferred items and why they were deferred
- [ ] Conclusion claims only what was demonstrated
- [ ] References list provider docs, MITRE ATT&CK, and any frameworks used
- [ ] Appendix contains setup instructions and an API summary
- [ ] Every screenshot is from the current build
- [ ] No accuracy percentage appears without a labelled dataset
- [ ] Page count within 30–40 pages
- [ ] Exported to PDF and opened to confirm formatting

### PPT

- [ ] 13 slides, one idea per slide
- [ ] Title, problem, objectives, existing approach, proposed system
- [ ] Architecture slide with one readable diagram
- [ ] Workflow slide: input → validate → collect → score → explain → save
- [ ] Technology stack slide, six items maximum
- [ ] Key features slide: explainable score, confidence, ATT&CK, history
- [ ] Demonstration slide with three real screenshots
- [ ] Testing slide with real counts
- [ ] Limitations slide stated plainly
- [ ] Future scope and conclusion slide
- [ ] Speaker notes on every slide
- [ ] Rehearsed to 8–10 minutes
- [ ] Exported to PDF as a backup
- [ ] Fonts and images embedded; no missing-media placeholders

### Setup and demo materials

- [ ] README: what it is, prerequisites, install, configure, migrate, run, test
- [ ] `.env.example` complete and accurate
- [ ] Database seed script documented and tested on a clean database
- [ ] Demo script final, with timings and fallback instructions
- [ ] Backup demo video recorded
- [ ] Backup screenshot set saved outside the repository
- [x] Known limitations are reachable in the data-handling panel, including provisional scoring weights, confidence cap, missing evidence, and empty ATT&CK fallback context (6 Dec)

---

## 8. Phase 7 — Submission (31 December)

- [ ] Repository clean: no `.env`, no keys, no `node_modules`, no build output
- [x] Lockfile committed (Phase 5 dependency fixes pushed to `main`, 6 Dec)
- [x] Final commit named clearly (`Complete Phase 5 verification records` and `Make formatting check Windows-safe`, pushed to `main`, 6 Dec)
- [ ] Report PDF final and named per college convention
- [ ] PPTX and PDF final and named per college convention
- [ ] Source archive created if required by the college
- [ ] Submission receipt or screenshot captured
- [ ] Portal upload confirmed
- [ ] Backup copy stored in a second location
- [ ] Demo machine prepared with keys in `.env` only
- [ ] Cache warmed for the demo IOCs (if LIVE demo)
- [ ] One final run of the 15-step end-to-end test on the submission build

---

## 9. Mandatory acceptance criteria tracker

Tick only when the criterion passes in the submission build.

### Input and validation

- [ ] AC-01 valid IPv4 accepted and typed as IP
- [ ] AC-02 valid domain accepted and normalised
- [ ] AC-03 valid URL accepted, credentials and fragment stripped
- [ ] AC-04 SHA-256 accepted
- [ ] AC-05 private IP rejected with a clear reason
- [ ] AC-06 email rejected with the V0.1 scope message
- [ ] AC-07 malformed input returns a field-level error
- [ ] AC-08 oversized input rejected before any provider call

### Collection and evidence

- [ ] AC-10 with initial provider set, both VT and OTX queried for an IP; after fallback, VT + AbuseIPDB for IP
- [ ] AC-11 a domain never calls AbuseIPDB; uses OTX initially, or VT alone after fallback
- [ ] AC-12 provider timeout yields `PARTIAL`, not a crash
- [ ] AC-13 rate-limited provider recorded with a reason
- [ ] AC-14 missing secondary-provider data listed, not scored as zero (OTX initially; AbuseIPDB after fallback)
- [x] AC-15 full raw provider payloads are neither persisted nor returned; normalized provider results only (projection contract test and persistence mapping review, 28 Nov)
- [ ] AC-16 each result carries provider attribution
- [ ] AC-17 synchronous V0.1 exposes no job-cancellation feature or cancellation endpoint

### Scoring

- [ ] AC-20 score is 0–100 and deterministic
- [ ] AC-21 contributions sum to the score within rounding
- [ ] AC-22 missing signal renormalises weights
- [ ] Fallback scoring uses VT 0.60 / AbuseIPDB 0.40 for IP only; non-IP scores use available VT evidence and renormalise
- [ ] AC-23 band boundaries correct at 19/20, 39/40, 59/60, 79/80
- [ ] AC-24 no evidence from any configured, applicable provider yields `UNKNOWN`, never `CLEAN`
- [ ] AC-25 confidence capped at MEDIUM below three sources
- [ ] AC-26 breadth note states the source count
- [ ] AC-27 `PROVISIONAL` appears when coverage < 0.5
- [ ] AC-28 scoring version stored

### History and deletion

- [ ] AC-30 completed investigations appear in history
- [ ] AC-31 an investigation can be reopened by ID
- [ ] AC-32 deletion removes the investigation and its results
- [ ] AC-33 deletion leaves `provider_cache` intact
- [ ] AC-34 deletion writes a tombstone with no IOC value
- [ ] AC-35 anonymous access to history is rejected

### ATT&CK

- [ ] AC-40 OTX asserted technique displayed with source/date when OTX is active; curated mapping labelled heuristic after fallback
- [ ] AC-41 an unknown technique ID is not displayed as a blank
- [ ] AC-42 no technique is presented as provider-asserted unless a provider asserts it; fallback mappings are labelled heuristic
- [ ] AC-43 the panel states that mappings are provider-asserted

### Security

- [ ] AC-50 no provider key in the client bundle
- [ ] AC-51 no key in logs or error responses
- [ ] AC-52 rate limiting returns `429` with `Retry-After`
- [ ] AC-53 state-changing request without a session is rejected
- [ ] AC-54 error responses contain no stack trace
- [ ] AC-55 security headers present
- [ ] AC-56 deletion requires a session
- [ ] AC-57 login is throttled; cookie signature, `HttpOnly`/`Secure`/`SameSite=Lax`/`Path=/`, 7-day expiry, `SESSION_SECRET` source, and lack of sensitive payload verified

### Demo and reliability

- [ ] AC-60 DEMO mode works with no API keys
- [ ] AC-61 DEMO results carry a persistent badge and `dataMode`
- [ ] AC-62 LIVE mode never falls back to mock silently
- [x] AC-63 app starts from a clean-source checkout snapshot using the setup guide's environment requirements (6 Dec 2026; `npm ci`, build, and browser verification on port 3003)
- [ ] AC-64 demo completes in under 8 minutes

---

## 10. Fifteen-step end-to-end test record

Fill in the actual observation. Do not copy the expected value.

| #   | Step                                   | Expected                                                                                                      | Observed | Pass |
| --- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------- | -------- | ---- |
| 1   | Log in                                 | Session established                                                                                           | Owner confirmed signed out and completed a fresh login; dashboard opened. | Pass |
| 2   | Submit `185.220.101.1`                 | Accepted; current fallback DEMO fixture: HIGH RISK 61, MEDIUM confidence 93%, VT 72% + AbuseIPDB 44% (60/40 weights), 2 of 2 sources | DEMO COMPLETE; score 61; VT 72% + AbuseIPDB 44%; MEDIUM 93%; 2/2 | Pass |
| 3   | Wait for completion                    | Result within 12 s or clear timeout                                                                           | Completed in under 12 s; result page showed COMPLETE | Pass |
| 4   | Confirm provider data                  | Initial profile: VT and OTX shown with statuses; fallback profile: VT + AbuseIPDB for IP, VT alone for non-IP | VirusTotal and AbuseIPDB both returned data (DEMO) | Pass |
| 5   | Confirm normalised evidence            | Two named signals with values                                                                                 | VirusTotal detection ratio 72%; AbuseIPDB abuse confidence 44% | Pass |
| 6   | Read the score                         | Score, band, confidence, breadth note                                                                         | 61 / 100 HIGH RISK; MEDIUM 93%; 2 sources contributed | Pass |
| 7   | Open the explanation                   | Contributions with weight and provider                                                                        | Contribution panel displayed both signals, providers, 60/40 weights, and points | Pass |
| 8   | Check coverage                         | "2 of 2 applicable sources"                                                                                   | Evidence from 2 of 2 applicable sources; no score signals missing | Pass |
| 9   | Check ATT&CK                           | Techniques with source and date, or empty state                                                               | Explicit empty state: no technique mapping in this DEMO fixture | Pass |
| 10  | Return to history                      | Investigation listed                                                                                          | New DEMO `185.220.101.1` record listed first; history filter returned 6 matching records | Pass |
| 11  | Reopen it                              | Identical result, same scoring version                                                                        | Reopened result matched: DEMO COMPLETE, score 61, VT + AbuseIPDB, MEDIUM 93% | Pass |
| 12  | Delete it                              | Gone from history, tombstone written, cache intact                                                            | Owner confirmed `threatintel-dev`; newly created test row deleted and disappeared. Cache-retention behavior was separately verified in Neon on 30 Nov (count remained 1, then test sentinel cleaned up). | Pass |
| 13  | Submit `10.0.0.1` and `203.0.113.10`   | `422 PRIVATE_RANGE` with a clear reason; no provider call                                                     | Both showed “Private, reserved, or non-routable IP addresses are not supported.”; no investigation result was created. | Pass |
| 14  | Disconnect network, submit a valid IOC | Graceful `PARTIAL` or error, no crash                                                                         | Owner screenshot after disconnect: lookup stayed on the page and showed the readable error “The request could not be completed.”; no crash. | Pass |
| 15  | Switch to DEMO and repeat step 2       | Result with DEMO banner                                                                                       | Repeated lookup returned DEMO COMPLETE; HIGH RISK 61; MEDIUM 93%; VirusTotal + AbuseIPDB. | Pass |

Run date: __________ Build/commit: __________ Tester: __________

**15-step browser run (6 Dec 2026, port 3002, DEMO):** all 15 steps passed as recorded above. The owner confirmed the fresh sign-out/login and dev-branch deletion; screenshot evidence was supplied for the offline error and `10.0.0.1` validation. `not-an-ioc` also produced a readable validation message. The separate final submission-build gate remains open.

---

## 11. Freeze and cut-off log

| Date         | Freeze                  | Confirmed | Notes |
| ------------ | ----------------------- | --------- | ----- |
| 12 Dec       | Provider scope          |           |       |
| 14 Dec       | Data model              |           |       |
| 19 Dec       | Backend features        |           |       |
| 23 Dec       | UI features             |           |       |
| 27 Dec       | Code (bug fixes only)   |           |       |
| 29 Dec       | Content and screenshots |           |       |
| 30 Dec 18:00 | Submission package      |           |       |
| 31 Dec       | Submitted               |           |       |

---

## 12. Cut log

Record every cut at the moment it is made, with the date and the gate that triggered it. This becomes the limitations section of the report.

| Date | Cut item | Trigger | Effect on submission |
| ---- | -------- | ------- | -------------------- |
|      |          |         |                      |
|      |          |         |                      |
|      |          |         |                      |

---

## 13. Daily log

| Date        | Planned    | Done                                                                           | Blocked by                                            | Hours       | Next                                                              |
| ----------- | ---------- | ------------------------------------------------------------------------------ | ----------------------------------------------------- | ----------- | ----------------------------------------------------------------- |
| 25 Nov 2026 | P0 kickoff | Documentation, scope, AC tracker, environment choice, and risk review recorded | Provider keys unverified; Neon branch not provisioned | Not tracked | Owner confirms keys and provisions Neon, then records gate status |
| 6 Dec 2026 | P5 quality pass | Audit 0 vulnerabilities; clean-source install, build, typecheck, lint, format check, and 49 tests pass; Neon migration has no pending changes; seed confirms 38 techniques; Windows CRLF formatting issue fixed and pushed; clean-copy browser login, DEMO dashboard, `example.com` lookup and history refresh passed on port 3003 (27 records before, 28 after) | The browser check used a clean source snapshot (`git archive`) rather than a literal Git clone; one synthetic DEMO test record remains saved on the confirmed dev branch | Not tracked | Finish report and presentation drafts; rehearse demo twice; capture screenshots and second-location backups; complete submission receipt |

---

## 14. Final pre-submission gate

All of the following must be true before the package is uploaded:

- [ ] The 15-step end-to-end test passes on the submission build
- [ ] Every mandatory acceptance criterion passes or is recorded in §12 as a known limitation
- [x] The app runs from a clean source snapshot with a fresh dependency install and configured DEMO environment; browser login, dashboard, lookup, and history refresh passed (6 Dec 2026; port 3003)
- [ ] No secret is committed anywhere in history
- [ ] Report and PPT are complete, consistent with the app, and exported
- [ ] Demo rehearsed twice, including the fallback path
- [ ] Backups of code, report, PPT, and video exist in a second location
- [ ] Submission receipt captured

**If any box above is unticked, the package is not ready.** Fix or formally document the gap; do not submit silently.

---

_Checklist is the execution control sheet. The database-backed app, LIVE VirusTotal/OTX paths, and approved AbuseIPDB IP fallback have been verified. The fallback ATT&CK heuristic remains an open limitation; implementation beyond the documented scope is not implied._
