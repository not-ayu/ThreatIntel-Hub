# ThreatIntel Hub — Submission Plan (31 December 2026)

**Document:** Deadline-driven scope revision and implementation plan
**Edition:** Submission Edition V0.1
**Created:** 25 November 2026
**Deadline:** **31 December 2026** (37 calendar days inclusive, ~36 effective working days)
**Status:** **Implementation authorized by the owner on 25 November 2026. Scope remains frozen. Backend foundation work has begun; provider API calls remain gated to P2.**
**Primary reference:** `ThreatIntel-Hub-Final-Planning-Report-v1.1.md`
**Historical reference:** `ThreatIntel-Hub-Technical-Planning-Report.md` (v1.0)

> **What this document is.** A reduced, dated, buildable plan for a college submission. It keeps the v1.1 security principles, provider abstraction, and explainable scoring, and cuts everything that cannot be finished and tested by 31 December. It does not claim the deadline is guaranteed.
>
> **What this document is not.** It is not a new architecture. It is the v1.1 architecture with a smaller surface area, an explicit deferral list, and a schedule that assumes a student working alone with unreliable free APIs.

---

## Change summary versus v1.1

| # | Change | Why |
|---|---|---|
| 1 | Scope reduced to one synchronous workflow and six tables | 36 days cannot absorb 17 tables, async jobs, graph, AI, and full STIX ingest |
| 2 | Two providers: VirusTotal + AlienVault OTX | Both cover all four IOC types; OTX supplies structured ATT&CK IDs |
| 3 | Synchronous investigation replaces jobs + polling + cancellation | Two providers complete in seconds; removes ~25 h of infrastructure |
| 4 | Full STIX ingest replaced by a curated ~40-technique seed | Ingest pipeline costs more than it demonstrates |
| 5 | Relationship graph, AI, SSE, dashboard analytics, Markdown export deferred | All explicitly optional in the submission brief |
| 6 | 17 tables → 6 tables | No graph, no AI, no users, no separate assessment table |
| 7 | Server-side sessions → signed cookie for a single principal, with no `users` table | Seven-day expiry, `HttpOnly`, `Secure`, `SameSite=Lax`; signing secret in environment variables; login brute-force protection; no sensitive data in cookie |
| 8 | Effort re-derived: **95–105 h minimum (Tier A), 160 h scheduled baseline, up to 170 h if all Could items are added** | The v1.1 214–276 h figure is not achievable in the window; 170 h is stretch work beyond the dated schedule |
| 9 | Schedule buffer replaces percentage contingency | A date-bound plan needs slack in days, not a multiplier |
| 10 | Report and PPT treated as first-class deliverables with dated slots | They are submission requirements, not afterthoughts |

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [Deadline and submission requirements](#2-deadline-and-submission-requirements)
3. [Revised V0.1 scope](#3-revised-v01-scope)
4. [Feature priority matrix](#4-feature-priority-matrix)
5. [Explicit exclusions](#5-explicit-exclusions)
6. [Architecture decisions and simplifications](#6-architecture-decisions-and-simplifications)
7. [Data model scope](#7-data-model-scope)
8. [Provider selection strategy](#8-provider-selection-strategy)
9. [Risk scoring strategy](#9-risk-scoring-strategy)
10. [MITRE strategy](#10-mitre-strategy)
11. [Security requirements](#11-security-requirements)
12. [Demo strategy](#12-demo-strategy)
13. [Dated milestone schedule](#13-dated-milestone-schedule)
14. [Critical path](#14-critical-path)
15. [Effort estimates](#15-effort-estimates)
16. [Risk register](#16-risk-register)
17. [Feature cut-off dates](#17-feature-cut-off-dates)
18. [Acceptance criteria](#18-acceptance-criteria)
19. [End-to-end demo test](#19-end-to-end-demo-test)
20. [Report plan](#20-report-plan)
21. [PPT plan](#21-ppt-plan)
22. [Submission checklist](#22-submission-checklist)
23. [Contingency strategy](#23-contingency-strategy)
24. [Traceability back to approved v1.1 decisions](#24-traceability-back-to-approved-v11-decisions)
25. [Explicit implementation authorization status](#25-explicit-implementation-authorization-status)

---

## 1. Executive summary

### 1.1 The decision

Build a **small, complete, reliable product** rather than a large, incomplete one.

The v1.1 plan is a good architecture for a project with 200+ hours. It is not deliverable by one student in 36 days alongside coursework. This plan keeps the parts that make the project defensible — provider abstraction, explainable scoring, honest handling of missing data, security fundamentals — and removes the parts that consume days without improving the demonstration.

### 1.2 The product being submitted

A user submits an IP, domain, URL, or file hash. The application validates it, queries VirusTotal and AlienVault OTX under the initial provider plan (or the approved AbuseIPDB IP-only fallback if OTX is not viable at the 12 December gate), normalises available responses into named signals, computes an explainable 0–100 risk score and separate confidence score, lists missing evidence, shows source-asserted or clearly labelled fallback ATT&CK mappings, saves the investigation, and lets the user reopen or delete it.

One workflow, end to end, working.

### 1.3 What makes it defensible

| Property | How it is achieved |
|---|---|
| It is real, not a mockup | Live provider calls in LIVE mode; mock only in clearly labelled DEMO mode |
| It is honest | Missing data lowers confidence, never risk; single-source results are labelled |
| It is explainable | Every point traces to a named signal, weight, and provider |
| It is secure | Keys server-side, validated input, rate limits, safe errors, authenticated access |
| It is testable | Unit tests on the domain logic; a scripted end-to-end demonstration |
| It is documented | Report, PPT, setup guide, demo script |

### 1.4 The three numbers

| Figure | Value |
|---|---|
| Days remaining | 37 calendar days (25 Nov – 31 Dec), ~36 effective working days |
| Expected effort (as scheduled) | **160 focused hours** (~4.4 h/day) — Tier B plus selected Tier C items |
| Minimum viable effort | **95–105 hours** (~2.8 h/day) with all optional scope removed |

### 1.5 The honest warning

**This deadline is achievable but not guaranteed.** It requires roughly 4–5 focused hours per day, including weekends, and depends on provider access. The plan includes a dated gate on 12 December: if OTX is not viable, the documented IP-only AbuseIPDB fallback applies and the reduced coverage is recorded rather than hidden.

---

## 2. Deadline and submission requirements

### 2.1 Hard deadline

| Item | Value |
|---|---|
| Submission date | **31 December 2026** |
| Days remaining from 25 November | 37 calendar days |
| Effective working days | ~36 (25 December planned light, not a full working day) |
| Extension | **Not assumed** |

### 2.2 Required deliverables

| # | Deliverable | Evidence of completion |
|---|---|---|
| 1 | Functioning application | Runs locally from the setup guide; completes the core workflow |
| 2 | Complete source code | Repository with README, `.env.example`, no secrets committed |
| 3 | Project report | 30–40 pages, structure in §20 |
| 4 | Professional PPT | 13 slides, structure in §21 |
| 5 | Working demonstration | Scripted 6–8 minute walkthrough, rehearsed twice |
| 6 | Setup instructions | Fresh-clone test: install, configure, migrate, run |
| 7 | Testing evidence | Test output, coverage summary, manual test record |

### 2.3 Definition of "functioning"

The application must:

- accept real input and produce a real assessment,
- persist and retrieve investigations,
- handle provider failure without crashing,
- run from a clean checkout using only documented steps.

It must **not** be a static mockup, a screenshot walkthrough, or a UI wired to hard-coded JSON.

### 2.4 What is not required

Cloud deployment is not required for submission. A local demonstration is acceptable and is the **recommended** primary demo path, because it removes cold starts, network dependency, and hosting risk. A public URL is a bonus, not a requirement.

---

## 3. Revised V0.1 scope

### 3.1 The core workflow

```
IOC input → validation → investigation → collection → normalisation
→ explainable risk score → result presentation → history
```

This path must work reliably before anything else is attempted.

### 3.2 Mandatory features

| Area | V0.1 requirement |
|---|---|
| IOC input | IPv4, domain, URL, SHA-256 required; MD5/SHA-1 only if provider support is confirmed and adds no schedule cost; email rejected with explanation |
| Validation | Type detection, normalisation, private-range rejection, clear errors |
| Providers | VirusTotal + AlienVault OTX initially, behind one adapter interface; AbuseIPDB replaces OTX only if the 12 Dec gate finds OTX not viable |
| Execution | One synchronous investigation request with a 12 s budget; no jobs, polling, or cancellation in V0.1 |
| Evidence | Provider, IOC, signals, timestamp, availability, error status, attribution |
| Scoring | 0–100, explainable, renormalised over available signals, confidence separate |
| History | Save, list, reopen, delete; cache untouched by deletion |
| ATT&CK | Curated technique seed + mappings from explicit provider data |
| Frontend | Search, result, explanation, confidence, status, history, ATT&CK panel |
| Security | Keys/passphrase/signing secret server-side; signed single-principal cookie with `HttpOnly`, `Secure`, `SameSite=Lax`, 7-day expiry; brute-force protection; no sensitive cookie payloads; validation, rate limits, safe errors, privacy page |
| Demo | DEMO mode with deterministic fixtures, clearly labelled |

### 3.3 What "complete" means

A reviewer can, without assistance:

1. open the app,
2. investigate a real IP,
3. read the score and understand why,
4. see which sources answered and which did not,
5. reopen the investigation from history,
6. delete it,
7. read the limitations page and understand what the tool does not claim.

---

## 4. Feature priority matrix

| ID | Feature | Priority | Phase | Hours | Cuttable? |
|---|---|---|---|---|---|
| F01 | Repository, tooling, CI skeleton | Must | P0–P1 | 5 | No |
| F02 | Prisma schema + migrations (6 tables) | Must | P1 | 6 | No |
| F03 | IOC validation + normalisation | Must | P1 | 6 | No |
| F04 | Provider adapter interface + mock | Must | P1–P2 | 5 | No |
| F05 | VirusTotal adapter | Must | P2 | 7 | No |
| F06 | OTX adapter | Must | P2 | 6 | Fallback to AbuseIPDB |
| F07 | Cache + usage guard | Must | P2 | 5 | Reduce to cache only |
| F08 | Failure handling and partial results | Must | P2 | 5 | No |
| F09 | Risk scoring + explanation | Must | P3 | 8 | No |
| F10 | Confidence + breadth note | Must | P3 | 4 | No |
| F11 | Investigation API (create/get/list/delete) | Must | P1–P3 | 9 | No |
| F12 | ATT&CK seed + mapping + panel | Must | P3–P4 | 7 | Reduce depth |
| F13 | Auth (single passphrase, signed cookie) | Must | P1 | 5 | No |
| F14 | Frontend shell + design system | Must | P4 | 5 | No |
| F15 | Search + result page | Must | P4 | 12 | No |
| F16 | History + detail + delete | Must | P4 | 6 | Reduce filters |
| F17 | Security hardening (headers, limits, redaction) | Must | P2–P5 | 5 | No |
| F18 | Demo mode + fixtures | Must | P5 | 4 | No |
| F19 | Unit + integration tests | Must | P3–P5 | 12 | Reduce count |
| F20 | Report | Must | P0–P6 | 16 | No |
| F21 | PPT | Must | P6 | 6 | No |
| F22 | Setup docs + demo script | Must | P6 | 4 | No |
| F23 | Public deployment | Should | P6 | 4 | **Yes** |
| F24 | Playwright E2E | Should | P5 | 6 | **Yes** |
| F25 | Cache warm-up for demo | Should | P5 | 2 | Yes |
| F26 | History filters + pagination | Should | P4 | 3 | Yes |
| F27 | JSON export | Could | P4 | 3 | **Yes** |
| F28 | Basic dashboard counters | Could | P4 | 3 | **Yes** |
| F29 | ATT&CK reference page search | Could | P4 | 2 | Yes |
| F30 | Provider status page | Could | P4 | 2 | Yes |

**Totals:** Must = 148 h; Should = 15 h; Could = 10 h. Must + Should = 163 h against the 160 h schedule in §13, so the plan assumes about 3 h of reuse between tasks (shared form components, one error-mapping helper). Could items are attempted only if a phase finishes early.

> Note: the Must total exceeds the Tier A minimum in §15 because Must includes tests and documentation that are often forgotten. Tier A in §15 is the floor if everything optional and some depth is removed.

---

## 5. Explicit exclusions

### 5.1 Deferred, not cancelled

| Feature | Status | Re-entry point |
|---|---|---|
| AI analysis and summaries | **Out of V0.1** | Post-submission; consent model already designed in v1.1 §18 |
| Relationship graph | Out | Post-submission; `iocs` + `ioc_relationships` tables |
| SSE / live streaming | Out | Only if async is reintroduced |
| Advanced dashboard analytics | Out | Post-submission |
| Email IOC | Out | Requires a verified provider (v1.1 D23) |
| Markdown export | Out | JSON export is optional even in V0.1 |
| Multi-user / registration / roles | Out | Single principal only |
| Advanced permission system | Out | Owner-only access |
| Complex deployment modes | Out | One deployment, `DEMO_MODE` flag |
| Additional providers (Shodan, URLhaus) | Out | Adapter interface ready; AbuseIPDB is the approved conditional IP-only fallback if OTX is not viable at G2 |
| Cache administration UI | Out | TTL and a manual purge script |
| Advanced search and filtering | Out | Basic list + IOC search |
| Complex job orchestration | Out | Synchronous request |
| Advanced visualisations | Out | One score gauge, one table |
| Full ATT&CK STIX ingest | Out | Curated seed |
| Idempotency keys | Out | Duplicate submissions are harmless |

### 5.2 Permanently excluded

Scanning, probing, detonation, attribution, blocklist generation, redistribution of raw provider data, commercial use of free keys.

### 5.3 Why these exclusions are safe

Every excluded item is either explicitly optional in the brief or a depth feature of a mandatory one. None is required for the end-to-end workflow. The architecture keeps the seams — adapter interface, provider-agnostic evidence, versioned scoring — so each can be added without redesign.

---

## 6. Architecture decisions and simplifications

### 6.1 Retained from v1.1

| Element | Status | Why it stays |
|---|---|---|
| Modular monolith | Retained | One deployable, clear modules |
| Fastify + TypeScript | Retained | Fast to build, typed, good validation story |
| PostgreSQL + Prisma | Retained | JSONB for evidence, migrations, no ephemeral file loss |
| Provider abstraction | Retained | The core extensibility claim |
| Explainable scoring | Retained | The product's differentiator |
| Security-first design | Retained | Non-negotiable |
| Provider capability matrix | Retained | Prevents unsupported queries |
| Cache separated from investigations | Retained | Preserves D20 |

### 6.2 Simplifications

| v1.1 element | V0.1 | Trade-off | Migration path |
|---|---|---|---|
| Async jobs + polling + cancellation | **Synchronous request**, 12 s budget | No cancellation; slow providers block the request | Add `jobs` table + worker; return `202` |
| 17 tables | **6 tables** | No graph, AI, users, separate assessment table | Additive migrations |
| Full STIX ingest | **Curated ~40 techniques** | Not exhaustive; curated drift | Replace seed with ingest, same table shape |
| Server-side sessions | **Single-principal signed cookie; no `users` table** | No immediate revocation | Add `users` and `sessions` tables |
| Idempotency keys | **None** | Duplicate submissions possible | Add keys table |
| `risk_assessments` table | **JSONB on investigation** | One assessment per investigation (already true) | Split table later |
| `result_techniques` table | **JSONB on investigation** | No cross-investigation technique queries | Normalise later |
| Graph tables | **Dropped** | No pivot view | Add later |
| AI tables | **Dropped** | No summaries | Add later |
| `users` + `owner_id` | **Single principal** | No ownership column | Add users + owner later |
| `provider_quota` | **`provider_usage` counter** | Simpler window handling | Extend schema |
| Dual DEMO/PRIVATE deployments | **One deployment + `DEMO_MODE`** | Demo data and live data share a database | Separate instances later |

### 6.3 Why synchronous is acceptable here

| Factor | V1.1 assumption | V0.1 reality |
|---|---|---|
| Providers | 4 | 2 |
| AI | Optional but in request path | Removed |
| Typical duration | 5–60 s | 2–5 s warm, 5–12 s cold |
| VirusTotal pacing | 4/min with queueing | 4/min; request fails fast with `429` if the wait exceeds 8 s |
| Hosting timeout | PaaS request limits | Local demo; Render/Railway allow 30–60 s |

A synchronous request with hard per-provider timeouts (5 s) and a total budget (12 s) is simpler, testable, and sufficient for a controlled demonstration.

### 6.4 Module layout

```
src/
  modules/
    validation/     type detection, normalisation, private ranges
    providers/      adapter interface, virustotal, otx, mock, registry
    evidence/       normalisation into signals and context
    scoring/        score, confidence, verdict, explanation
    attack/         curated lookup, mapping from provider data
    investigations/ create, get, list, delete
    auth/           login, cookie signing, guard
  http/             routes, error mapping, rate limits
  db/               Prisma client, repositories
  config/           env validation
```

Rules: routes contain no domain logic; scoring imports no provider; providers import no scoring; adapters never leak provider-specific fields upward.

### 6.5 Deployment

| Environment | Choice | Note |
|---|---|---|
| Local (primary demo) | Node + Neon dev branch or local Postgres | Recommended for the live demo |
| Public (optional) | Render free or Railway Hobby | Free tier sleeps; use only for the submission link |

No Docker requirement. A Neon development branch removes local database setup.

---

## 7. Data model scope

### 7.1 Six tables

| Table | Purpose | Key fields |
|---|---|---|
| `investigations` | One submission and its result | `id`, `ioc_value`, `ioc_normalised`, `ioc_type`, `status`, `data_mode`, `risk_score`, `risk_band`, `confidence`, `confidence_label`, `source_count`, `verdict`, `verdict_qualifier`, `scoring_version`, `attack_version`, `score_breakdown` JSONB, `missing_signals` JSONB, `attack_mappings` JSONB, `created_at`, `completed_at` |
| `provider_results` | Per-provider outcome | `id`, `investigation_id`, `provider_key`, `status`, `source_mode`, `latency_ms`, `fetched_at`, `error_code`, `signals` JSONB, `attribution` (nullable `raw_payload` / `raw_expires_at` schema columns are reserved and unused in V0.1) |
| `provider_cache` | Shared response cache | `id`, `ioc_type`, `ioc_normalised`, `provider_key`, `payload` JSONB, `fetched_at`, `expires_at` |
| `provider_usage` | Quota counter | `provider_key`, `window_type`, `window_start`, `used`, `limit` |
| `attack_techniques` | Curated reference | `id`, `name`, `tactics` text[], `url`, `description` |
| `audit_events` | Security and deletion tombstone | `id`, `action`, `target_type`, `target_id`, `metadata` JSONB, `created_at` |

### 7.2 Relationships

```mermaid
erDiagram
    investigations ||--o{ provider_results : "has, cascade delete"
```

Only one real relationship exists: `provider_results.investigation_id` to `investigations.id` with `ON DELETE CASCADE`, which is the single edge drawn above. `provider_cache`, `provider_usage`, `attack_techniques`, and `audit_events` are standalone by design; `audit_events` deliberately has no foreign key so a tombstone survives deletion.

### 7.3 Constraints

| Constraint | Purpose |
|---|---|
| `provider_results(investigation_id, provider_key)` unique | One row per provider per investigation |
| `provider_cache(ioc_type, ioc_normalised, provider_key)` unique | No duplicate cache entries |
| `provider_usage(provider_key, window_type, window_start)` PK | Atomic counter |
| `investigations(ioc_normalised, created_at DESC)` index | History search |
| `investigations(created_at DESC)` index | List page |
| `provider_cache(expires_at)` index | Cleanup |

### 7.4 Deliberate omissions

| Omitted | Consequence | Why acceptable |
|---|---|---|
| `owner_id` | No per-user ownership | Exactly one principal |
| `parent_investigation_id` | No refresh linkage | Refresh = new investigation |
| `iocs` / `ioc_relationships` | No cross-investigation graph | Graph deferred |
| `risk_assessments` | No immutable side table | Investigation is never rescored |
| `result_techniques` | Mappings stored as JSONB | Provenance fields retained inside JSON |
| `idempotency_keys` | Duplicate POSTs create duplicates | Harmless; UI disables the button |

### 7.5 Deletion semantics (D20, D27 preserved)

`DELETE /api/investigations/:id`:

1. Delete `provider_results` by cascade.
2. Delete the `investigations` row.
3. **Never touch `provider_cache`.**
4. Insert an `audit_events` row: action, target UUID, timestamp — **no IOC value, no score**.

Cache is keyed by IOC, not investigation, and expires independently (VT 12 h, OTX 6 h, hard maximum 24 h).

---

## 8. Provider selection strategy

### 8.1 Evaluation

| Criterion | VirusTotal | AlienVault OTX | AbuseIPDB |
|---|---|---|---|
| Covers IPv4/IPv6 | Yes | Yes | Yes |
| Covers domain | Yes | Yes | No |
| Covers URL | Yes | Yes | No |
| Covers hash | Yes | Yes | No |
| Free tier | 4/min, 500/day (verified) | Free key; limits undocumented | 1,000/day (verified) |
| Documentation | Good | Adequate | Excellent |
| Response complexity | Moderate | Moderate (nested pulses) | Low (flat) |
| ATT&CK data | No | **Yes (`attack_ids`)** | No |
| Reliability | High | Medium | High |
| Integration effort | 7 h | 6 h | 3 h |

### 8.2 Selection: VirusTotal + AlienVault OTX

**Approved initial provider set (25 November 2026): VirusTotal + AlienVault OTX.** AbuseIPDB is the documented fallback, activated at the 12 December gate if OTX is not viable. This approval fixes the initial plan; it does not authorize live provider calls. The first planned real-response capture remains in P2 and is outside this kickoff.

**Why:**

1. **Every mandatory IOC type gets two independent sources.** With AbuseIPDB, domain, URL, and hash would be single-source, weakening both the score and the demonstration.
2. **OTX supplies structured ATT&CK technique IDs**, which turns the mandatory ATT&CK feature from a heuristic into evidence with provenance.
3. Both are free for non-commercial use and require only an API key.

**Accepted weaknesses:**

- OTX rate limits are undocumented. Mitigated by caching, a low request volume, and a hard fallback.
- OTX response nesting requires careful normalisation. Mitigated by fixtures and a verification gate.

### 8.3 Fallback decision (hard gate: 12 December)

At the **12 December** gate, evaluate whether OTX is viable for the planned workflow. If it is not:

1. Replace OTX with **AbuseIPDB** (3 h adapter, IP only).
2. ATT&CK switches to the curated mapping table, labelled "heuristic, not asserted by a source".
3. Domain/URL/hash become single-source, confidence stays LOW/MEDIUM, and the limitation is stated in the UI and report.

This is a pre-planned contingency, not a scramble. The adapter interface exists precisely to make it cheap.

### 8.4 Capability matrix

| Capability | VirusTotal | OTX | AbuseIPDB fallback | Mock |
|---|---|---|---|---|
| IPv4 / IPv6 | Yes | Yes | Yes | Yes |
| Domain | Yes | Yes | No | Yes |
| URL | Yes | Yes | No | Yes |
| SHA-256 / MD5 / SHA-1 | Yes | Yes | No | Yes |
| Email | No | No | No | Demo only |
| ATT&CK hints | No | Yes | No | Yes |

### 8.5 Adapter interface

| Method | Input | Output | Rule |
|---|---|---|---|
| `supports(type)` | IOC type | boolean | Static |
| `fetch(ioc)` | Normalised IOC | Normalised provider result or typed error; full raw bodies are not persisted | 5 s timeout, no retries beyond one |
| `normalise(raw)` | Payload | `signals`, `context`, `assertions` | Pure function |
| `key()` | — | Provider key | Stable identifier |

### 8.6 Verification requirement

No adapter is written against an assumed shape. Phase 2 begins with one manual request per provider, recorded in `docs/provider-shapes.md`. Assumptions from v1.1 §30.1 (A1–A8) are resolved there.

---

## 9. Risk scoring strategy

### 9.1 Two outputs

| Output | Question | Range |
|---|---|---|
| Risk score | How threatening is the evidence? | 0–100 |
| Confidence | How complete and corroborated is the evidence? | 0–1 + label |

They are never merged. A high score with low confidence is a valid, displayed state.

### 9.2 Signals

| Signal | Source | Applies to | Normalisation | Weight |
|---|---|---|---|---|
| `vt_detection_ratio` | VirusTotal | All four types | `(malicious + 0.5 × suspicious) / engines`, clamped 0–1 | 0.60 |
| `otx_pulse_pressure` | OTX | All four types | `min(1, log10(1 + pulse_count) / 2)` | 0.40 |

Weights derive from the v1.1 ratio (VT 0.45 : OTX 0.15 is 3:1; the two-provider model uses 0.60/0.40 to give OTX meaningful influence while keeping VT dominant). **Approved for V0.1 as provisional, explainable weights; they are not statistically validated.** They are stored with the assessment and can be tuned by changing one constant. The report and UI must describe them as a transparent design choice, not a calibrated probability or empirically validated model.

**Not scored:** country, ASN, open ports, VT community reputation, provider tags, ATT&CK presence, AI text (none in V0.1).

**Fallback scoring profile (only if G2 replaces OTX):** for IPs, normalise AbuseIPDB `abuseConfidenceScore / 100` as `abuse_confidence` and use the approved provisional 0.40 secondary weight alongside VT at 0.60. This is an explainable fallback mapping, not a statistically validated equivalence between OTX pulses and AbuseIPDB confidence. For domains, URLs, and hashes, only VT remains applicable and its available weight renormalises to 1.0. Record the active provider/scoring profile with each result; do not query AbuseIPDB for non-IP indicators.

### 9.3 Formula

```
score = round(100 × Σ(w_i × s_i) / Σw_i)   over available signals
```

- Both signals available: `0.60 × vt + 0.40 × otx`.
- One signal available: that signal's value, because the weight renormalises to 1.0.
- No signal: `score = null`, verdict `UNKNOWN`.

**Worked example:** VT 12 malicious + 5 suspicious of 72 → 0.201; OTX 3 pulses → 0.301.

```
0.60×0.201 + 0.40×0.301 = 0.1206 + 0.1204 = 0.2410 → 24 → LOW_RISK
```

If OTX were unavailable: score = 20 → LOW_RISK, with lower confidence and a missing-evidence entry.

### 9.4 Confidence

| Factor | Definition | Weight |
|---|---|---|
| Coverage | Available weight ÷ total applicable weight (0.60 + 0.40 = 1.0) | 0.50 |
| Agreement | `1 − 0.5 × abs(vt − otx)`; 0.6 when only one signal | 0.30 |
| Source quality | Weighted average: VT 0.9, OTX 0.6 (fallback AbuseIPDB 0.8) | 0.20 |

```
confidence = 0.50×coverage + 0.30×agreement + 0.20×source_quality
```

**Labels and caps**

| Condition | Label |
|---|---|
| ≥ 0.75 **and** ≥ 3 sources | HIGH — unreachable in V0.1 |
| 0.50–0.75 | MEDIUM |
| < 0.50 | LOW |
| Fewer than 3 sources | **Capped at MEDIUM** |
| Single source | Capped at MEDIUM |
| DEMO mode | Displayed as DEMO, never as a real confidence |

**This means V0.1 can never display HIGH confidence**, because it has at most two sources. That is intentional and is shown in the UI: *"Confidence MEDIUM — maximum for a two-source investigation."* It is a stronger honesty signal than an inflated label.

### 9.5 Verdict

| Score | Verdict |
|---|---|
| null | UNKNOWN |
| 0–19 | CLEAN |
| 20–39 | LOW_RISK |
| 40–59 | SUSPICIOUS |
| 60–79 | HIGH_RISK |
| 80–100 | CRITICAL |

`CLEAN` requires coverage ≥ 0.5 and at least one source with data; otherwise `UNKNOWN`. `PROVISIONAL` is applied when confidence is LOW or coverage < 0.5. `CLEAN` copy always states what was checked.

### 9.6 Explanation payload (stored per investigation)

```json
{
  "scoringVersion": "v0.1.0",
  "score": 24,
  "band": "LOW_RISK",
  "confidence": 0.94,
  "confidenceLabel": "MEDIUM",
  "sourceCount": 2,
  "breadthNote": "Evidence from 2 of 2 applicable sources. Confidence is capped at MEDIUM for a two-source investigation.",
  "factors": { "coverage": 1.0, "agreement": 0.95, "sourceQuality": 0.78 },
  "signals": [
    { "key": "vt_detection_ratio", "value": 0.201, "weight": 0.60, "contribution": 12.1, "provider": "virustotal" },
    { "key": "otx_pulse_pressure", "value": 0.301, "weight": 0.40, "contribution": 12.0, "provider": "otx" }
  ],
  "missing": [],
  "excluded": [{ "key": "country", "reason": "CONTEXT_ONLY" }]
}
```

Check: `0.50×1.00 + 0.30×0.95 + 0.20×0.78 = 0.94`, then capped to MEDIUM because only two sources contributed.

### 9.7 Anti-patterns forbidden

Zero-filling missing signals; treating coverage as risk; using country or ASN as evidence; letting a provider's own "risk score" replace normalisation; publishing an accuracy percentage without a labelled dataset.

---

## 10. MITRE strategy

### 10.1 Approach: curated seed + evidence-based mapping

| Component | Implementation | Effort |
|---|---|---|
| Technique reference | ~40 Enterprise techniques seeded from a JSON file into `attack_techniques` | 3 h |
| Tactic labelling | `tactics` text array on each technique | included |
| Mapping source | OTX pulse `attack_ids` for the queried IOC only | 2 h |
| Display | Technique cards with name, tactics, source pulse, date, MITRE link | 2 h |
| Empty state | "No ATT&CK techniques were asserted by the available sources." | included |

### 10.2 Rules

1. A technique is asserted **only** when a provider returns an explicit ATT&CK ID for this IOC.
2. No inference from malware names, tags, or categories.
3. No actor or campaign attribution.
4. Every mapping stores: technique ID, source (`OTX_PULSE`), source reference (pulse ID/name), confidence (`LOW`), assertion date.
5. Unknown IDs are dropped, not displayed as blanks.
6. Maximum 10 techniques per investigation, deduplicated.

### 10.3 Why not full STIX ingest

The v1.1 pipeline (download, hash, parse, link parents, sanity-check, version) costs 15–20 hours and adds no demonstration value over a curated set of the techniques the demo will actually show. The table shape is the same, so upgrading later is a data change, not a redesign.

### 10.4 Honesty requirements

- The panel is labelled **"Provider-asserted context — not independently verified."**
- Absence of mappings is displayed as absence, never as "no techniques used".
- With the initial provider set, ATT&CK coverage depends on OTX pulse data; after the approved fallback, curated mappings are heuristic and must be labelled that way.

---

## 11. Security requirements

These are **not** cuttable.

| # | Control | Implementation | Verification |
|---|---|---|---|
| S1 | Secrets server-side only | Provider keys, passphrase, and cookie-signing secret from server-side environment variables; never in the bundle; `.env.example` names only | Bundle scan and configuration review |
| S2 | No keys in logs or errors | Safe error mapping; redaction in logger | Log inspection |
| S3 | Input validation | Zod schema, type detection, length caps, scheme allowlist | Unit tests |
| S4 | Private-range rejection | Reject RFC1918, loopback, link-local, reserved | Unit tests |
| S5 | Rate limiting and brute-force protection | 10 investigations/10 min per IP; login capped at 5 attempts/15 min per IP | Integration test |
| S6 | Authentication | Single principal, no `users` table; signed cookie, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, 7-day expiry; `SESSION_SECRET` from environment variables; cookie carries no IOC, provider payload, or other sensitive application data | Bypass, cookie-attribute, expiry, signing-secret, and cookie-content checks |
| S7 | Ownership | One principal; all write routes require session | Anonymous request test |
| S8 | Safe errors | Problem+json with code; no stack traces to client | Error-path tests |
| S9 | Secure headers | CSP, `nosniff`, frame denial, referrer policy | Header test |
| S10 | CSRF | `SameSite=Lax` + Origin check on state-changing requests | Test |
| S11 | Database access | Prisma parameterised queries only | Code review |
| S12 | Sensitive data exposure | Full raw provider payloads are not persisted or returned; only normalized signals are retained | Provider result mapping and API projection contract test |
| S13 | Privacy disclosure | Data-sources page: what is sent to VT/OTX and when | Manual review |
| S14 | Deletion | Hard delete + tombstone without IOC value | Deletion test |
| S15 | Dependency safety | `npm audit` before submission; no unknown packages | Audit output |
| S16 | AI consent | **Not applicable** — AI is absent; re-activated if added | — |

**Approved secret and session boundary:** provider keys, passphrase, and cookie-signing secret remain in server-side environment variables. Login throttling is mandatory. The signed cookie has `HttpOnly`, `Secure`, and `SameSite=Lax`, expires after seven days, and contains authentication state only—never sensitive investigation or provider data.

### 11.1 Threat notes for the report

- The tool is an open proxy risk if deployed without auth; V0.1 requires a session for all investigation routes.
- Provider text is untrusted; React escapes it; no `dangerouslySetInnerHTML`.
- The tool never connects to an investigated IOC; no SSRF surface from URLs.
- Deletion leaves cache for at most 24 h; this is disclosed.

---

## 12. Demo strategy

### 12.1 Two modes

| Mode | Behaviour | Visual |
|---|---|---|
| LIVE | Real VT + OTX calls | Normal UI |
| DEMO | Mock adapter with deterministic fixtures | Persistent banner: **DEMO MODE — synthetic data, not live intelligence** |

`DEMO_MODE` is a server environment variable. The mode is returned by `GET /api/config` and stored on each investigation, so an exported or screenshotted result cannot be mistaken for live.

### 12.2 Demo fixtures

| Sample IOC | Scenario | Expected outcome |
|---|---|---|
| `185.220.101.1` | Malicious IP | VT detections + OTX pulses → HIGH_RISK 69, 2 of 2 sources, MEDIUM confidence (the cap) |
| `example.com` | Clean domain | 0 detections, 0 pulses → CLEAN 0, 2 of 2 sources, MEDIUM confidence |
| `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | EICAR test-file SHA-256 (harmless test string, not malware) | VT detections, OTX pulses → CRITICAL 89, 2 sources, MEDIUM confidence |
| `203.0.113.10` | Reserved documentation range (TEST-NET-3) | Rejected `422 PRIVATE_RANGE` before any provider call |
| `10.0.0.1` | Private range | Validation error, no provider call |
| `not-an-ioc` | Malformed | Validation error with guidance |

Demo values are deterministic in the mock adapter and were verified against the running application on 26 November 2026. The malicious IP uses a public address because reserved documentation ranges are correctly rejected by validation.

Fixtures are stored as JSON and loaded by the mock adapter. They are **clearly synthetic** and documented as such in the report.

### 12.3 Live demo reliability plan

| Risk | Mitigation |
|---|---|
| Provider outage | Demo script falls back to DEMO mode; both are rehearsed |
| VT rate limit | Warm the cache for the three demo IOCs 30 minutes before |
| Slow network | Local deployment; no cold start |
| Presentation machine failure | Screenshots + recorded backup video |
| Accidental live key exposure | Keys only in `.env` on the demo machine |

### 12.4 Demo script (6–8 minutes)

1. Show the About page: what the tool does and does not claim (30 s).
2. Investigate `185.220.101.1` live; narrate the validation and provider calls (2 min).
3. Read the score, then the breakdown: which signal contributed what (1.5 min).
4. Point at the missing-evidence panel and the confidence breadth note (1 min).
5. Show ATT&CK mappings and their source (45 s).
6. Open history, reopen the investigation, delete it (45 s).
7. Show an invalid IOC and a private-range rejection (30 s).
8. Close with limitations and future work (45 s).

### 12.5 What the demo must not do

- Claim accuracy percentages.
- Show mock data without the banner.
- Hide a failed provider; failures are part of the honesty story.
- Depend on a single network path.

---

## 13. Dated milestone schedule

### 13.1 Calendar

| Phase | Dates | Days | Hours | Deliverable |
|---|---|---|---|---|
| **P0** | 25–28 Nov | 4 | 8 | Scope freeze, environment plan, provider docs read, acceptance criteria agreed |
| **P1** | 29 Nov – 7 Dec | 9 | 30 | Backend skeleton, 6-table schema, validation, investigation flow with mock provider, auth |
| **P2** | 8–14 Dec | 7 | 28 | VT + OTX adapters, normalisation, cache, usage guard, failure handling, **gate 12 Dec** |
| **P3** | 15–19 Dec | 5 | 26 | Scoring, confidence, history API, ATT&CK seed + mapping, full API |
| **P4** | 20–24 Dec | 5 | 32 | Frontend: shell, search, result, history, ATT&CK panel, integration, polish |
| **P5** | 25–27 Dec | 3 | 16 | Testing, security checks, bug fixes, demo rehearsal (25 Dec light) |
| **P6** | 28–30 Dec | 3 | 18 | Report, PPT, screenshots, setup guide, demo script |
| **P7** | 31 Dec | 1 | 2 | Final checklist and submission |
| **Total** | | **37** | **160** | |

### 13.2 Daily expectations

| Phase | Average load | Note |
|---|---|---|
| P0 | 2 h/day | Reading, deciding, writing acceptance criteria |
| P1 | 3.3 h/day | Steady backend build |
| P2 | 4 h/day | Highest technical risk |
| P3 | 5.2 h/day | Scoring plus API completion |
| P4 | 6.4 h/day | **Peak week**; includes a weekend |
| P5 | 3.7 h/day planned, with up to 5 h held in reserve | About 11 h testing/demo work plus ~5 h unallocated fixes across 25–27 Dec |
| P6 | 6 h/day | Writing, screenshots, rehearsal |
| P7 | 2 h | Submit |

**Recommendation:** start the frontend shell during P3 evenings (2 h/day). This reduces P4 from ~6.4 h/day to ~5 h/day and protects the most schedule-sensitive phase.

### 13.3 Gates

| Gate | Date | Pass condition | If failed |
|---|---|---|---|
| G1 — Schema and validation | 7 Dec | Migration runs; valid/invalid IOC tests pass | Cut optional scope; simplify UI |
| G2 — Provider verification | **12 Dec** | One real response per provider, normalised; confirm OTX is viable across the required V0.1 types | If OTX is not viable, replace it with AbuseIPDB for IP only and use the curated ATT&CK mapping; record the reduced provider/type coverage and revise affected acceptance checks before proceeding |
| G3 — End-to-end API | 19 Dec | Create → collect → score → persist via HTTP | Drop filters, export, dashboard; simplify UI |
| G4 — UI integration | 23 Dec | Full workflow in the browser | Freeze features; manual demo only |
| G5 — Test and demo | 27 Dec | Core tests pass; demo rehearsed once | Cut Playwright; manual script |
| G6 — Submission package | 30 Dec | Report, PPT, code, setup guide complete | Submit with documented limitations |

### 13.4 Buffer

| Buffer | Where | Amount |
|---|---|---|
| Schedule slack | P5 includes 1 day of unallocated fixing time | ~5 h |
| Scope buffer | Tier C can be dropped at any gate | ~10 h |
| Content buffer | Report skeleton written from 20 Dec, not left to P6 | ~4 h |
| **Total effective buffer** | | **~19 h (12% of 160 h), embedded/recoverable within the schedule; not added to the 160 h total** |

The P5 allocation is 16 h: plan about 11 h of testing/demo work and keep about 5 h unallocated for fixes. The 19 h total combines this P5 slack, scope cuts that release up to ~10 h, and ~4 h recovered by drafting report content early; these are recovery mechanisms, not 19 additional work hours.

---

## 14. Critical path

```mermaid
flowchart LR
    A["Schema + validation"] --> B["VT adapter"]
    B --> C["OTX adapter"]
    C --> D["Scoring + confidence"]
    D --> E["Investigation API"]
    E --> F["Result page"]
    F --> G["History + delete"]
    G --> H["End-to-end test"]
    H --> I["Report + PPT"]
    I --> J["Submit"]
```

| Task | Why critical | Float |
|---|---|---|
| Schema and validation | Everything depends on the data shape | None |
| VirusTotal adapter | Primary signal; 60% of the score | None |
| OTX adapter | Second signal and ATT&CK source | 2 days (fallback exists) |
| Scoring | No result without it | None |
| Result page | The demonstration lives here | None |
| History + delete | Mandatory feature | 1 day |
| Report + PPT | Submission blockers | None after 28 Dec |

**Highest-risk link:** OTX normalisation. It is the only place where a provider shape assumption can invalidate both a signal and the ATT&CK feature.

---

## 15. Effort estimates

### 15.1 Three tiers

| Tier | Contents | Hours |
|---|---|---|
| **A — Minimum viable** | Core workflow, 2 providers, scoring, history, minimal ATT&CK, basic UI, auth, unit tests, report, PPT | **95–105** |
| **B — Expected** | Tier A + polished UI, ATT&CK panel, cache warm-up, integration tests, optional deployment | **+45** → **140–150** |
| **C — Optional** | Selected export, dashboard, filter, provider-page, and Playwright work | **+15** → **155–165** (range estimate) |

The bottom-up scheduled task list totals **160 h**. The feature-priority roll-up is 148 h Must + 15 h Should = 163 h; it assumes ~3 h of task reuse to fit the 160 h schedule. Its additional 10 h of Could items are outside the scheduled baseline, so including every Could item raises the simple task ceiling to **170 h**. Tier ranges are rough scope bands; use the bottom-up 160 h schedule for the submission baseline and treat 170 h as stretch work beyond the dated plan.

### 15.2 Reality check

| Available time | Hours over 36 days | Verdict |
|---|---|---|
| 3 h/day | ~108 | Tier A only; acceptable submission |
| 4 h/day | ~144 | Tier A + most of B |
| 5 h/day | ~180 | Full plan with buffer |
| 2 h/day | ~72 | **Not achievable**; reduce further or negotiate scope |

### 15.3 Task-level estimate (Tier A + B)

| Task | Hours |
|---|---|
| Planning, scope, acceptance criteria | 6 |
| Repo, tooling, CI | 5 |
| Schema + migrations | 6 |
| Validation + normalisation | 6 |
| Provider interface + mock | 5 |
| VirusTotal adapter | 7 |
| OTX adapter | 6 |
| Cache + usage guard | 5 |
| Failure handling | 5 |
| Scoring + confidence + explanation | 8 |
| Investigation API | 9 |
| ATT&CK seed + mapping | 7 |
| Auth | 5 |
| Frontend shell | 5 |
| Search + result page | 12 |
| History + delete | 6 |
| Security hardening | 5 |
| Demo mode + fixtures | 4 |
| Tests | 12 |
| Deployment (optional) | 4 |
| Report | 16 |
| PPT | 6 |
| Setup docs + demo script | 4 |
| Integration and debugging buffer | 6 |
| **Total** | **160** |

### 15.4 Tasks that must not be cut

Schema, validation, VT adapter, scoring, result page, history, delete, auth, error handling, report, PPT.

### 15.5 Tasks that can be reduced

ATT&CK depth (40 → 20 techniques), UI polish, test count, filters, deployment, export.

### 15.6 Weekly checkpoints

| Date | Checkpoint | Expected state |
|---|---|---|
| 28 Nov | Scope frozen | Plan approved, acceptance criteria written |
| 7 Dec | G1 | Schema + validation + mock flow working |
| 12 Dec | **G2** | OTX viability decided; initial providers verified or the documented AbuseIPDB fallback is selected |
| 19 Dec | G3 | API complete, scoring works |
| 23 Dec | G4 | Browser workflow complete |
| 27 Dec | G5 | Tests pass, demo rehearsed |
| 30 Dec | G6 | Package complete |
| 31 Dec | Submit | — |

---

## 16. Risk register

| ID | Risk | Likelihood | Impact | Trigger | Mitigation |
|---|---|---|---|---|---|
| R1 | OTX response shape differs from assumption | Medium | High | G2 fails | AbuseIPDB fallback; curated ATT&CK |
| R2 | VirusTotal quota exhausted during demo | Medium | High | 429s | Cache warm-up; DEMO fallback |
| R3 | Frontend takes longer than 5 days | High | High | G4 slip | Start UI in P3; cut filters/export |
| R4 | Scoring produces misleading results | Low | High | Fixture mismatch | Renormalisation; boundary tests |
| R5 | Report left too late | Medium | High | P6 overload | Skeleton from 20 Dec |
| R6 | Provider terms change | Low | Medium | API error | Adapter abstraction; documented limits |
| R7 | Local environment issues (Postgres) | Medium | Medium | Setup failure | Neon dev branch; documented setup |
| R8 | Auth blocks the demo | Low | Medium | Login failure | Rehearse login; documented passphrase |
| R9 | Scope creep (graph, AI, dashboard) | High | High | New feature discussion | §5 is the contract; cut-off dates |
| R10 | Illness or college workload spike | Medium | High | Missed checkpoint | 19 h buffer; Tier C drop |
| R11 | Dependency breakage | Low | Medium | Build fails | Lockfile; no upgrades after 20 Dec |
| R12 | Data loss (deleted database) | Low | High | Empty history | Neon backups; seed script |
| R13 | Christmas disruption | High | Medium | 25 Dec | 25 Dec planned light (about 2 h); 26-27 Dec carry the testing load |
| R14 | Demo machine failure | Low | High | Crash | Backup video + screenshots |

---

## 17. Feature cut-off dates

| Date | Freeze | Meaning |
|---|---|---|
| **12 Dec** | Provider scope | No third provider; OTX verified or replaced |
| **14 Dec** | Data model | No schema changes except bug fixes |
| **19 Dec** | Backend features | No new endpoints or fields |
| **23 Dec** | UI features | No new screens or components |
| **27 Dec** | Code | Bug fixes only; no refactoring, no dependency changes |
| **29 Dec** | Content | Report and PPT numbers, screenshots final |
| **30 Dec 18:00** | Package | Files frozen; only submission upload remains |
| **31 Dec** | Submission | — |

**After 27 December:** no new features, no architectural changes, no dependency upgrades, no "quick refactors". Fix only what blocks the demonstration or the report.

---

## 18. Acceptance criteria

### 18.1 Input and validation

| # | Criterion | Test |
|---|---|---|
| AC-01 | A valid IPv4 is accepted and typed as IP | Submit `185.220.101.1` → 201 |
| AC-02 | A valid domain is accepted and normalised to lowercase | `EXAMPLE.COM.` → `example.com` |
| AC-03 | A valid URL is accepted; credentials and fragment stripped | `https://u:p@example.com/x#y` → `https://example.com/x` |
| AC-04 | A SHA-256 hash is accepted | 64 hex chars → 201 |
| AC-05 | A private or reserved IP is rejected with a clear reason | `10.0.0.1` and `203.0.113.10` → 422 `PRIVATE_RANGE` |
| AC-06 | An email address is rejected with the V0.1 scope message | `a@b.com` → 422 `UNSUPPORTED_IOC_TYPE` |
| AC-07 | Malformed input returns a field-level error | `not-an-ioc` → 422 with detail |
| AC-08 | Oversized input is rejected before any provider call | 5,000 chars → 422 |

### 18.2 Collection and evidence

| # | Criterion | Test |
|---|---|---|
| AC-10 | With the approved initial provider set, both VT and OTX are queried for an IP | Two `provider_results` rows; after the documented fallback, VT + AbuseIPDB for IP |
| AC-11 | A domain query never calls AbuseIPDB; it uses OTX while the initial provider set is active and VT alone after the documented IP-only fallback | Two rows initially; one VT row after fallback; no AbuseIPDB |
| AC-12 | A provider timeout yields `PARTIAL`, not a crash | Fault injection |
| AC-13 | A rate-limited provider is recorded with a reason | Simulated 429 |
| AC-14 | Missing data is listed, not scored as zero | Fixture with the secondary provider absent (OTX initially; AbuseIPDB if fallback is active) |
| AC-15 | Full raw provider payloads are not persisted or returned; saved provider results contain normalized signals only | Provider persistence mapping and API response projection inspection |
| AC-16 | Each result carries provider attribution | UI and API check |
| AC-17 | Synchronous V0.1 exposes no job-cancellation feature or cancellation endpoint | API contract inspection |

### 18.3 Scoring

| # | Criterion | Test |
|---|---|---|
| AC-20 | Score is 0–100 and deterministic | Same fixture twice → same score |
| AC-21 | Contributions sum to the score within rounding | Breakdown check |
| AC-22 | Missing signal renormalises weights | One-provider fixture |
| AC-23 | Boundary bands are correct | 19/20, 39/40, 59/60, 79/80 |
| AC-24 | No evidence from any configured, applicable provider yields `UNKNOWN`, never `CLEAN` | All applicable providers empty |
| AC-25 | Confidence is capped at MEDIUM with fewer than 3 sources | Two-source fixture |
| AC-26 | Breadth note states the source count | UI and API |
| AC-27 | `PROVISIONAL` appears when coverage < 0.5 | Single-source fixture |
| AC-28 | Scoring version is stored | Database and API |

### 18.4 History and deletion

| # | Criterion | Test |
|---|---|---|
| AC-30 | Completed investigations appear in history | List endpoint |
| AC-31 | An investigation can be reopened by ID | Detail endpoint |
| AC-32 | Deletion removes the investigation and its results | 204 + DB check |
| AC-33 | Deletion leaves `provider_cache` intact | DB check |
| AC-34 | Deletion writes a tombstone with no IOC value | Audit row inspection |
| AC-35 | Anonymous access to history is rejected | 401 |

### 18.5 ATT&CK

| # | Criterion | Test |
|---|---|---|
| AC-40 | With OTX active, a technique asserted by OTX is displayed with source and date; after fallback, curated mappings are labelled as heuristic | Provider fixture or curated mapping fixture |
| AC-41 | An unknown technique ID is not displayed as a blank | Fixture |
| AC-42 | No technique is presented as provider-asserted unless a provider asserts it; curated fallback mappings are separately labelled heuristic | Empty-source and fallback fixtures |
| AC-43 | The panel states that mappings are provider-asserted | UI check |

### 18.6 Security

| # | Criterion | Test |
|---|---|---|
| AC-50 | No provider key appears in the client bundle | Bundle scan |
| AC-51 | No key appears in logs or error responses | Log inspection |
| AC-52 | Rate limiting returns 429 with `Retry-After` | Burst test |
| AC-53 | State-changing requests without a session are rejected | Anonymous POST |
| AC-54 | Error responses contain no stack trace | Error-path tests |
| AC-55 | Security headers are present | Header check |
| AC-56 | Deletion requires a session | Anonymous DELETE |
| AC-57 | Login is rate-limited; cookie is signed, uses `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, expires after 7 days, uses `SESSION_SECRET` from environment variables, and carries no sensitive investigation/provider data | Failed-login throttle; inspect cookie attributes, expiry, secret configuration, and contents |

### 18.7 Demo and reliability

| # | Criterion | Test |
|---|---|---|
| AC-60 | DEMO mode works with no API keys | Unset keys, run fixtures |
| AC-61 | DEMO results carry a persistent badge and `dataMode` | UI and API |
| AC-62 | LIVE mode never falls back to mock silently | Code review |
| AC-63 | The app starts from a clean checkout using the setup guide | Fresh-clone test |
| AC-64 | The demo completes in under 8 minutes | Rehearsal timing |

---

## 19. End-to-end demo test

The final acceptance test, performed manually and recorded:

| Step | Action | Expected |
|---|---|---|
| 1 | Open the app and log in | Session established; search visible |
| 2 | Submit `185.220.101.1` | Accepted; investigation runs |
| 3 | Wait for completion | Result page within 12 s, or a clear timeout message |
| 4 | Confirm provider data | Initial profile: VT and OTX shown with statuses/timestamps; fallback profile: VT + AbuseIPDB for IP, VT alone for non-IP |
| 5 | Confirm normalised evidence | Two named signals with values |
| 6 | Read the score | 0–100, band, confidence, breadth note |
| 7 | Open the explanation | Each contribution with weight and provider |
| 8 | Check coverage | "2 of 2 applicable sources" and any missing entries |
| 9 | Check ATT&CK | Techniques with source and date, or explicit empty state |
| 10 | Return to history | The investigation is listed |
| 11 | Reopen it | Identical result, same scoring version |
| 12 | Delete it | Gone from history; tombstone written; cache intact |
| 13 | Submit `10.0.0.1` and `203.0.113.10` | 422 `PRIVATE_RANGE` with a clear reason; no provider call |
| 14 | Stop the network and submit a valid IOC | Graceful `PARTIAL`/error, no crash |
| 15 | Switch to DEMO mode and repeat step 2 | Result appears with the DEMO banner |

**Pass condition:** all 15 steps complete without a crash, and every failure is explained in the UI.

---

## 20. Report plan

### 20.1 Structure (30–40 pages)

| # | Section | Content | Evidence | Draft by |
|---|---|---|---|---|
| 1 | Title page | Title, name, institution, date, version | — | 28 Dec |
| 2 | Abstract | 200 words: problem, approach, result, limitation | — | 28 Dec |
| 3 | Problem statement | Why scattered free lookups fail | — | 20 Dec |
| 4 | Motivation | Student/hobbyist defender context | — | 20 Dec |
| 5 | Objectives | Numbered, measurable | — | 20 Dec |
| 6 | Scope | V0.1 in/out, explicit exclusions | §3, §5 | 20 Dec |
| 7 | Background | CTI concepts, IOC types, ATT&CK, confidence vs risk | Citations | 21 Dec |
| 8 | System architecture | Diagram, modules, data flow | §6 | 22 Dec |
| 9 | Methodology | Provider selection, normalisation, scoring model | §8, §9 | 23 Dec |
| 10 | Technology stack | Choices and trade-offs | §6 | 23 Dec |
| 11 | Implementation | What was built, with screenshots | Screenshots | 26 Dec |
| 12 | Testing | Test types, counts, results | Test output | 27 Dec |
| 13 | Results | Demonstration outputs, sample investigations | Screenshots | 27 Dec |
| 14 | Limitations | One or two sources depending on provider path, MEDIUM cap, no AI/graph, provider-asserted or curated heuristic ATT&CK | §5, §9 | 27 Dec |
| 15 | Future scope | Deferred features and why | §5 | 27 Dec |
| 16 | Conclusion | What was achieved, honestly | — | 28 Dec |
| 17 | References | Provider docs, ATT&CK, frameworks | — | 28 Dec |
| 18 | Appendix | Setup, API summary, test record | — | 28 Dec |

### 20.2 Rules

- **Do not invent results.** Numbers come from actual test runs; screenshots come from the running app.
- Write the skeleton early (from 20 Dec) and fill sections as features complete.
- Every claim about a provider must match the verified reality in §8.
- State limitations before a reviewer finds them.
- Use the same terminology as the UI.

### 20.3 Report risks

| Risk | Mitigation |
|---|---|
| Left to the last two days | Skeleton from 20 Dec; 30 min per completed feature |
| Screenshots missing | Capture during P5, not P6 |
| Results overstated | Use only recorded outputs |
| Inconsistent numbers | Single source of truth: the app's own output |

---

## 21. PPT plan

### 21.1 Structure (13 slides)

| # | Slide | Content |
|---|---|---|
| 1 | Title | Project name, name, institution, date |
| 2 | Problem | Scattered lookups, no record, no explanation |
| 3 | Objectives | Four measurable objectives |
| 4 | Existing approach | Manual checking; enterprise tools out of reach |
| 5 | Proposed system | One IOC in, explained verdict out |
| 6 | Architecture | One diagram, three layers |
| 7 | Workflow | Input → validate → collect → score → explain → save |
| 8 | Technology stack | Six logos, one line each |
| 9 | Key features | Explainable score, confidence, ATT&CK, history |
| 10 | Demonstration | Three screenshots with captions |
| 11 | Testing | Test counts and what was verified |
| 12 | Limitations | One or two sources depending on provider path, MEDIUM cap, no AI |
| 13 | Future scope and conclusion | Deferred features; closing statement |

### 21.2 Design rules

- One idea per slide; maximum six bullets.
- Screenshots at readable size, cropped to the relevant area.
- Consistent colour and font; no clip art.
- Speaker notes for every slide.
- Rehearse to 8–10 minutes.

### 21.3 Timing

| Date | Task |
|---|---|
| 26 Dec | Outline and screenshots |
| 28 Dec | Slides drafted |
| 29 Dec | Design pass and notes |
| 30 Dec | Rehearsal and export PDF backup |

---

## 22. Submission checklist

See the companion file `ThreatIntel-Hub-Submission-Checklist.md` for the working checklist. Summary:

| Category | Required |
|---|---|
| Code | Repository, README, `.env.example`, lockfile, no secrets |
| Database | Migration files, seed script, sample data |
| Tests | Test command, output, coverage summary, manual record |
| Report | PDF, 30–40 pages, all sections |
| PPT | PPTX + PDF backup, 13 slides |
| Demo | Script, backup video, screenshots |
| Setup | Fresh-clone instructions verified |
| Submission | Correct naming, portal upload, receipt |

---

## 23. Contingency strategy

### 23.1 Status levels

| Level | Condition | Action |
|---|---|---|
| **Green** | On schedule at each gate | Continue as planned |
| **Amber** | 1–2 days behind at a gate | Drop Tier C; simplify UI; skip deployment |
| **Red** | 3+ days behind at G3 or G4 | Protect the core workflow; reduce depth everywhere else |

### 23.2 Amber cuts (in order)

1. Drop JSON export.
2. Drop dashboard counters.
3. Drop history filters and pagination (show latest 50).
4. Drop provider status page.
5. Drop public deployment; demo locally.
6. Drop Playwright; use the manual script.

### 23.3 Red cuts (in order)

1. ATT&CK: 40 → 20 techniques; static panel only.
2. UI: three pages (search, result, history) plus About.
3. History: single list, no detail page beyond the result view.
4. Tests: unit only for validation and scoring.
5. Report: 20 pages minimum; PPT: 10 slides.

### 23.4 Emergency fallback

If the workflow is not working by **23 December**, the submission becomes:

- LIVE mode disabled, DEMO mode only,
- documented as a functional prototype with synthetic data,
- report states the limitation clearly,
- demo shows the complete workflow on fixtures.

This is a weaker submission but still a working application. It must be a conscious decision recorded on 23 Dec, not a discovery on 30 Dec.

### 23.5 What is never cut

Authentication, input validation, secret management, safe errors, the explainable score, the report, the PPT.

---

## 24. Traceability back to approved v1.1 decisions

| Decision | V0.1 status | How | Approval needed? |
|---|---|---|---|
| **D19** 15% contingency | **Superseded for V0.1; approved 25 Nov 2026** | Replaced by date-based buffer (~19 h) and tiered scope | No — approved |
| **D20** cache independent of deletion | **Preserved** | `provider_cache` has no FK; deletion never touches it; 24 h max TTL | No |
| **D21** breadth note + MEDIUM cap | **Preserved** | Applied; V0.1 is always ≤ MEDIUM | No |
| **D22** AI consent | **Not applicable** | AI absent; if added, the v1.1 consent model applies | No |
| **D23** email deferred | **Preserved** | `422` with scope message | No |
| **D24** public status vs private quota | **Preserved** | Status only; no quota endpoint in V0.1 | No |
| **D25** cancellation | **Deferred; approved 25 Nov 2026** | Synchronous request has nothing to cancel | No — approved |
| **D26** dashboard/SSE/Markdown deferred | **Preserved and extended** | All three out | No |
| **D27** hard delete + tombstone | **Preserved** | Hard delete; tombstone without IOC | No |
| **D28** seeded owner | **Simplified; approved 25 Nov 2026** | Single principal, no `users` table; signed cookie with `HttpOnly`, `Secure`, `SameSite=Lax`, 7-day expiry; signing secret in environment; brute-force protection; no sensitive cookie payload | No — approved |

### 24.1 Architecture preservation

| v1.1 element | V0.1 |
|---|---|
| Modular monolith | Preserved |
| Fastify + TypeScript | Preserved |
| PostgreSQL + Prisma | Preserved |
| Provider capability matrix | Preserved |
| Explainable, versioned scoring | Preserved |
| Provider abstraction | Preserved |
| Depth-1 graph | Deferred |
| ATT&CK STIX ingest | Simplified to curated seed |
| AI advisory | Deferred |
| DEMO/PRIVATE modes | Simplified to one deployment + `DEMO_MODE` |

### 24.2 Approved deviations

1. **D19 replaced** by a date-based buffer and tiered scope.
2. **D25 deferred** because V0.1 is synchronous.
3. **D28 simplified** to a single principal with a signed cookie and no `users` table.

### 24.3 Five remaining decisions approved 25 November 2026

| Decision | Approved position | Where applied |
|---|---|---|
| 1. D19 schedule buffer | Replace the original 15% contingency with the deadline-driven schedule buffer | §§1.1, 13.4, 15.2 |
| 2. D25 cancellation | Defer cancellation because synchronous V0.1 has no queued job to cancel | §§6.2, 18.2 AC-17, 24 |
| 3. D28 authentication/security | Single principal without a `users` table; signed cookie with secure attributes and 7-day expiry; signing secret in environment variables; brute-force protection; no sensitive cookie payload | §§6.2, 11, 18.6 AC-57 |
| 4. Risk weights | VT 0.60 / OTX 0.40, provisional and explainable; not statistically validated | §§9.2–9.3; scoring acceptance criteria |
| 5. Initial providers and fallback | VirusTotal + OTX initially; switch OTX to AbuseIPDB at the 12 Dec gate if OTX is not viable, with reduced coverage and curated ATT&CK documented | §§3.2, 8.2–8.3, 13.3, 18.2 |

The five approvals above updated the planning baseline. The owner first authorized a bounded P0/M0 kickoff, then explicitly authorized application implementation on 25 November 2026. The current authorization covers implementation within the frozen V0.1 scope. Provider API calls remain gated to P2; no database provisioning or secret handling is performed on the owner's behalf. The original v1.1 and v1.0 planning reports remain preserved.

---

## 25. Explicit implementation authorization status

| Item | Status |
|---|---|
| Planning document | **Complete (this file)** |
| Implementation authorization | **Owner authorized implementation on 25 Nov 2026** |
| M0/P0 status | **Implementation started; Neon branch provisioning remains pending** |
| Code written | **Backend foundation in progress** |
| Repository created | **Yes; initialized locally** |
| Dependencies installed | **Yes; package lock generated** |
| Database created | **No** |
| Provider API called | **No** |
| Servers started | **No** |

**Implementation is authorized.** Provider API calls remain gated to P2; Neon provisioning and migrations are pending the owner's database setup.

---

### 25.1 P0 kickoff record - 25 November 2026

| P0 item | Actual result | Evidence / status |
|---|---|---|
| Frozen plan and checklist reviewed | Scope, milestones, acceptance criteria, controls, risks, and P0 tasks reviewed | This plan and checklist; original reports preserved |
| Workspace and repository baseline | Directory contains the two original reports and the plan/checklist; no Git metadata exists | Directory inspection; Git reports not a repository |
| Scope and exclusions | V0.1 scope and exclusions confirmed; no scope changes | Plan sections 3 and 5 |
| Acceptance criteria tracker | Checklist section 9 contains all 48 unique AC IDs from plan section 18 | ID comparison; all matched |
| Report outline | Created with 18 headings | `ThreatIntel-Hub-Project-Report-Outline.md` |
| Presentation outline | Created with 13 planned slide titles | `ThreatIntel-Hub-Presentation-Outline.md` |
| Demo script | Drafted from section 12.4; not rehearsed | `ThreatIntel-Hub-Demo-Script.md` |
| Provider documentation | VirusTotal API v3 overview and Getting Started; OTX DirectConnect API and official OTX SDK guidance read | Links in checklist; no provider calls made |
| Environment and tooling | Neon development branch selected; local PostgreSQL tools not found; Node.js v24.11.1 and npm 11.6.2 recorded; npm selected | `README.md`; Neon branch not provisioned |
| Risk review | R1 (OTX response shape) and R3 (frontend schedule) acknowledged | Plan section 16 |
| Provider accounts and keys | Owner confirmed VirusTotal and OTX accounts/keys are available; no secret values accessed or recorded | Key storage in password manager still to confirm |
| Git/repository, code, dependencies, provider calls | Git initialized; strict TypeScript/Fastify backend, Prisma schema/migration, auth, validation, scoring, synthetic DEMO collector, and initial UI authored; dependencies installed; build passes; no provider calls | Neon branch remains unprovisioned; app not yet run against a database |
| Actual hours | Not reliably tracked; no estimate backfilled | Track prospectively |

**P0 exit:** Scope, acceptance criteria, documentation, tooling record, and environment choice are in place. Owner reports VT and OTX keys are available; secure storage remains unconfirmed and the Neon branch is not provisioned. Implementation has started without provider calls.

**Next step:** Store the available provider keys in a password manager, provision the selected Neon development branch, and add its connection string only to local `.env`. Continue backend implementation while those prerequisites remain pending; make no provider calls before P2.

## Appendix A — Daily checkpoint template

| Date | Planned | Done | Blocked by | Next |
|---|---|---|---|---|
| | | | | |

## Appendix B — Definition of done for V0.1

1. The 15-step end-to-end test passes.
2. Every mandatory acceptance criterion in §18 passes or is documented as a known limitation.
3. The app runs from a clean checkout using only the setup guide.
4. No secret is committed.
5. The report and PPT are complete and consistent with the app.
6. The demo has been rehearsed twice, including the fallback path.

## Appendix C — Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A1 | ~4.5 focused hours per day are available | Cut to Tier A |
| A2 | VirusTotal and OTX remain free for non-commercial use | Fallback to AbuseIPDB; document |
| A3 | OTX returns `attack_ids` per pulse | Curated heuristic mapping |
| A4 | A local demo is acceptable | Add deployment in P6 |
| A5 | The college accepts a V0.1 scope with documented limitations | Re-negotiate scope immediately |
| A6 | No extension is available | Protect the 30 Dec package freeze |

---

*End of plan. Implementation is authorized and underway; Neon database verification and provider calls remain pending their planned gates.*
