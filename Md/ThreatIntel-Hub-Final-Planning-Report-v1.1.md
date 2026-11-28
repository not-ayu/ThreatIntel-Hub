# ThreatIntel Hub — Final Planning Report v1.1

| Field | Value |
|---|---|
| Document | Final consolidated planning report |
| Version | **1.1 (Final)** |
| Date | 25 November 2026 |
| Status | **Planning only — awaiting architectural approval. No implementation started.** |
| Supersedes | `ThreatIntel-Hub-Technical-Planning-Report.md` (v1.0), which is preserved unmodified |
| Approved inputs | Blueprint suite (Phased, Refined v1.0, Complete v3.0), v1.0 planning report, v1.1 correction review, decisions **D19–D28** |
| Audience | Project owner, academic reviewer, future implementing developer or coding agent |

> **Execution boundary.** This document is a plan. No application code was written, no packages installed, no database created, no service started, and no provider API was called. Every statement about provider behaviour, cost, or quota is labelled as verified, observed, assumed, or unverified. Nothing here is a claim of implemented progress.

---

## Document control

### Change summary versus v1.0

| # | Change | Reason |
|---|---|---|
| 1 | Effort restated as **180–230 h base → 186–240 h after D25 → 214–276 h with 15% contingency** | v1.0 contained three conflicting figures; D19 mandates transparent contingency |
| 2 | `users` and `sessions` promoted into V1; single seeded owner account | `owner_id` previously referenced a table that did not exist (D28) |
| 3 | Provider cache explicitly excluded from investigation deletion; max TTL + manual purge added | v1.0 described deleting cache "tied to" an investigation, which the schema cannot express (D20) |
| 4 | Provider status separated from quota visibility | Public endpoint previously exposed account-specific usage (D24) |
| 5 | AI consent model added: deployment-wide grant + per-investigation override | No consent or disclosure existed (D22) |
| 6 | Email IOC formally deferred to V1.1; objective restated | v1.0 excluded email in scope but still promised "any indicator" (D23) |
| 7 | Job cancellation added to V1 with full state and race-condition rules | FR-17 previously had no endpoint and no acceptance criterion (D25) |
| 8 | Confidence capped at MEDIUM below three contributing sources; source-breadth note added | Two-source domain verdicts could report HIGH confidence (D21) |
| 9 | Hard delete + non-sensitive audit tombstone specified | `deleted_at` contradicted the hard-delete promise (D27) |
| 10 | Dashboard, SSE, and Markdown export moved explicitly to V1.1 | §28.3 previously listed them as V1 "should ship" (D26) |
| 11 | 17-table schema with full FK and delete-behaviour matrix | FKs, ownership, and raw-payload storage were undefined |
| 12 | Assumption register and capability-verification status added | Provider field shapes were presented as fact |
| 13 | V1 feature traceability matrix added (feature → API → table → control → acceptance criterion) | Five features lacked endpoints or acceptance criteria |

### Labelling conventions

| Label | Meaning |
|---|---|
| **Verified** | Confirmed against primary vendor documentation on the date shown |
| **Observed** | Seen in practice, not contractually guaranteed |
| **Assumption** | Planning assumption; must be confirmed before the dependent work starts |
| **Requires verification** | Known unknown with a named verification step |
| **Proposed** | Recommended design not yet exercised or confirmed |
| **Deferred** | Explicitly outside V1 |

### Planned versus implemented

Every capability in this report is **planned**. There is no implemented behaviour, because no implementation exists. Where a section describes runtime behaviour, it describes the **specified** behaviour that an implementation must satisfy and that acceptance criteria will test.

---

## Table of contents

1. [Executive Summary](#1-executive-summary)
2. [Product Vision and Objectives](#2-product-vision-and-objectives)
3. [Problem Statement and Target Users](#3-problem-statement-and-target-users)
4. [Functional Requirements](#4-functional-requirements)
5. [Explicit V1 Scope](#5-explicit-v1-scope)
6. [Explicit V1.1 Deferred Scope](#6-explicit-v11-deferred-scope)
7. [Non-Functional Requirements](#7-non-functional-requirements)
8. [System Architecture](#8-system-architecture)
9. [Component and Module Responsibilities](#9-component-and-module-responsibilities)
10. [Technology Stack and Rationale](#10-technology-stack-and-rationale)
11. [Data Model and Ownership](#11-data-model-and-ownership)
12. [IOC Investigation Lifecycle](#12-ioc-investigation-lifecycle)
13. [Provider Integration Architecture](#13-provider-integration-architecture)
14. [Async Job Processing and Cancellation](#14-async-job-processing-and-cancellation)
15. [Risk Scoring and Confidence Model](#15-risk-scoring-and-confidence-model)
16. [MITRE ATT&CK Integration](#16-mitre-attck-integration)
17. [Relationship Graph Design](#17-relationship-graph-design)
18. [AI Integration and Consent Model](#18-ai-integration-and-consent-model)
19. [Authentication and Authorization](#19-authentication-and-authorization)
20. [Security and Privacy Architecture](#20-security-and-privacy-architecture)
21. [Investigation Deletion and Cache Retention](#21-investigation-deletion-and-cache-retention)
22. [Provider Quotas, Rate Limits, and Failure Handling](#22-provider-quotas-rate-limits-and-failure-handling)
23. [API Design and Endpoint Planning](#23-api-design-and-endpoint-planning)
24. [UI and User Experience Planning](#24-ui-and-user-experience-planning)
25. [DEMO and PRIVATE Deployment Modes](#25-demo-and-private-deployment-modes)
26. [Logging, Monitoring, and Auditability](#26-logging-monitoring-and-auditability)
27. [Testing and Quality Strategy](#27-testing-and-quality-strategy)
28. [Milestones and Implementation Roadmap](#28-milestones-and-implementation-roadmap)
29. [Effort and Cost Estimates](#29-effort-and-cost-estimates)
30. [Risks, Assumptions, and Mitigations](#30-risks-assumptions-and-mitigations)
31. [Future Enhancements](#31-future-enhancements)
32. [Approved Decision Register D19–D28](#32-approved-decision-register-d19d28)
33. [Final Architecture Consistency Checklist](#33-final-architecture-consistency-checklist)
34. [Implementation Readiness Assessment](#34-implementation-readiness-assessment)

---

## 1. Executive Summary

### 1.1 What this document is

The single authoritative plan for **ThreatIntel Hub**: a defensive cyber-threat-intelligence platform that accepts one indicator of compromise, consults a small set of free threat-intelligence providers, and returns an explained, versioned, reproducible assessment.

This version consolidates the blueprint suite, the v1.0 planning report, the v1.1 correction review, and ten approved decisions (D19–D28) into one internally consistent specification. Where earlier documents disagreed, this document states the resolution and the reason.

### 1.2 The product in one paragraph

A user submits an IPv4 address, IPv6 address, domain, URL, or file hash. The system validates and normalises it, checks a shared provider cache, and — on a cache miss — queues an asynchronous investigation. A worker collects evidence from VirusTotal, AbuseIPDB, AlienVault OTX, and IPinfo Lite according to a capability matrix, normalises each response into named signals, and computes two separate outputs: a **risk score** (how threatening the evidence is) and a **confidence score** (how complete and corroborated the evidence is). The result includes a full contribution breakdown, an explicit list of what could not be checked, MITRE ATT&CK techniques asserted by sources with provenance, a bounded depth-1 relationship graph, and an optional AI narrative that is advisory only and can never alter the score or verdict.

### 1.3 Why the architecture is shaped this way

Five constraints drive every decision:

1. **Free-tier quotas are small and uneven.** VirusTotal allows 4 requests/minute and 500/day. Parallel fan-out is impossible; caching and pacing are mandatory.
2. **Provider latency exceeds comfortable request timeouts.** A multi-provider investigation cannot complete inside one HTTP request on a free PaaS. Work must be asynchronous.
3. **Missing data must not be read as safety.** A fixed weighted sum that treats absent evidence as zero pushes malicious indicators toward "clean". The scoring model renormalises over available signals and reports gaps as reduced confidence.
4. **Explainability is the product.** Every point of the score must be attributable to a named signal from a named source, under a recorded model version.
5. **One developer, one deployable, near-zero budget.** A modular monolith with PostgreSQL is the smallest architecture that satisfies the requirements without introducing services the owner would have to operate.

### 1.4 Scope at a glance

| In V1 | Deferred to V1.1 |
|---|---|
| IPv4, IPv6, domain, URL, MD5, SHA-1, SHA-256 | **Email indicators** |
| VirusTotal, AbuseIPDB, OTX, IPinfo Lite, Mock | URLhaus signal, Shodan enrichment |
| Async investigation with polling and cancellation | SSE live updates |
| Renormalised explainable scoring with confidence caps | Advanced dashboard and trend analytics |
| Full ATT&CK Enterprise ingest with provenance | Analyst ATT&CK tagging, Navigator export |
| Depth-1 relationship graph | Depth-2 graph |
| Optional AI with consent, advisory only | Multi-user, OAuth, per-user quotas |
| History, search, JSON export | Markdown export |
| Hard delete with audit tombstone | — |
| DEMO and PRIVATE modes, single owner account | Role separation beyond OWNER/ADMIN |

### 1.5 Effort and cost, stated honestly

| Item | Figure | Basis |
|---|---|---|
| Original milestone sum | **180–230 h** | Bottom-up, M0–M7 |
| D25 cancellation addition | **+6–10 h** | New V1 scope |
| Revised base | **186–240 h** | Sum of the two |
| 15% contingency (D19) | **+28–36 h** | 15% of revised base |
| **Contingency-adjusted total** | **214–276 h** | Rounded |
| Calendar, part-time 12–15 h/week | **15–23 weeks** | Contingency-adjusted |
| Calendar, full-time 40 h/week | **6–7 weeks** | Contingency-adjusted |
| Reliable hosting estimate | **~$5–9/month** | Railway Hobby + domain; Neon free |
| Strict-free hosting | **$0 possible, not guaranteed** | Cold starts; free-tier terms can change |

These are **estimates**, not commitments. They assume one developer with existing web experience, focused hours, and no major rework. Provider access is not guaranteed: free tiers can change without notice.

### 1.6 What approval means

Approval accepts the architecture, the V1/V1.1 boundary, and the ten decisions in §32. It does not authorise implementation; a separate, explicit instruction is required to begin M0.

---

## 2. Product Vision and Objectives

### 2.1 Vision

> **Give me one indicator and I will tell you what the free sources actually said, how much of the picture I could see, and why I reached this verdict — and I will never pretend missing data means safe.**

### 2.2 Objectives

| ID | Objective | Measure of success |
|---|---|---|
| O1 | One input, one explained answer | A user completes an investigation without visiting another site |
| O2 | Every point of the score is attributable | A reviewer can recompute the score by hand from displayed signals |
| O3 | Missing evidence is visible, not hidden | Every result lists what was checked and what was not |
| O4 | Results are reproducible | A stored assessment re-explains identically under its recorded model version |
| O5 | Failure degrades, never breaks | One provider failing still produces a usable, labelled result |
| O6 | The tool is safe to expose | No scanning, no fetching, no connecting to any indicator |
| O7 | The project is defensible | Claims match verified reality; limitations are documented |
| O8 | A student can build and operate it | One deployable, free tiers, no infrastructure to maintain |

### 2.3 The promise, precisely stated

The product promises **network and file indicators** — IPv4, IPv6, domain, URL, and file hashes — not "any indicator". Email addresses are explicitly out of V1 scope (D23) because no free provider offers reliable email reputation on acceptable terms. Stating the boundary is part of the promise, not a weakness in it.

### 2.4 Non-goals

| Non-goal | Why |
|---|---|
| Scanning or probing infrastructure | Illegal and unethical; the tool is read-only against provider APIs |
| Malware download or detonation | Out of scope and legally sensitive |
| Actor or campaign attribution | Requires data and judgement the free sources do not provide |
| Blocklist or detection-rule generation | Different product; risks harmful false positives |
| Bulk feed ingestion or redistribution | Violates provider terms |
| Commercial use on free-tier keys | VirusTotal and AbuseIPDB restrict commercial use |
| Email address reputation (V1) | No verified free provider; deferred to V1.1 |

### 2.5 Success criteria for the project as a portfolio artifact

1. A stranger can open the DEMO deployment and complete an investigation unaided.
2. The README explains the architecture and the trade-offs in under ten minutes of reading.
3. The scoring model is documented well enough that a reviewer can challenge it and get a precise answer.
4. The project's claims about providers and costs survive a fact-check.
5. The codebase can be picked up by another developer without a handover call.

---

## 3. Problem Statement and Target Users

### 3.1 The problem

A student, hobbyist defender, or analyst who encounters a suspicious indicator has three bad options:

1. **Check one free site at a time.** Slow, repetitive, produces scattered screenshots and no record.
2. **Use an enterprise platform.** Expensive, requires onboarding, disproportionate for one indicator.
3. **Guess.** Dangerous, and leaves no defensible evidence trail.

The missing middle is a single place that takes one indicator, consults several free sources, and returns one explained answer — with the evidence visible, the gaps stated, and the result saved.

### 3.2 Personas

| Persona | Context | Primary need | Constraint |
|---|---|---|---|
| **P1 — Student analyst** (primary) | Coursework, CTFs, lab write-ups | Fast, defensible verdict with visible evidence | Free tools; needs citable output |
| **P2 — Hobbyist defender** | Home lab, small network | Triage a suspicious IP from a log | Low patience; wants one answer |
| **P3 — Reviewer / teacher** | Assessing the project | Verify reasoning and honesty | Will probe edge cases and missing data |
| **P4 — Future collaborator** | Joins after V1 | Understand the system quickly | Needs docs, ADRs, working demo |
| **P5 — Portfolio reader** | Skims the project | Judge engineering maturity in two minutes | Needs a live demo and a clear README |

### 3.3 Jobs to be done

1. *"When I see an unknown IP in a log, tell me in under a minute whether it is known-bad, so I can decide whether to dig further."*
2. *"When I write up an incident, give me a record of what I checked and what each source said, so my conclusion is defensible."*
3. *"When a source has no data, tell me it had no data — do not tell me the indicator is safe."*
4. *"When I find one bad indicator, show me what else appeared with it, without burning my daily quota."*
5. *"When I show this to someone, let them see real evidence, not a mock-up."*

### 3.4 Use cases

| ID | Use case | Actor | Outcome | V1? |
|---|---|---|---|---|
| UC-01 | Investigate an IP | P1/P2 | Scored investigation with per-source evidence | Yes |
| UC-02 | Investigate a domain | P1 | Score from VT + OTX; confidence capped at MEDIUM by breadth rule | Yes |
| UC-03 | Investigate a URL | P1 | Normalised URL, VT + OTX, no fetching | Yes |
| UC-04 | Investigate a file hash | P1/P2 | VT + OTX; no file upload | Yes |
| UC-05 | See why the score is what it is | P1/P3 | Signal table with weights and contributions | Yes |
| UC-06 | See what was not checked | P1/P3 | Missing list with reasons | Yes |
| UC-07 | Re-run with fresh data | P1 | New investigation linked to the prior one | Yes |
| UC-08 | Compare two investigations of the same IOC | P1 | Timeline of score and evidence drift | Yes |
| UC-09 | Explore related indicators | P1 | Depth-1 graph + table, explicit confirmation before any new query | Yes |
| UC-10 | Generate an AI summary | P1 | Advisory narrative, consent-gated, stored separately | Yes |
| UC-11 | Export a report | P1 | JSON with provenance | Yes |
| UC-12 | Review provider status and quota | P1/P4 | Public status; authenticated quota detail | Yes |
| UC-13 | Explore the ATT&CK catalogue | P1 | Search by ID, name, or tactic | Yes |
| UC-14 | Delete an investigation | P1 | Hard delete of investigation data; tombstone retained | Yes |
| UC-15 | Run the demo without keys | P5 | Full UI with mock data, persistent DEMO badge | Yes |
| UC-16 | Cancel a running investigation | P1 | Cancellation honoured; partial evidence retained and labelled | Yes |
| UC-17 | Investigate an email address | P1 | Clear `422` explaining V1 scope | Yes (rejection) |
| UC-18 | Investigate an email address fully | P1 | Not available | **V1.1** |
| UC-19 | Markdown report | P1 | Not available | **V1.1** |
| UC-20 | Live progress stream | P1 | Polling instead | **V1.1** |

### 3.5 Anti-personas

| Who | Why not targeted |
|---|---|
| SOC needing sub-second enrichment at volume | Free tiers cannot support volume; latency is seconds |
| Malware analyst needing detonation | Out of scope, legally sensitive |
| Anyone wanting to scan or attack a host | Explicitly excluded; the tool never connects to an indicator |

---

## 4. Functional Requirements

Priority: **M** must have for V1, **S** should have, **C** could have, **W** will not have in V1.

### 4.1 Input and validation

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-01 | Accept IPv4, IPv6, domain, URL, MD5, SHA-1, SHA-256 | M | One indicator per request |
| FR-02 | Detect type server-side; never trust the client | M | Single shared validator |
| FR-03 | Normalise before storage and lookup | M | Lowercase, punycode, strip trailing dot, strip URL credentials and fragment |
| FR-04 | Reject private, loopback, link-local, reserved IP ranges as non-investigable | M | Distinct from "clean" |
| FR-05 | Reject unsupported types with `422` and an explanation | M | Includes email in V1 (D23) |
| FR-06 | Enforce length and character limits before any provider call | M | 2,048-char IOC, 8 KB body |
| FR-07 | Reject non-HTTP(S) URL schemes | M | `javascript:`, `file:`, `data:` never reach storage |
| FR-08 | Accept email syntax but return `422 UNSUPPORTED_IOC_TYPE` with the V1 scope | M | Explicit, not a silent failure |

### 4.2 Investigation lifecycle

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-10 | Create asynchronously; return `202` with poll URL | M | §14, §23 |
| FR-11 | Persist every state transition with timestamps | M | Progress UI and debugging |
| FR-12 | Allow the same IOC to be investigated repeatedly | M | No unique constraint on IOC |
| FR-13 | Support `forceRefresh` to bypass cache | M | Explicit and quota-aware |
| FR-14 | Link a refresh to its predecessor | M | Timeline comparison |
| FR-15 | Produce `PARTIAL` when some providers succeed and some fail | M | Not `FAILED` |
| FR-16 | Produce `FAILED` only when no provider returned usable data | M | With per-provider error codes |
| FR-17 | Support cancellation of a queued or collecting investigation | M | D25; §14 |
| FR-18 | Survive process restart mid-investigation | M | Durable jobs; stale locks reclaimed |

### 4.3 Provider integration

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-20 | Query only providers that support the detected IOC type | M | Capability matrix |
| FR-21 | Run provider calls sequentially with quota-aware pacing | M | VT 4/min dominates |
| FR-22 | Record per-provider status, latency, source mode, safe error code | M | No raw error bodies with keys |
| FR-23 | Cache provider responses per IOC with a per-provider TTL | M | Max TTL 24 h (D20) |
| FR-24 | Track quota consumption per provider per window | M | Persisted |
| FR-25 | Degrade gracefully; one provider never fails the investigation | M | §22 |
| FR-26 | Provide a mock provider that is always available | M | DEMO and tests |
| FR-27 | Expose **public** provider status: key, name, capabilities, state | M | No quota numbers (D24) |
| FR-27a | Expose **authenticated** quota detail: used, limit, reset | M | Session required (D24) |
| FR-28 | Never expose raw provider payloads through the public API | M | `rawAvailable` flag only |
| FR-29 | Retry transient failures with bounded backoff | S | Max 2; never retry 401/403/422 |
| FR-30 | Warn before quota exhaustion | S | At 80% of window |
| FR-31 | Support manual cache purge by an administrator | M | D20; audited |

### 4.4 Scoring and verdict

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-40 | Compute a deterministic 0–100 score from named signals | M | §15 |
| FR-41 | Renormalise weights over available signals | M | Never zero-fill |
| FR-42 | Compute a separate confidence score and label | M | §15 |
| FR-43 | Emit `UNKNOWN` when no applicable signal exists | M | Nullable score |
| FR-44 | Store full breakdown, missing list, excluded list | M | Explainability payload |
| FR-45 | Record the scoring model version with every assessment | M | Reproducibility |
| FR-46 | Never allow AI output to influence score, band, or verdict | M | Enforced structurally |
| FR-47 | Never recompute a stored assessment in place | M | Refresh creates a new investigation |
| FR-48 | Apply `PROVISIONAL` when coverage is low or evidence is incomplete | M | Includes cancellation |
| FR-49 | Explain exclusions (context signals, non-scoring fields) | S | `excluded` array |
| FR-50 | Report source breadth: how many independent sources contributed | M | D21 |
| FR-51 | Cap confidence at MEDIUM below three contributing sources | M | D21 |

### 4.5 ATT&CK

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-60 | Ingest full Enterprise ATT&CK STIX at build time | M | Pinned version |
| FR-61 | Store techniques, tactics, many-to-many mapping | M | §16 |
| FR-62 | Record provenance for every technique assertion | M | Source, ref, confidence, date, version |
| FR-63 | Roll up sub-techniques to parents in display, clearly marked | S | Never silent replacement |
| FR-64 | Exclude revoked and deprecated techniques from active lists | M | Keep for history |
| FR-65 | Support search by ID, name, and tactic | M | §23 |
| FR-66 | Show an explicit empty state when nothing was asserted | M | No fabrication |
| FR-67 | Forbid AI-generated technique IDs | M | Validation rejects unknown IDs |

### 4.6 Graph

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-70 | Build a depth-1 graph from same-pulse co-occurrence | M | §17 |
| FR-71 | Cap at 20 related IOCs / 25 nodes | M | Quota and payload safety |
| FR-72 | Label every edge with type and source | M | No unlabelled edges |
| FR-73 | Require explicit confirmation before investigating a related node | M | Never fire on click |
| FR-74 | Provide an always-available table fallback | M | Accessibility |
| FR-75 | Never fetch, resolve, or connect to any indicator | M | Hard rule |
| FR-76 | Validate and normalise related indicators before storage | M | Same validator |

### 4.7 AI

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-80 | AI is opt-in per investigation and gated by deployment consent | M | D22 |
| FR-81 | Record deployment-wide consent; revocable | M | `users.ai_consent_at` |
| FR-82 | Send only the minimised projection; never raw payloads | M | §18 |
| FR-83 | Require schema-validated structured output | M | Reject and record invalid |
| FR-84 | Store AI output separately from the assessment | M | `ai_analyses` |
| FR-85 | AI failure never blocks the investigation | M | Status enum |
| FR-86 | Label AI output as generated, advisory, non-authoritative | M | UI requirement |
| FR-87 | Enforce a daily AI budget | M | Prevents surprise cost |
| FR-88 | Allow AI to be disabled entirely by configuration | M | Default off |
| FR-89 | Explain what is sent externally before the first call | M | D22 disclosure |

### 4.8 History, search, export

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-90 | List investigations with type, verdict, confidence, date filters | M | Cursor pagination |
| FR-91 | Search by IOC value | M | Normalised match |
| FR-92 | Show prior investigations of the same IOC | M | Timeline |
| FR-93 | Export a single investigation as JSON | M | Versioned, provenance included |
| FR-94 | Dashboard totals and distribution | S | Basic in V1; advanced analytics V1.1 (D26) |
| FR-95 | Delete an investigation and its data | M | D27 |
| FR-96 | Cancel an investigation | M | D25 |

### 4.9 Demo and operations

| ID | Requirement | Priority | Notes |
|---|---|---|---|
| FR-100 | DEMO mode runs the full product on mock data with no keys | M | Portfolio requirement |
| FR-101 | DEMO data is persistently badged, never dismissible | M | Prevents misreading |
| FR-102 | PRIVATE mode requires a session for investigation access | M | §19 |
| FR-103 | Health and readiness endpoints | M | No secrets |
| FR-104 | Audit log for security-relevant actions | S | §26 |
| FR-105 | Per-request ID returned and logged | M | Debuggability |
| FR-106 | Manual cache purge endpoint for administrators | M | D20 |

---

## 5. Explicit V1 Scope

### 5.1 In scope

| Area | V1 capability | Status |
|---|---|---|
| IOC types | IPv4, IPv6, domain, URL, MD5, SHA-1, SHA-256 | Planned |
| IOC types | Email address — rejected with explanation | Planned |
| Providers | VirusTotal, AbuseIPDB, AlienVault OTX, IPinfo Lite | Planned; capabilities **require verification** |
| Providers | Mock provider for DEMO and tests | Planned |
| Investigation | Async creation, polling, partial results, retry, refresh, **cancellation** | Planned |
| Scoring | Signal-level, renormalised, versioned, fully explained | Planned |
| Confidence | Four-factor model, labels, caps, **source-breadth note** | Planned |
| Verdict | Five bands, `UNKNOWN`, `PROVISIONAL` | Planned |
| ATT&CK | Full Enterprise ingest, provenance, search, display | Planned |
| Graph | Depth 1, 25 nodes, OTX co-occurrence, table fallback | Planned |
| AI | Optional, consent-gated, advisory, structured, budgeted | Planned |
| History | List, filter, search, timeline, JSON export | Planned |
| Deletion | Hard delete of investigation data + audit tombstone | Planned |
| Auth | Single seeded owner, session cookie, DEMO/PRIVATE | Planned |
| Operations | Health, readiness, structured logs, migrations, backups | Planned |
| Cache | Shared cache, max TTL, manual purge | Planned |

### 5.2 Explicitly excluded from V1

| Excluded | Deferred to |
|---|---|
| Email IOC investigation | V1.1 (D23) |
| URLhaus signal | V1.1 |
| Shodan enrichment | V1.1 |
| Analyst manual ATT&CK tagging | V1.1 |
| Markdown report export | V1.1 (D26) |
| Advanced dashboard analytics and trends | V1.1 (D26) |
| Server-Sent Events live updates | V1.1 (D26) |
| Depth-2 graph expansion | V1.1 |
| Multi-user accounts and OAuth | V1.1 |
| ATT&CK Navigator layer export | V1.1 |
| STIX bundle export | V2 |
| Bulk import | V2 |
| Self-hosted model | V2 |

### 5.3 V1 definition of done

V1 is complete when all of the following are true:

1. Every **M** requirement in §4 is implemented and has a passing acceptance test.
2. Every feature maps to an endpoint, a table, a security control, and a criterion (§27.7).
3. DEMO mode works with no provider keys and no AI key.
4. PRIVATE mode rejects anonymous access to all investigation routes.
5. A provider failure produces `PARTIAL`, never an error page.
6. Cancellation works from `QUEUED` and from `COLLECTING`.
7. Deletion leaves no IOC value in any retained record.
8. A reviewer can recompute any score by hand from the UI.
9. The demo is reachable and usable by a stranger without documentation.
10. The README, runbook, and decision records are complete.

---

## 6. Explicit V1.1 Deferred Scope

| Item | Why deferred | Dependency to start | Estimated effort |
|---|---|---|---|
| **Email IOC support** (D23) | No verified free provider with acceptable terms; adding one would repeat the Shodan/GreyNoise mistake | A verified provider with documented email reputation and terms | 12–18 h |
| **URLhaus signal** | Adds coverage but needs a terms review and a fourth adapter | Terms review; adapter contract | 10–14 h |
| **Markdown export** (D26) | JSON export covers machine use; Markdown is presentation | None | 4–6 h |
| **Advanced dashboard** (D26) | Requires real history to be meaningful | ≥ 50 stored investigations | 10–14 h |
| **SSE live updates** (D26) | Polling is adequate; SSE adds connection management | None | 8–12 h |
| **Analyst ATT&CK tagging** | Needs auth maturity and an audit trail | V1 audit complete | 8–10 h |
| **Depth-2 graph** | Quota cost; requires an explicit budget model | Depth-1 stable; quota headroom | 12–20 h |
| **Multi-user + OAuth** | No second user exists | A real second user | 20–30 h |
| **Shodan enrichment** | Paid or unclear entitlement | $49 membership or verified free access | 10–15 h |
| **ATT&CK Navigator export** | Convenience, not core | None | 6–8 h |

**Rule:** nothing in this table may appear in a V1 milestone, a V1 estimate, or a V1 acceptance criterion. If a V1.1 item is pulled forward, it must be an explicit scope change with a revised estimate.

---

## 7. Non-Functional Requirements

| ID | Category | Requirement | Target | Verification |
|---|---|---|---|---|
| NFR-01 | Performance | Median investigation, 3 providers, cache miss | ≤ 20 s | Load test with recorded fixtures |
| NFR-02 | Performance | Cached investigation | ≤ 2 s | Integration test |
| NFR-03 | Performance | Status endpoint | ≤ 150 ms p95 | Load test |
| NFR-04 | Performance | Detail payload | ≤ 200 KB | Response size assertion |
| NFR-05 | Performance | Graph payload, 25 nodes | ≤ 100 KB | Response size assertion |
| NFR-06 | Performance | LCP on mid-range mobile | ≤ 2.5 s | Lighthouse |
| NFR-07 | Reliability | Provider failure never fails the investigation | 100% | Fault injection |
| NFR-08 | Reliability | Job survives process restart | 100% | Kill-and-resume test |
| NFR-09 | Reliability | Idempotent POST under retry | No duplicate jobs | Concurrency test |
| NFR-10 | Reliability | Cancellation honoured within one provider call | 100% | Race test |
| NFR-11 | Reliability | Availability, portfolio use | 99% monthly excluding PaaS maintenance | Uptime check |
| NFR-12 | Security | All traffic over TLS | Enforced | Header check |
| NFR-13 | Security | No provider secret reachable from the browser | Verified | Bundle scan |
| NFR-14 | Security | Session cookie `HttpOnly`, `Secure`, `SameSite=Lax` | Enforced | Header check |
| NFR-15 | Security | CSRF protection on state-changing routes | Enforced | Test |
| NFR-16 | Security | Input caps: 8 KB body, 2,048-char IOC | Enforced | Test |
| NFR-17 | Security | Rate limits per IP and session | 30 read/min, 5 investigations/10 min | Test |
| NFR-18 | Security | No raw provider payload in API responses | Enforced | Contract test |
| NFR-19 | Security | Quota detail never public | Enforced | Auth test |
| NFR-20 | Privacy | Raw payload retention | 30 days, then purged | Scheduled job + test |
| NFR-21 | Privacy | Deletion removes investigation data | Verified | Deletion test |
| NFR-22 | Privacy | Tombstone contains no IOC value or secrets | Verified | Inspection test |
| NFR-23 | Privacy | AI consent recorded before any external call | 100% | Consent test |
| NFR-24 | Compliance | Non-commercial licence notice displayed | Present | Manual review |
| NFR-25 | Compliance | Attribution for IPinfo, MITRE, providers | Present | Manual review |
| NFR-26 | Accessibility | WCAG 2.1 AA for core flows | No critical axe violations | axe CI |
| NFR-27 | Accessibility | Keyboard-only primary journey | Passes | Playwright + manual |
| NFR-28 | Accessibility | No information by colour alone | Verified | Manual review |
| NFR-29 | Maintainability | TypeScript strict; no `any` in domain code | Enforced | `tsc --noEmit` |
| NFR-30 | Maintainability | Lint and format gates | Enforced | CI |
| NFR-31 | Maintainability | ≥ 90% coverage of scoring and validation | Enforced | Coverage report |
| NFR-32 | Maintainability | ADR per architectural decision | Present | Review |
| NFR-33 | Observability | Structured JSON logs with request ID | Enforced | Log inspection |
| NFR-34 | Observability | Health and readiness endpoints | Implemented | Smoke test |
| NFR-35 | Portability | Local run with one command plus `DATABASE_URL` | Verified | Fresh-clone test |
| NFR-36 | Reproducibility | Stored assessment re-explains identically | 100% | Golden fixtures |
| NFR-37 | Cost | DEMO operates without paid services | Verified | Billing check |
| NFR-38 | Cost | Reliable mode ≤ $10/month excluding domain | Verified | Billing check |
| NFR-39 | Usability | First investigation without documentation | ≥ 80% of 5 testers | Informal test |
| NFR-40 | Safety | No outbound connection to any investigated IOC | 100% | Code review + egress test |

---

## 8. System Architecture

### 8.1 Architectural style

**Modular monolith.** One deployable API process containing:

- an HTTP layer (Fastify),
- domain modules (validation, scoring, providers, ATT&CK, graph, AI),
- an in-process worker that claims jobs from PostgreSQL,
- a static single-page frontend served from a CDN.

There is no message broker, no separate worker service, no microservice boundary. Job claiming uses PostgreSQL row locking (`FOR UPDATE SKIP LOCKED`), which provides durable, restart-safe work distribution without additional infrastructure.

**Why not microservices:** one developer, one deployment target, and a workload measured in investigations per hour — not per second. A service boundary would add network failure modes, deployment coordination, and observability burden with no benefit. Module boundaries inside one process give the same separation of concerns at a fraction of the operational cost.

**Why not serverless for the API:** provider calls take seconds, VirusTotal pacing can take tens of seconds, and free serverless tiers impose short execution limits and cold starts. A long-lived process with a worker is the correct shape.

### 8.2 System context

```mermaid
flowchart LR
    subgraph Browser["User browser"]
        SPA["React SPA<br/>static bundle"]
    end

    subgraph Host["Application host - single container"]
        API["Fastify API<br/>auth, validation, REST"]
        WORKER["In-process worker<br/>job claim and collection"]
        SCORE["Scoring module<br/>pure, versioned"]
    end

    subgraph Data["Managed data"]
        PG[("PostgreSQL<br/>Neon")]
    end

    subgraph Providers["Threat intelligence providers"]
        VT["VirusTotal"]
        AB["AbuseIPDB"]
        OTX["AlienVault OTX"]
        IPI["IPinfo Lite"]
    end

    subgraph AIExt["External AI - optional"]
        AIP["AI provider"]
    end

    SPA -->|"HTTPS JSON"| API
    API --> PG
    API -->|"enqueue job"| PG
    WORKER -->|"claim job"| PG
    WORKER --> VT
    WORKER --> AB
    WORKER --> OTX
    WORKER --> IPI
    WORKER --> SCORE
    API -->|"consent gated"| AIP
```

### 8.3 Layering

| Layer | Responsibility | Must not |
|---|---|---|
| Presentation (SPA) | Render server-provided assessments; manage polling and dialogs | Compute scores, verdicts, or capabilities |
| HTTP (Fastify routes) | Auth, validation, rate limits, serialisation, problem+json | Contain domain logic |
| Domain modules | Validation, normalisation, scoring, confidence, ATT&CK resolution, graph extraction | Perform I/O directly |
| Adapters | Provider HTTP clients, AI client, cache, quota ledger | Leak provider-specific shapes upward |
| Persistence (Prisma) | Transactions, constraints, migrations | Encode business rules |
| Worker | Claim, collect, score, finalise, honour cancellation | Serve HTTP |

**Dependency rule:** presentation → HTTP → domain → adapters → persistence. A domain module never imports an adapter; the scoring module never imports the AI module. This is checked statically in CI (§27).

### 8.4 Request and work paths

| Path | Flow | Latency profile |
|---|---|---|
| Read | SPA → API → database → response | Tens of milliseconds |
| Create | SPA → API → validate → insert investigation + job → `202` | Under 200 ms |
| Work | Worker → claim → providers (sequential, paced) → score → finalise | 5–60 s |
| Poll | SPA → API → status projection | Under 150 ms |
| AI | API → consent check → projection → provider → validate → store | 2–20 s, optional |

### 8.5 Deployment shape

```mermaid
flowchart TB
    subgraph Edge["Edge"]
        CDN["Cloudflare Pages<br/>static SPA"]
    end
    subgraph Runtime["PaaS runtime"]
        APP["API + worker container"]
    end
    subgraph Managed["Managed services"]
        DB[("Neon PostgreSQL")]
    end
    USER["User"] --> CDN
    CDN -->|"API calls"| APP
    APP --> DB
```

**Note:** Cloudflare Pages limits are **unverified** (assumption A14). The fallback is Vercel Hobby (non-commercial) or Netlify. This choice does not affect the architecture.

### 8.6 Architecture decision records

| ADR | Decision | Core reason | Main trade-off accepted |
|---|---|---|---|
| ADR-01 | PostgreSQL, not SQLite | Enums, JSONB, concurrency, durable jobs, no ephemeral file loss | Requires a running database locally |
| ADR-02 | Asynchronous jobs with polling | Provider latency and VT quota exceed request timeouts | Eventual consistency; polling code |
| ADR-03 | Four verified providers plus mock | Best free coverage with tolerable terms | Thin domain/hash coverage; no email |
| ADR-04 | Signal-level renormalised scoring | Unbiased and explainable | More design work than a fixed sum |
| ADR-05 | Single seeded owner account | One user exists; full user system is unjustified cost | No sharing; limited audit granularity |
| ADR-06 | Shared cache with independent lifecycle | Cache is not history; deleting history must not destroy shared data | Residual retention window after deletion |
| ADR-07 | Hard delete + tombstone | Deletion must actually remove the indicator | No undo; requires confirmation UI |

---

## 9. Component and Module Responsibilities

### 9.1 Backend modules

| Module | Responsibilities | Key rules | Depends on |
|---|---|---|---|
| `auth` | Login, logout, session issue/revoke, CSRF, passphrase verification | Constant-time comparison; server-side revocation | users, sessions |
| `validation` | Type detection, normalisation, private-range rejection, scheme allowlist | One implementation shared by API and graph | none |
| `investigations` | Create, read, list, cancel, delete, export | Ownership enforced at the repository boundary | validation, jobs, scoring |
| `jobs` | Enqueue, claim, heartbeat, retry, cancel, reclaim | `SKIP LOCKED`; lock timeout; bounded attempts | investigations |
| `providers` | Adapter registry, capability filtering, pacing, quota ledger, cache | Never call an unsupported provider; never exceed budget | adapters, cache |
| `scoring` | Signal extraction, renormalisation, confidence, verdict | Pure; deterministic; versioned; no AI import | none |
| `attack` | STIX ingest, lookup, assertion storage, resolution | Provenance mandatory; no inference | database |
| `graph` | Edge extraction, validation, caps, response shaping | Never fetch a related IOC | validation |
| `ai` | Consent check, projection, prompt, validation, budget | Never writes to assessments | consent, providers |
| `audit` | Event recording, tombstone on delete | No IOC values, no secrets | database |

### 9.2 Frontend modules

| Module | Responsibilities | Rules |
|---|---|---|
| `search` | Input, local format hint, submit | Server decides type; client hint is advisory |
| `investigation` | Progress, result, breakdown, missing panel, provider panel | Four states per section; never compute a verdict |
| `graph` | React Flow view, table fallback, confirmation dialog | No request on node click |
| `attack` | Technique cards, catalogue search | Link to MITRE; show provenance |
| `history` | List, filters, timeline, delete confirmation | Cursor pagination |
| `settings` | Provider status, quota (authenticated), AI consent | Never display a secret |
| `common` | Layout, badges, error boundary, accessibility primitives | DEMO badge is persistent |

### 9.3 Shared contracts

| Contract | Owner | Consumers |
|---|---|---|
| IOC type enum | `validation` | API, graph, scoring policy |
| Provider capability matrix | `providers` | API, jobs, UI |
| Signal keys and weights | `scoring` | API, UI, AI projection |
| Error codes | HTTP layer | UI, tests |
| Assessment schema | `scoring` | API, export, AI projection |
| ATT&CK assertion shape | `attack` | API, UI, export |

### 9.4 Boundary rules (enforced)

1. Presentation never imports domain code.
2. Domain never imports adapters.
3. `scoring` never imports `ai`.
4. Adapters never import each other.
5. No module reads another module's tables directly; repositories mediate.
6. The worker and HTTP layer share domain modules, never duplicate logic.

---

## 10. Technology Stack and Rationale

| Layer | Choice | Rationale | Alternative rejected |
|---|---|---|---|
| Language | TypeScript, strict | Shared types across API and SPA; catches shape errors early | JavaScript (no type safety) |
| Backend | Fastify | Schema validation, low overhead, plugin structure, good typing | Express (weaker validation), NestJS (too much structure) |
| Validation | Zod | Runtime validation and static types from one schema | Joi (no inference) |
| ORM | Prisma | Typed client, migrations, good DX | Drizzle (less mature migrations), raw SQL (slower to build) |
| Database | PostgreSQL (Neon) | Enums, JSONB, concurrency, `SKIP LOCKED` | SQLite (no enums, ephemeral), MySQL (no advantage) |
| Jobs | Postgres table + worker | Durable, no extra service | Redis/BullMQ (extra dependency), external queue (cost) |
| Frontend | React 18 + Vite | Mature, fast build, static output | Next.js (SSR unnecessary), Svelte (smaller ecosystem) |
| Styling | Tailwind CSS | Consistent tokens, small output | CSS-in-JS (runtime cost) |
| Components | shadcn/ui | Accessible primitives, owned in-repo | MUI (heavy), Ant (opinionated) |
| Data fetching | TanStack Query | Polling, caching, retries, state handling | SWR (fewer features), manual fetch (repetitive) |
| Graph | React Flow | DOM nodes, keyboard focus, ARIA | vis-network (canvas), Cytoscape (heavy), D3 (low level) |
| Charts | Recharts | Simple, accessible, sufficient | Chart.js (less React-native) |
| Icons | Lucide | Consistent, tree-shakeable | Font icons (larger) |
| Tests | Vitest, Testing Library, Playwright, axe | One unit runner, real browser E2E, accessibility | Jest (slower config), Cypress (heavier) |
| API contract | OpenAPI 3.1 | Contract tests, generated types, documentation | GraphQL (overkill for one client) |
| Frontend host | Cloudflare Pages | Free static hosting, global CDN | **Unverified limits**; fallback Vercel/Netlify |
| Backend host | Railway Hobby | No cold start, simple deploy, $5/month | Render free (sleeps), Vercel (timeouts) |
| AI | Provider-agnostic adapter | Model retirement is a configuration change | Direct SDK coupling (lock-in) |

### 10.1 Deliberately excluded technologies

| Technology | Why not |
|---|---|
| Microservices | One developer, one deployable; complexity without payoff |
| GraphQL | One client, simple resources; REST is easier to test |
| Neo4j | Depth-1 graph fits adjacency tables |
| Redis | Job table and quota ledger live in Postgres |
| Kubernetes | One container on a PaaS is enough |
| LangChain / vector DB | One structured prompt, not a RAG pipeline |
| WebSockets / SSE in V1 | Polling is adequate; SSE deferred to V1.1 |
| Message broker | Postgres provides durable claiming |

---

## 11. Data Model and Ownership

### 11.1 Ownership classes

| Class | Meaning | Deleted by investigation deletion? |
|---|---|---|
| **User-owned** | Belongs to the owner account | Yes, via the investigation |
| **Investigation-owned** | Exists only within one investigation | Yes, cascade |
| **Global shared** | Derived from provider data; reused across investigations | **No** |
| **Reference** | ATT&CK knowledge base | No |
| **System** | Auth, audit, idempotency, quota | No (except idempotency expiry) |

### 11.2 Table inventory (17)

| # | Table | Class | Purpose |
|---|---|---|---|
| 1 | `users` | System | Owner account, role, AI consent timestamp |
| 2 | `sessions` | System | Server-side session tokens, revocation |
| 3 | `investigations` | User-owned | One submission and its summary projection |
| 4 | `jobs` | Investigation-owned | Durable work items |
| 5 | `provider_results` | Investigation-owned | Per-provider outcome, signals, optional raw payload |
| 6 | `risk_assessments` | Investigation-owned | Immutable scoring snapshot |
| 7 | `ai_analyses` | Investigation-owned | Advisory generated text |
| 8 | `provider_cache` | **Global shared** | Cached provider responses, TTL-bound |
| 9 | `provider_quota` | Global shared | Consumption ledger per window |
| 10 | `attack_techniques` | Reference | Ingested techniques |
| 11 | `attack_tactics` | Reference | Ingested tactics |
| 12 | `technique_tactics` | Reference | Many-to-many mapping |
| 13 | `result_techniques` | Investigation-owned | Assertions with provenance |
| 14 | `iocs` | **Global shared** | Canonical indicator nodes |
| 15 | `ioc_relationships` | **Global shared** | Edges between indicators |
| 16 | `audit_events` | System | Security events and deletion tombstones |
| 17 | `idempotency_keys` | System | Request replay protection |

### 11.3 Relationships

```mermaid
erDiagram
    users ||--o{ sessions : has
    users ||--o{ investigations : owns
    investigations ||--o{ jobs : has
    investigations ||--o{ provider_results : has
    investigations ||--|| risk_assessments : has
    investigations ||--o| ai_analyses : has
    investigations ||--o{ result_techniques : has
    investigations ||--o| investigations : refreshes
    provider_results ||--o{ result_techniques : asserts
    attack_techniques ||--o{ result_techniques : referenced_by
    attack_techniques ||--o{ technique_tactics : maps
    attack_tactics ||--o{ technique_tactics : maps
    attack_techniques ||--o{ attack_techniques : parent_of
    iocs ||--o{ ioc_relationships : source
    iocs ||--o{ ioc_relationships : target
    investigations ||--o{ idempotency_keys : replayed_by
```

### 11.4 Key columns

| Table | Key fields | Constraints |
|---|---|---|
| `users` | `id`, `email`, `role`, `ai_consent_at?`, `created_at` | Exactly one row in V1 |
| `sessions` | `id`, `user_id`, `token_hash`, `created_at`, `last_seen_at`, `expires_at`, `revoked_at?`, `ip_hash`, `user_agent` | `token_hash` unique |
| `investigations` | `id`, `public_id`, `owner_id?`, `parent_investigation_id?`, `ioc_value`, `ioc_normalised`, `ioc_type`, `status`, `data_mode`, `trigger`, `provider_policy_version`, `scoring_version`, `attack_version`, `risk_score?`, `risk_band`, `confidence_score`, `confidence_label`, `source_count`, `verdict`, `verdict_qualifier`, `ai_requested`, `cancel_requested_at?`, `cancelled_at?`, `created_at`, `started_at`, `completed_at` | `CHECK (data_mode = 'DEMO' OR owner_id IS NOT NULL)`; **no unique constraint on IOC** |
| `jobs` | `id`, `investigation_id`, `type`, `status`, `attempts`, `max_attempts`, `run_after`, `locked_at?`, `locked_by?`, `cancel_requested_at?`, `last_error_code`, `created_at`, `updated_at` | Index `(status, run_after)` |
| `provider_results` | `id`, `investigation_id`, `provider_key`, `provider_version`, `capability`, `status`, `source_mode`, `http_status?`, `latency_ms?`, `fetched_at`, `cache_age_seconds?`, `error_code?`, `error_message_safe?`, `signals` JSONB, `raw_payload` JSONB?, `raw_expires_at?` | Unique `(investigation_id, provider_key)` |
| `risk_assessments` | `id`, `investigation_id`, `score?`, `band`, `confidence_score`, `confidence_label`, `coverage`, `recency`, `agreement`, `source_quality`, `source_count`, `scoring_version`, `breakdown` JSONB, `missing_signals` JSONB, `excluded_signals` JSONB, `created_at` | Unique `investigation_id` |
| `ai_analyses` | `id`, `investigation_id`, `status`, `provider`, `model`, `prompt_version`, `input_hash`, `summary?`, `why_suspicious?` JSONB, `potential_impact?`, `recommended_actions?` JSONB, `evidence_gaps?` JSONB, `model_confidence?`, `latency_ms?`, `token_usage?` JSONB, `error_category?`, `created_at` | Unique `investigation_id` |
| `provider_cache` | `id`, `ioc_type`, `ioc_normalised`, `provider_key`, `capability`, `payload` JSONB, `payload_hash`, `status`, `fetched_at`, `expires_at`, `last_accessed_at` | Unique `(ioc_type, ioc_normalised, provider_key, capability)` |
| `provider_quota` | `provider_key`, `window_type`, `window_start`, `used`, `limit`, `reset_at` | Composite PK |
| `attack_techniques` | `id`, `name`, `description`, `is_subtechnique`, `parent_id?`, `revoked`, `deprecated`, `attack_version`, `url`, `created_at` | `parent_id` self-FK |
| `attack_tactics` | `id`, `name`, `attack_version` | — |
| `technique_tactics` | `technique_id`, `tactic_id` | Composite PK |
| `result_techniques` | `id`, `investigation_id`, `provider_result_id?`, `technique_id`, `source`, `source_ref`, `confidence`, `asserted_at`, `attack_version` | Unique `(investigation_id, technique_id, source, source_ref)` |
| `iocs` | `id`, `value`, `normalised_value`, `type`, `first_observed_at`, `last_observed_at`, `last_verdict?`, `last_risk_score?`, `created_at` | Unique `(type, normalised_value)` |
| `ioc_relationships` | `id`, `src_ioc_id`, `dst_ioc_id`, `relation_type`, `source_provider`, `source_ref`, `confidence?`, `first_seen?`, `last_seen?`, `first_investigation_id?`, `created_at` | Unique `(src, dst, relation_type, source_provider, source_ref)`; `source_ref NOT NULL` |
| `audit_events` | `id`, `actor_type`, `actor_id?`, `action`, `target_type`, `target_id`, `ip_hash?`, `user_agent?`, `metadata` JSONB, `created_at` | No IOC values, no secrets |
| `idempotency_keys` | `key`, `request_hash`, `investigation_id`, `created_at`, `expires_at` | `key` PK |

### 11.5 Foreign keys and delete behaviour

| Child | Parent | On delete | Rationale |
|---|---|---|---|
| `sessions.user_id` | `users.id` | CASCADE | Session meaningless without user |
| `investigations.owner_id` | `users.id` | RESTRICT | Never lose investigations by deleting a user |
| `investigations.parent_investigation_id` | `investigations.id` | SET NULL | Deleting a parent must not delete the refresh |
| `jobs.investigation_id` | `investigations.id` | CASCADE | Job has no meaning alone |
| `provider_results.investigation_id` | `investigations.id` | CASCADE | Evidence belongs to one investigation |
| `risk_assessments.investigation_id` | `investigations.id` | CASCADE | Snapshot of one investigation |
| `ai_analyses.investigation_id` | `investigations.id` | CASCADE | Text about one investigation |
| `result_techniques.investigation_id` | `investigations.id` | CASCADE | Assertion context |
| `result_techniques.provider_result_id` | `provider_results.id` | CASCADE | Assertion came from that result |
| `result_techniques.technique_id` | `attack_techniques.id` | RESTRICT | Never orphan an assertion |
| `technique_tactics.technique_id` | `attack_techniques.id` | CASCADE | Join row |
| `technique_tactics.tactic_id` | `attack_tactics.id` | CASCADE | Join row |
| `attack_techniques.parent_id` | `attack_techniques.id` | RESTRICT | Prevent orphaned sub-techniques |
| `ioc_relationships.src_ioc_id` | `iocs.id` | CASCADE | Edge needs both endpoints |
| `ioc_relationships.dst_ioc_id` | `iocs.id` | CASCADE | Edge needs both endpoints |
| `ioc_relationships.first_investigation_id` | `investigations.id` | SET NULL | Edge is a provider fact |
| `idempotency_keys.investigation_id` | `investigations.id` | CASCADE | Key meaningless after deletion |
| `audit_events.actor_id` | `users.id` | SET NULL | Audit survives actor removal |

**Deliberate absence of FKs:** `provider_cache` and `provider_quota` are keyed by provider and IOC value, not row identity. An FK to `iocs` would force a canonical row for every cached lookup, including lookups never investigated. `audit_events.target_id` is polymorphic by design.

### 11.6 Invariants

1. `investigations` score columns are a **projection** of the single `risk_assessments` row, written in one transaction. They are never independently mutated.
2. Exactly one `risk_assessments` per investigation; at most one `ai_analyses`.
3. `result_techniques.attack_version` equals `investigations.attack_version` at assertion time.
4. No FK points from an investigation to `provider_cache`; cache is never investigation-scoped.
5. An `iocs` row may exist with no investigation, referenced only by edges.
6. `provider_results` is unique per `(investigation_id, provider_key)`; retries update, never duplicate.
7. Every assessment records the exact scoring version that produced it.

### 11.7 Ownership boundaries

| Boundary | Rule | Enforcement |
|---|---|---|
| Account → investigation | `owner_id` must equal the session user, or `404` | Repository-level guard |
| Investigation → evidence | Cascade delete | FK |
| Investigation → cache | **No relationship** | Schema design |
| Investigation → graph edges | Provenance only, `SET NULL` | FK |
| Audit → investigation | Tombstone with UUID only | Application rule |
| Public → quota | Never | Endpoint separation |

---

## 12. IOC Investigation Lifecycle

### 12.1 Validation happens before persistence

Invalid input never creates a record. The API validates synchronously and returns `422` or `400`; only accepted input produces an investigation row. This removes the unreachable "rejected" state that v1.0 described.

### 12.2 State machine

```mermaid
stateDiagram-v2
    [*] --> QUEUED : accepted and persisted
    QUEUED --> COLLECTING : worker claims job
    QUEUED --> CANCELLED : cancel before claim
    COLLECTING --> CANCELLING : cancel requested
    CANCELLING --> CANCELLED : current call settles
    COLLECTING --> SCORING : all providers settled
    SCORING --> AI_PENDING : AI requested and consented
    SCORING --> COMPLETED : every applicable provider succeeded
    SCORING --> PARTIAL : at least one failed or was skipped
    SCORING --> FAILED : no usable evidence
    AI_PENDING --> COMPLETED : AI valid, failed, or unavailable
    COMPLETED --> [*]
    PARTIAL --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

### 12.3 Transition rules

| From | To | Condition | Side effects |
|---|---|---|---|
| — | `QUEUED` | Valid input accepted | Insert investigation + `INVESTIGATE` job |
| `QUEUED` | `COLLECTING` | Worker claims with `SKIP LOCKED` | Set `started_at`, lock owner |
| `QUEUED` | `CANCELLED` | Cancel requested before claim | Job marked `CANCELLED`; no provider call |
| `COLLECTING` | `CANCELLING` | Cancel requested during collection | Set `cancel_requested_at`; worker observes between calls |
| `CANCELLING` | `CANCELLED` | In-flight call settles | Retain collected results; no further calls |
| `COLLECTING` | `SCORING` | All applicable providers settled | Persist per-provider rows |
| `SCORING` | `AI_PENDING` | AI requested, consented, enabled | Create `ANALYSE` job |
| `SCORING` | `COMPLETED` | All applicable succeeded | Store assessment |
| `SCORING` | `PARTIAL` | ≥ 1 success and ≥ 1 failure/skip | Store assessment + missing list |
| `SCORING` | `FAILED` | Zero usable results | Store failure reasons; no score |
| `AI_PENDING` | `COMPLETED` | AI settles in any state | Store AI row with status |

### 12.4 Terminal states

`COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`. None transitions again.

- `PARTIAL` is a success state: there is a score and a stated gap.
- `FAILED` still stores per-provider error codes so the UI can explain why.
- `CANCELLED` retains whatever evidence was collected before cancellation and labels it as incomplete.

### 12.5 Data modes

| Mode | Providers | Badge | Read access |
|---|---|---|---|
| `DEMO` | Mock only | Persistent "DEMO DATA" | Public |
| `LIVE` | Real providers | None | Session required in PRIVATE |

`data_mode` is set at creation and never changed. A DEMO investigation can never be promoted to LIVE.

### 12.6 Progress reporting

`GET /investigations/{id}/status` returns status, completed/total counts, per-provider state, and an estimate. The estimate is derived from remaining providers × observed latency; it is never presented as a guarantee.

### 12.7 Polling contract

| Rule | Value |
|---|---|
| Initial delay | 1 s |
| Backoff | 1 → 1.5 → 2 → 3 s, capped |
| Stop | Terminal state, 120 s elapsed, or 60 polls |
| On timeout | "Still running" + manual refresh; never an error page |
| Hidden tab | Pause; resume on focus |

### 12.8 Idempotency

- `Idempotency-Key` stored with the request hash for 24 hours.
- Same key + same body → original `202` and investigation ID.
- Same key + different body → `409`.
- Cleanup deletes expired keys.

### 12.9 Failure taxonomy

| Code | Meaning | User-visible | Retry |
|---|---|---|---|
| `PROVIDER_TIMEOUT` | No response in 10 s | Yes | Twice |
| `PROVIDER_UNAUTHORIZED` | Key missing or invalid | Yes, as configuration issue | No |
| `PROVIDER_RATE_LIMITED` | Quota exhausted | Yes | After reset only |
| `PROVIDER_SERVER_ERROR` | 5xx | Yes | Twice |
| `PROVIDER_BAD_RESPONSE` | Schema mismatch | Yes | No; log for adapter fix |
| `NOT_CONFIGURED` | No key present | Yes, in missing list | No |
| `NOT_APPLICABLE` | Provider does not support type | Yes, in excluded list | No |
| `CANCELLED_BY_USER` | Cancellation | Yes | No |

---

## 13. Provider Integration Architecture

### 13.1 Provider selection rule

A provider enters V1 only if all three hold: the owner can obtain a key today, the free entitlement is documented, and the terms permit a non-commercial portfolio project.

| Provider | Role | IOC types | Free entitlement | Terms | V1 |
|---|---|---|---|---|---|
| **VirusTotal** | Primary reputation | IP, domain, URL, hash | 4 req/min, 500/day | Non-commercial; queried data may enter public corpus | **Yes** |
| **AbuseIPDB** | IP abuse confidence | IP | 1,000 checks/day | Non-commercial; no redistribution | **Yes** |
| **AlienVault OTX** | Pulses, ATT&CK hints, edges | IP, domain, URL, hash | Free with key; limits undocumented | Free community data | **Yes** |
| **IPinfo Lite** | ASN and country context | IP | Unlimited Lite | Attribution required | **Yes** |
| **Mock** | Demo and tests | All | Internal | — | **Yes, always** |
| Shodan | Ports, exposure | IP | Entitlement unclear; $49 membership for 100 credits/month | Paid for practical use | No — V1.1 |
| GreyNoise | Scanner classification | IP | 50/week; business email required | Inaccessible to this user | No — rejected |
| URLhaus | Malware URL listing | Domain, URL, hash | Free | Attribution required | No — V1.1 |

### 13.2 Capability matrix

| Capability | VirusTotal | AbuseIPDB | OTX | IPinfo | Mock |
|---|---|---|---|---|---|
| IPv4 | Yes | Yes | Yes | Yes | Yes |
| IPv6 | Yes | Yes | Yes | Yes | Yes |
| Domain | Yes | No | Yes | No | Yes |
| URL | Yes | No | Yes | No | Yes |
| Hash | Yes | No | Yes | No | Yes |
| Email | No | No | No | No | Demo only |
| Context signals | Partial | No | Partial | Yes | Yes |
| ATT&CK hints | No | No | Yes | No | Yes |
| Relationships | No (V1) | No | Yes | No | Yes |

**Enforcement:** the server filters providers by `(ioc_type, capability)` before creating work. An unsupported provider is recorded as `NOT_APPLICABLE`, never queried, and never counted as missing evidence.

### 13.3 Capability verification status

Documented capability is not the same as a verified response shape.

| Provider / capability | Endpoint documented | Response shape | Status |
|---|---|---|---|
| VT / IP, domain, URL, hash | Yes | **Assumed** | Requires verification (A1–A3) |
| AbuseIPDB / IP | Yes | **Assumed** | Requires verification (A4) |
| OTX / all four | Yes | **Assumed — highest risk** | Requires verification (A5–A6) |
| IPinfo Lite / IP | Yes | **Assumed** | Requires verification (A7) |
| Mock / all | Internal | Defined by us | Verified by construction |

**Gate:** no adapter is written until its row is verified by one real request in M0. If a shape differs, only that adapter and its fixtures change; scoring is protected because unavailable signals are excluded, not zero-filled.

### 13.4 Adapter contract

| Method | Input | Output | Rules |
|---|---|---|---|
| `supports(type)` | IOC type | boolean | Static, from the matrix |
| `fetch(normalisedIoc)` | Normalised IOC | Normalised result or typed error | Never throws raw provider errors |
| `normalise(raw)` | Provider payload | `signals[]`, `context{}`, `assertions[]` | Pure and unit-testable |
| `health()` | — | `OK` / `DEGRADED` / `UNCONFIGURED` | No network call |
| `quotaCost()` | — | number | Used by the budget guard |

Every adapter returns the same shape. The scoring engine never sees a provider-specific field name.

### 13.5 Collection order

**IPinfo → AbuseIPDB → OTX → VirusTotal.**

Cheapest and most reliable first, so a VirusTotal rate limit still leaves three signals and a usable score.

### 13.6 Pacing and quota

| Rule | Implementation |
|---|---|
| One VT call per investigation | No fan-out to multiple VT endpoints |
| Global token bucket per provider | `provider_quota`, checked before each call |
| Sequential collection | Fixed order, one provider at a time |
| Cache first | Fresh hit consumes zero quota |
| Daily budget guard | Stop live calls at 90% of daily limit; serve cache and mark missing |
| Warn at 20% remaining | Authenticated quota view |
| No background prefetch | Never speculate |
| Graph never triggers VT | Related-node investigation is explicit and separately limited |

### 13.7 Caching

| Property | Rule |
|---|---|
| Key | `(ioc_type, ioc_normalised, provider_key, capability)` |
| Scope | Global, shared across investigations |
| TTL | Per provider, **maximum 24 hours** |
| Deletion coupling | **None** — investigation deletion never removes cache (D20) |
| Manual purge | Administrator endpoint, audited |
| Expiry | Cleanup job removes expired rows |

Suggested TTLs: IPinfo 24 h, AbuseIPDB 6 h, OTX 6 h, VirusTotal 12 h. All are **proposed**, within the 24 h maximum.

### 13.8 What a provider failure does to an investigation

| Provider state | Investigation effect | Score effect | Confidence effect |
|---|---|---|---|
| Success | Included | Signal available | Coverage up |
| Timeout after retries | `PARTIAL` | Signal unavailable; weights renormalise | Coverage down |
| Rate limited | `PARTIAL` | Signal unavailable | Coverage down; user sees reason |
| Unauthorised / not configured | `PARTIAL` or `FAILED` | Signal unavailable | Coverage down |
| Bad response | `PARTIAL` | Signal unavailable; logged for adapter fix | Coverage down |
| Not applicable | Excluded entirely | No effect | No effect (not counted as missing) |
| All fail | `FAILED` | No score | `UNKNOWN` |

---

## 14. Async Job Processing and Cancellation

### 14.1 Why asynchronous

VirusTotal's 4 requests/minute limit plus network latency means a multi-provider investigation can take 5–60 seconds. That exceeds comfortable HTTP request budgets on free hosting and would produce gateway timeouts with no partial result. Async work with polling also gives durable retries, partial results, and cancellation.

### 14.2 Job states

```mermaid
stateDiagram-v2
    [*] --> QUEUED : enqueued
    QUEUED --> RUNNING : claimed with SKIP LOCKED
    QUEUED --> CANCELLED : cancelled before claim
    RUNNING --> SUCCEEDED : work complete
    RUNNING --> FAILED : attempts exhausted
    RUNNING --> CANCELLING : cancel requested
    CANCELLING --> CANCELLED : current step settles
    RUNNING --> QUEUED : lock expired, reclaimed
    SUCCEEDED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

### 14.3 Claiming

- `SELECT ... FOR UPDATE SKIP LOCKED` with `status = 'QUEUED'` and `run_after <= now()`.
- Lock timeout 5 minutes; an expired lock is reclaimable and `attempts` increments.
- `max_attempts = 3`; beyond that the job is `FAILED` and the investigation finalises from whatever was collected.
- One worker per process in V1. Multiple processes are safe because claiming is atomic.

### 14.4 Cancellation semantics (D25)

**Endpoint:** `POST /api/v1/investigations/{id}/cancel`.

| Current state | Response | Behaviour |
|---|---|---|
| `QUEUED` | `202` | Job marked `CANCELLED`; investigation `CANCELLED`; no provider call occurs |
| `COLLECTING` | `202` | `cancel_requested_at` set; investigation `CANCELLING`; worker stops before the next provider call |
| `CANCELLING` | `202` | Idempotent; same state returned |
| `SCORING`, `AI_PENDING` | `409` | Too late; collection already finished |
| `COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED` | `409` | Terminal |
| Unknown / not owned | `404` | No enumeration |

**Already-running provider request.** The system cannot reverse an HTTP request already sent. Two consequences are documented and surfaced:

1. The provider may still process the request and may still count it against quota.
2. The worker waits for the in-flight call to settle (bounded by the 10 s timeout) before moving to `CANCELLED`. It does not abandon a socket and pretend the call never happened.

**Cleanup and persistence.** Cancellation never deletes data. Any `provider_results` collected before cancellation are retained and displayed. The job row is retained with `status = CANCELLED` for audit.

**Partial results.** If at least one usable risk signal was collected, an assessment is computed with renormalised weights, confidence reflects the missing sources, and `verdict_qualifier = PROVISIONAL`. If no usable signal exists, no score is produced and the verdict is `UNKNOWN`. In both cases the UI states that the investigation was cancelled and is incomplete.

> **Design note (Proposed).** The partial-result scoring rule above is an elaboration of D25 rather than a separately approved decision. It is flagged in §30 for confirmation; the alternative is to show evidence without any score.

**Race conditions.**

| Race | Handling |
|---|---|
| Cancel arrives as worker claims | Claim transaction checks `cancel_requested_at`; if set, the job becomes `CANCELLED` without collection |
| Cancel arrives mid-provider-call | Flag is observed after the call settles; no further calls start |
| Cancel and completion collide | Completion is a single transaction; if it commits first, cancel returns `409` |
| Duplicate cancel requests | Idempotent; second returns the same state |
| Worker dies after cancel | Reclaimed job sees `cancel_requested_at` and finalises as `CANCELLED` |
| Cancel during AI | AI is a separate job; cancellation of the investigation does not cancel a completed assessment. AI is skipped if the investigation is cancelled before `AI_PENDING` |

**Idempotency.** Cancellation is a state transition, not a resource creation; repeated calls are safe and return the current state.

### 14.5 Retry policy

| Condition | Retry | Backoff |
|---|---|---|
| Timeout | Yes, max 2 | 1 s, 4 s |
| 5xx | Yes, max 2 | 2 s, 8 s |
| 429 | Only after `reset_at` | Scheduled, not busy-wait |
| 401/403/422 | No | Configuration or contract problem |
| Bad response | No | Adapter defect; log |

### 14.6 Worker safety

- Heartbeat updates `locked_at` every 30 s.
- Graceful shutdown stops claiming and finishes the current provider call.
- Hard kill leaves a lock that expires and is reclaimed.
- Quota is decremented before the call, never after, so a crash cannot overspend.

---

## 15. Risk Scoring and Confidence Model

### 15.1 Two separate questions

| Question | Output | Never influenced by |
|---|---|---|
| How threatening is this evidence? | Risk score 0–100 + band | How many sources answered; AI text |
| How much should we trust this assessment? | Confidence 0–1 + label | The severity of the evidence |

Conflating them is the most common failure in IOC scoring tools. A high score with low confidence is a legitimate and important state.

### 15.2 Signal model

| Signal key | Source | Applies to | Normalisation | Weight |
|---|---|---|---|---|
| `vt_detection_ratio` | VirusTotal | IP, domain, URL, hash | `(malicious + 0.5 × suspicious) / engines_excluding_timeouts`, clamped 0–1; unavailable if engines < 5 | 0.45 |
| `abuse_confidence` | AbuseIPDB | IP | `abuseConfidenceScore / 100` | 0.30 |
| `otx_pulse_pressure` | OTX | IP, domain, URL, hash | `min(1, log10(1 + pulse_count) / 2)` | 0.15 |
| `ipinfo_country` | IPinfo | IP | Context only | 0 |
| `ipinfo_asn` | IPinfo | IP | Context only | 0 |
| `urlhaus_listed` | URLhaus | Domain, URL, hash | `1` if listed, `0` if queried and not listed | **V1.1 only** |

**Excluded from scoring:** VT community reputation, country, ASN, hosting type, open ports, and any AI-generated text.

**Weight totals:** IP = 0.90 (VT 0.45 + AbuseIPDB 0.30 + OTX 0.15); domain/URL/hash = 0.60 (VT 0.45 + OTX 0.15). URLhaus would raise domain/URL/hash to 0.70 in V1.1.

### 15.3 Score formula

```
score = round(100 × Σ(w_i × s_i) / Σw_i)   over available, applicable signals
```

If no signal is available, `score = null` and verdict is `UNKNOWN`.

**Why renormalise:** missing signals must not be treated as zero. Zero-filling drags a malicious indicator toward "clean".

**Example of the bias avoided:** AbuseIPDB 0.90, OTX 0.35, VT unavailable.

- Zero-fill: `0.45×0 + 0.30×0.90 + 0.15×0.35 = 0.3225 → 32` (LOW_RISK) — wrong.
- Renormalised: `(0.270 + 0.0525) / 0.45 = 0.7167 → 72` (HIGH_RISK) — correct.

The missing VT data reduces confidence, not the threat estimate.

### 15.4 Confidence model

| Factor | Definition | Weight |
|---|---|---|
| `coverage` | Available risk weight ÷ total risk weight applicable to this IOC type under the active policy | 0.40 |
| `recency` | Weighted average of `clamp(1 − days/180 × 0.5, 0.5, 1.0)` over available signals | 0.25 |
| `agreement` | `1 − 0.5 × (max(s) − min(s))`; `0.6` when only one signal | 0.20 |
| `source_quality` | Risk-weighted average of static quality: VT 0.9, AbuseIPDB 0.8, OTX 0.6 | 0.15 |

```
confidence = 0.40×coverage + 0.25×recency + 0.20×agreement + 0.15×source_quality
```

### 15.5 Labels, caps, and the breadth rule (D21)

| Condition | Label |
|---|---|
| `confidence ≥ 0.75` and ≥ 3 contributing sources | HIGH |
| `0.50 ≤ confidence < 0.75` | MEDIUM |
| `confidence < 0.50` | LOW |
| **Fewer than 3 independent sources contributed evidence** | **Capped at MEDIUM** |
| Only OTX contributed | Capped at LOW |
| Only one source contributed | Capped at MEDIUM |
| `data_mode = DEMO` | Displayed as DEMO, never as a real confidence |

**Consequence, stated plainly:** domain, URL, and hash investigations have only two applicable V1 providers (VT and OTX). They can therefore **never** report HIGH confidence, even when both answer. IP investigations can reach HIGH only when at least three of VT, AbuseIPDB, and OTX contribute.

**Cap precedence.** When more than one cap applies, the **strictest** wins. An OTX-only result is LOW, not MEDIUM, because the OTX-only cap is stricter than the single-source cap.

**Source-breadth note.** Every result displays: *"Evidence from 2 of 3 applicable sources."* plus a sentence explaining what that means. The note never claims that more sources equal accuracy; it states how many independent observations support the assessment.

**Why not let source count raise confidence:** adding a weak source that agrees with a strong one would inflate confidence without adding information. Breadth is a cap, not a bonus.

### 15.6 Verdict bands

| Score | Verdict |
|---|---|
| `null` | `UNKNOWN` |
| 0–19 | `CLEAN` |
| 20–39 | `LOW_RISK` |
| 40–59 | `SUSPICIOUS` |
| 60–79 | `HIGH_RISK` |
| 80–100 | `CRITICAL` |

**Qualifiers**

- `CLEAN` requires at least one high-quality source with data and `coverage ≥ 0.5`; otherwise `UNKNOWN`.
- `CLEAN` means "no evidence found in the sources checked", never "safe".
- `PROVISIONAL` is applied when confidence is LOW, coverage < 0.5, or the investigation was cancelled.
- Severity is never capped by confidence; both are displayed.

**Display examples**

> **SUSPICIOUS · 44/100 · Confidence HIGH**
> Evidence from 3 of 3 applicable sources.

> **HIGH_RISK · 72/100 · Confidence MEDIUM (PROVISIONAL)**
> Evidence from 2 of 3 applicable sources. One source was rate-limited.

### 15.7 Worked examples

**Example A — IP, three sources, partial disagreement**

- VT: 12 malicious, 5 suspicious, 72 engines → `(12 + 2.5) / 72 = 0.201`
- AbuseIPDB: 87 → `0.87`
- OTX: 3 pulses → `log10(4)/2 = 0.301`

```
(0.45×0.201 + 0.30×0.87 + 0.15×0.301) / 0.90 = 0.4408 → 44 → SUSPICIOUS
```

Coverage 1.00, recency 0.983, agreement 0.666, source quality 0.817 → confidence 0.902. Three sources → HIGH permitted. **Result: SUSPICIOUS, 44, HIGH.**

**Example B — Domain, two sources, no evidence**

- VT: 0/90 → `0`
- OTX: 0 pulses → `0`
- Score `0` → `CLEAN`
- Coverage 1.00; raw confidence ≈ 0.97, but only two sources contributed → **capped at MEDIUM**

**Result: CLEAN, 0, MEDIUM.** Display: *"No known threats found in VirusTotal or OTX. Evidence from 2 of 3 applicable sources; domain investigations have fewer available sources than IP investigations."*

**Example C — Hash, VT only**

- VT: 0.60 → score 60 → `HIGH_RISK`
- Coverage 0.75; one source → capped MEDIUM
- **Result: HIGH_RISK, 60, MEDIUM.** Single-source cap is shown in the rationale.

**Example D — IP, no keys configured**

- Zero applicable signals → `score = null`, verdict `UNKNOWN`, confidence LOW
- **Result: UNKNOWN.** UI: "No configured source supports this indicator. This is not a clean result."

### 15.8 Explainability payload

Every assessment stores:

```json
{
  "scoringVersion": "risk-v1.1.0",
  "score": 44,
  "band": "SUSPICIOUS",
  "confidence": 0.9016,
  "confidenceLabel": "HIGH",
  "sourceCount": 3,
  "sourceBreadthNote": "Evidence from 3 of 3 applicable sources.",
  "factors": { "coverage": 1.0, "recency": 0.983, "agreement": 0.666, "sourceQuality": 0.817 },
  "signals": [
    { "key": "vt_detection_ratio", "value": 0.201, "weight": 0.45, "contribution": 10.1, "provider": "virustotal" },
    { "key": "abuse_confidence", "value": 0.87, "weight": 0.30, "contribution": 29.0, "provider": "abuseipdb" },
    { "key": "otx_pulse_pressure", "value": 0.301, "weight": 0.15, "contribution": 5.0, "provider": "otx" }
  ],
  "missing": [],
  "excluded": [
    { "key": "ipinfo_country", "reason": "CONTEXT_ONLY" },
    { "key": "vt_reputation", "reason": "NOT_A_SCORING_SIGNAL" }
  ],
  "notes": ["Provider disagreement reduced confidence."]
}
```

### 15.9 Calibration

- 30–50 fixtures with expected score, band, confidence, and cap.
- Boundary tests at 19/20, 39/40, 59/60, 79/80.
- Status combinations: all OK, one timeout, one rate-limited, one not-applicable, all failed, cancelled mid-collection.
- Missing-key scenarios per provider.
- Breadth tests: 1, 2, and 3 contributing sources on the same score.
- No accuracy percentage is published without a labelled dataset; the report says "calibrated against N reviewed fixtures".

---

## 16. MITRE ATT&CK Integration

### 16.1 Source and version

| Item | Decision |
|---|---|
| Framework | MITRE ATT&CK Enterprise |
| Version | **v20.1** (current as of November 2026) |
| Format | STIX 2.1 bundle from `attack-stix-data` |
| Ingest | Offline build/release script, pinned version |
| Runtime TAXII | **No** — 50 requests/10 minutes; never a request-time dependency |
| Storage | Local tables, versioned |

### 16.2 Ingestion pipeline

1. Download the pinned `enterprise-attack.json`.
2. Validate the bundle hash; record the version.
3. Parse `attack-pattern` objects: ID and URL from `external_references`, name, description, `x_mitre_is_subtechnique`, `revoked`, `deprecated`, `kill_chain_phases`.
4. Create `attack_tactics` from kill-chain phase names.
5. Create `technique_tactics` join rows.
6. Link sub-techniques to parents by ID prefix (`T1566.001` → `T1566`).
7. Upsert idempotently; mark removed objects rather than deleting history.
8. Sanity checks:
   - 15 Enterprise tactics.
   - Approximately 227 techniques and 479 sub-techniques for v20.x, with drift allowed.
   - Every technique has at least one tactic.
   - Every technique has a valid MITRE URL.
   - No duplicate IDs.
9. Store `attack_version` on every row and every assertion.

### 16.3 Assertion rules

| Source | Rule | Confidence |
|---|---|---|
| OTX pulse `attack_ids` | Only IDs present in the pulse returned for this IOC | LOW–MEDIUM |
| Analyst manual tag (V1.1) | Explicit, audited user action | HIGH (human) |

**Forbidden:** LLM-generated technique IDs; inference from malware family names; inference from VT tags; applying a whole pulse's techniques to every indicator as if each were individually observed.

**Provenance is mandatory:** `investigation_id`, `provider_result_id`, `technique_id`, `source`, `source_ref`, `confidence`, `asserted_at`, `attack_version`.

### 16.4 Why a seed list cannot work

| Approach | Problem |
|---|---|
| Seed 8–10 techniques | Most real IDs do not resolve; UI shows blanks |
| One tactic string per technique | Tactics are many-to-many; v19 split Defense Evasion into Stealth and Defense Impairment |
| Store IDs in JSON | No integrity, provenance, dedupe, or queryability |
| Parse "pulse metadata" without a schema | Field shape must be verified against a real response |

### 16.5 Display

1. Load assertions for the investigation.
2. Join techniques and tactics.
3. Roll up sub-techniques to parents, clearly marked.
4. Exclude revoked and deprecated from active lists.
5. Deduplicate by technique ID, merging sources.
6. Cap at 20 techniques, sorted by confidence and recency.

**Card:** technique ID, name, tactics, source and date, "provider-asserted, not independently verified", MITRE link.

**Empty state:** "No ATT&CK techniques were asserted by the available sources." Honesty beats fabrication.

### 16.6 Non-goals

No inference from malware families, no actor attribution, no detection coverage scoring, no Navigator export in V1, Enterprise domain only.

---

## 17. Relationship Graph Design

### 17.1 Purpose and limits

The graph is a **pivot aid**, not proof. It answers: "What else appeared alongside this indicator in the same source?" It never implies causation, attribution, or ownership.

### 17.2 Data model

`iocs` (canonical nodes) and `ioc_relationships` (edges).

| Edge field | Meaning |
|---|---|
| `src_ioc_id`, `dst_ioc_id` | Canonical nodes |
| `relation_type` | `pulse_co_occurrence` in V1; others reserved |
| `source_provider` | `otx`, `mock` |
| `source_ref` | Pulse ID — **NOT NULL** |
| `confidence` | Provider-asserted, not a probability |
| `first_seen`, `last_seen` | Observation window |
| `first_investigation_id` | Provenance of first observation, nullable |

**V1 edge types:** `pulse_co_occurrence` only, plus deterministic mock edges. Reserved values (`resolves_to`, `communicates_with`, `downloaded_from`, `contains`, `sibling`) are not produced in V1.

**Why not VT relationships in V1:** each endpoint is a separate API call; at 4 requests/minute one expansion can consume minutes of quota.

### 17.3 Extraction rules

1. From the OTX pulse already fetched.
2. Take indicators in the same pulse.
3. Validate each with the shared validator.
4. Normalise.
5. Drop self-references and duplicates.
6. Cap at 20 related IOCs.
7. Store pulse ID and name as `source_ref`.
8. No pulses → no edges. An empty graph is valid.

### 17.4 API response shape

`GET /api/v1/investigations/{id}/graph` with `depth=1` (reject `>1`) and `limit` max 25.

```json
{
  "center": { "ioc": "203.0.113.10", "type": "IP", "riskScore": 44, "verdict": "SUSPICIOUS" },
  "nodes": [
    { "id": "ioc_1", "ioc": "203.0.113.10", "type": "IP", "isCenter": true },
    { "id": "ioc_2", "ioc": "example.com", "type": "DOMAIN", "riskScore": null, "verdict": "UNKNOWN" }
  ],
  "edges": [
    { "source": "ioc_1", "target": "ioc_2", "relation": "pulse_co_occurrence", "sourceProvider": "otx", "sourceRef": "pulse_123" }
  ],
  "meta": { "truncated": false, "maxNodes": 25, "depth": 1 }
}
```

No raw payloads, no auto-investigation, no server-side fetching of related indicators.

### 17.5 Frontend

| Decision | Choice |
|---|---|
| Library | React Flow |
| Layout | Deterministic radial or dagre; no physics |
| Node colour | By IOC type; risk as ring or badge, not colour alone |
| Edge label | Relationship type; click for provenance |
| Cap | 25 nodes, truncation notice |
| Fallback | Always-available table |
| Keyboard | Tab to node; Enter opens confirmation |
| Mobile | Table by default |

### 17.6 Click behaviour

1. Click opens a dialog: IOC, type, source, and "This will query threat intelligence providers."
2. Options: **Cancel**, **Check cache**, **New investigation**.
3. Never fire on click.
4. Graph-initiated investigations are rate-limited separately (5 per 10 minutes).
5. Show remaining quota before confirming if low.

### 17.7 Security and performance

- Node labels are untrusted; React escapes them; no `dangerouslySetInnerHTML`.
- Validate every related IOC before storage.
- Never resolve DNS, fetch URLs, or connect to an IOC.
- Private IPs are labelled as context, never safe or malicious.
- One query with joins; payload under 100 KB for 25 nodes.
- Graph response cached for the investigation lifetime.

---

## 18. AI Integration and Consent Model

### 18.1 Role and hard boundary

The AI turns existing evidence into readable prose. It is a presentation layer, not a participant.

| May | May not |
|---|---|
| Summarise signals in plain language | Change score, band, or verdict |
| Explain why the score is what it is | Add a signal that was not collected |
| Suggest defensive next steps | Assert a technique ID outside the database |
| Describe potential impact in general terms | Claim a source said something it did not |
| State that evidence is thin | Invent indicators, actors, or campaigns |

**Enforcement:** AI output lives in `ai_analyses`; the scoring module has no import of the AI module, checked statically in CI. A reviewer can verify by searching for `ai_analyses` in scoring code and finding zero references.

### 18.2 Consent model (D22)

**Default: AI is disabled.** Two gates must both be open.

| Gate | Scope | Stored | Revocable |
|---|---|---|---|
| **Deployment consent** | Whole deployment | `users.ai_consent_at` | Yes |
| **Per-investigation override** | One investigation | `investigations.ai_requested` | Yes, before the call |

Rules:

1. Without deployment consent, the AI panel shows a disclosure and a consent action. No external call is possible.
2. With consent granted, each investigation still defaults to **no AI**; the user opts in explicitly, or sets a session preference.
3. Per-investigation opt-in **cannot** bypass missing deployment consent.
4. Consent grant and revocation write an audit event.
5. Revocation prevents new calls and deletes stored AI text on request.
6. DEMO never calls AI, regardless of consent.

### 18.3 Data flow

```mermaid
flowchart TD
    A["User requests AI summary"] --> B{"Deployment consent granted?"}
    B -- "No" --> C["Show disclosure"]
    C -->|"Declined"| D["AI unavailable - investigation unaffected"]
    C -->|"Granted"| E["Store consent timestamp and audit event"]
    E --> F{"Per-investigation opt-in?"}
    B -- "Yes" --> F
    F -- "No" --> G["No AI call - panel shows disabled"]
    F -- "Yes" --> H["Build minimised projection"]
    H --> I["External AI provider"]
    I --> J{"Valid schema?"}
    J -- "No" --> K["Record INVALID_OUTPUT - investigation unchanged"]
    J -- "Yes" --> L["Store advisory text"]
    L --> M["Display with advisory label"]
    K --> M
```

### 18.4 What is sent, and to whom

| Sent | Not sent |
|---|---|
| IOC value and type | Identity, IP address, session data |
| Score, band, confidence, factors, source count | API keys or headers |
| Signal keys, values, weights, contributions | Raw provider payloads |
| Provider statuses and safe error codes | Other investigations |
| Truncated pulse names and tags (≤ 500 chars each) | Full provider descriptions |

**Disclosure text (required before the first call):**

> "To generate a summary, ThreatIntel Hub will send the indicator you investigated, the computed score and its supporting signals, and short excerpts of provider metadata to **[provider name]**. No account or personal data is sent. **[Provider]** may retain this data according to its own policy, and free tiers may use inputs to improve their models. The summary is advisory and cannot change your score or verdict."

### 18.5 Provider abstraction

| Option | Use | Note |
|---|---|---|
| Gemini free tier | Default if a key exists | Limits undocumented; free data may train Google; model IDs change |
| OpenAI-compatible endpoint | Configurable alternative | Same shape; swap base URL and model |
| Local Ollama | Development, offline demos | Not deployable on free PaaS |
| Disabled | Default in DEMO and CI | Product fully usable without AI |

One internal function: `generateAnalysis(evidence) → structuredResult`. No vendor SDK leaks outside the adapter.

### 18.6 Prompt and validation

**Input:** the projection in §18.4, clearly delimited and labelled as untrusted data.

**Output schema:**

```json
{
  "summary": "40-400 chars",
  "whySuspicious": ["max 3, each <= 160 chars"],
  "potentialImpact": "<= 240 chars",
  "recommendedActions": ["max 5, each <= 120 chars"],
  "confidence": "LOW | MEDIUM | HIGH",
  "evidenceGaps": ["max 3"]
}
```

| Validation step | Failure action |
|---|---|
| JSON parses | Retry once with "return only JSON" |
| Schema matches | Reject; `INVALID_OUTPUT` |
| Length limits | Truncate, re-check |
| No technique IDs outside the provided list | Reject |
| No URLs or new indicators | Reject |
| `confidence` consistent with computed label | Override with computed value; log mismatch |

### 18.7 Prompt-injection defence

| Threat | Control |
|---|---|
| Pulse name contains instructions | Untrusted-data framing; truncation; system prompt states evidence is data |
| Provider text contains a URL | URLs stripped from projection; output rejects new URLs |
| Output adds a technique | Closed list; validation rejects unknown IDs |
| Output tries to change the verdict | No code path applies AI text to the assessment |
| Output contains HTML | Rendered as text; never as HTML |
| Output is enormous | `max_tokens` plus length validation |
| Model swapped | Provider and model recorded per row |

**Residual risk:** injection can shape tone. Acceptable because the text is labelled advisory and cannot change numbers. Not acceptable to shape data, which is why it never touches it.

### 18.8 Failure matrix

| Condition | Status | User sees | Investigation |
|---|---|---|---|
| Consent not granted | `CONSENT_REQUIRED` | Disclosure prompt | Unchanged |
| AI disabled by config | `DISABLED` | "AI summary is turned off." | Unchanged |
| No API key | `UNAVAILABLE` | "AI is not configured." | Unchanged |
| 429 | `RATE_LIMITED` | "Temporarily unavailable. Try later." | Unchanged |
| Timeout (> 20 s) | `TIMEOUT` | "Summary timed out." + retry | Unchanged |
| Invalid JSON after retry | `INVALID_OUTPUT` | "Summary could not be generated." | Unchanged |
| Model refuses | `REFUSED` | "AI declined to summarise this evidence." | Unchanged |
| Budget exhausted | `RATE_LIMITED` | "Daily AI limit reached." | Unchanged |
| Valid | `OK` | Summary panel | Unchanged |

**Rule:** AI failure is a footnote, never an error page. The investigation is complete before AI is called.

### 18.9 Budget and cost control

| Control | Value |
|---|---|
| Default | Off in DEMO; opt-in in PRIVATE |
| Per investigation | One call maximum |
| Per day | 50 analyses (configurable) |
| Token cap | Input ≤ 2,000; output ≤ 500 |
| Cache | Same `input_hash` returns stored result; never re-billed |
| Kill switch | Environment flag, no deploy required |

### 18.10 Display and export

- Separate card, distinct background, label: **"AI-generated summary · advisory only · does not affect the score"**.
- Always accompanied by the deterministic breakdown.
- Regenerate replaces the row when budget permits.
- Export includes AI text only when consent was active at generation time.

---

## 19. Authentication and Authorization

### 19.1 Two deployment modes

| Mode | Read | Write | Purpose |
|---|---|---|---|
| **DEMO** | Public | None | Portfolio, review, screenshots |
| **PRIVATE** | Session only | Session only | Real investigations with real keys |

`DEPLOYMENT_MODE` is read at startup, exposed via `GET /config`, and enforced server-side on every route. It is never inferred from the presence of a key.

### 19.2 Single seeded owner account (D28)

| Aspect | Decision |
|---|---|
| Accounts | **Exactly one**, seeded at bootstrap |
| Credential | Shared passphrase, Argon2id hash held in `ADMIN_PASSPHRASE_HASH` |
| Verification | Compared against the seeded user in constant time |
| Session | Opaque 256-bit token, hashed at rest, `HttpOnly` cookie |
| Cookie flags | `Secure`, `SameSite=Lax`, `Path=/` |
| Lifetime | 7 days idle, 30 days absolute |
| Logout | Server-side revocation |
| Rotation | New token on login; previous invalidated |
| Brute force | 5 attempts per 15 minutes per IP, then backoff |

**Initialisation sequence (specified, not implemented):**

1. Migration creates `users` and `sessions`.
2. Bootstrap step inserts the owner if absent, using `OWNER_EMAIL` and a role of `OWNER`.
3. Startup fails in PRIVATE mode if `ADMIN_PASSPHRASE_HASH` is missing.
4. No registration endpoint exists in V1.

### 19.3 Roles

| Role | V1 | Capabilities |
|---|---|---|
| `ANONYMOUS` | DEMO | Read mock investigations, ATT&CK, public provider status |
| `OWNER` | PRIVATE | All investigation actions, own data, AI consent |
| `ADMIN` | PRIVATE | Owner plus audit log and cache purge |

V1 collapses OWNER and ADMIN into one account but keeps the role field so checks are written against a role, not "logged in".

### 19.4 Ownership enforcement

| Check | Rule | Failure |
|---|---|---|
| Session present | Required in PRIVATE | `401` |
| Investigation ownership | `owner_id = session.user_id` | `404` (not `403`, to avoid enumeration) |
| DEMO read | `data_mode = DEMO` only | `404` |
| Delete | Owner only | `404` |
| Cancel | Owner only | `404` |
| Audit | `ADMIN` | `403` |
| Cache purge | `ADMIN` | `403` |

### 19.5 Limitations of a single-owner deployment

| Limitation | Consequence | Acceptable because |
|---|---|---|
| No sharing | Cannot send a result to a colleague inside the tool | JSON export exists |
| No per-user quotas | All usage counts against one budget | One user |
| Coarse audit | Actor is always the owner | Single operator |
| One credential | Compromise affects everything | Rate limiting, HTTPS, revocation |
| No password reset | Recovery requires environment access | Owner controls the host |

### 19.6 Path to multi-user

1. Add a registration or invitation flow.
2. Set `owner_id` on new investigations from the session.
3. Add per-user rate limits and AI budgets.
4. Add `role = ANALYST` with read-only access to own data.
5. Add audit actor granularity.
6. No schema migration is required for ownership; the columns already exist.

### 19.7 Secrets

| Secret | Storage | Exposure |
|---|---|---|
| `DATABASE_URL` | Host environment | Never logged |
| Provider keys | Host environment | Never sent to client |
| `SESSION_SECRET` | Host environment | Never logged |
| `ADMIN_PASSPHRASE_HASH` | Host environment | Never logged |
| `AI_API_KEY` | Host environment | Never logged |

No `.env` in the repository; `.env.example` lists names only. Startup fails loudly if required secrets are missing in PRIVATE mode.

### 19.8 CSRF and headers

`SameSite=Lax` plus double-submit token; same-origin CORS; CSP `default-src 'self'`; `nosniff`; `Referrer-Policy: strict-origin-when-cross-origin`; frame denial; HSTS in production; Permissions-Policy disabling camera, microphone, geolocation.

---

## 20. Security and Privacy Architecture

### 20.1 Assets

| Asset | Sensitivity | Impact if compromised |
|---|---|---|
| Provider API keys | High | Quota theft, suspension, cost |
| Database contents | Medium | Investigation history, analyst interest |
| Session tokens | High | Full account access |
| AI API key | Medium | Cost, quota theft |
| Audit log | Medium | Loss of accountability |
| Verdict integrity | High | The product's entire value |

### 20.2 Trust boundaries

```mermaid
flowchart LR
    U["Browser - untrusted input"] -->|TLS| API["API - trusted code"]
    API -->|TLS| P["Providers - untrusted content"]
    API --> DB[("Database - trusted store")]
    API -->|consent gated| AI["AI provider - untrusted output"]
```

Everything crossing from a provider or the AI into the UI is untrusted text.

### 20.3 STRIDE summary

| Threat | Scenario | Control | Residual |
|---|---|---|---|
| Spoofing | Guessed session token | 256-bit token, hashed, `HttpOnly` | Negligible |
| Spoofing | Passphrase brute force | Argon2id, rate limit, backoff | Low |
| Tampering | Crafted IOC reaches internal services (SSRF) | Never fetch the IOC; validate and store only | Very low |
| Tampering | Client submits fake signals | Score computed only from provider responses | Very low |
| Tampering | SQL injection | Parameterised ORM queries | Very low |
| Repudiation | User denies deletion | Audit tombstone | Low |
| Disclosure | Raw payload leaks via API | Never serialised; `rawAvailable` flag | Low |
| Disclosure | ID enumeration | UUID/ULID public IDs; `404` on mismatch | Low |
| Disclosure | Secret in bundle or logs | CI bundle scan; logger redaction | Low |
| DoS | Investigation flood | Rate limits, idempotency, quota guard, auth | Medium |
| DoS | Quota exhaustion | Budget guard, per-session limits, cache-first | Medium |
| Elevation | Anonymous reaches private routes | Mode check on every route | Low |
| Elevation | IDOR on another investigation | Owner check; `404` | Low |

### 20.4 Abuse cases

| # | Abuse case | Control |
|---|---|---|
| A1 | Quota exhaustion by looping the API | PRIVATE mode for live keys; per-session limits; daily budget guard |
| A2 | Prompt injection via pulse name | Untrusted framing, truncation, closed technique list, output validation |
| A3 | Stored XSS via provider label | React escaping, no `dangerouslySetInnerHTML`, CSP |
| A4 | Malicious link in AI output | URLs stripped from input; output rejects new URLs |
| A5 | Indicator harvesting | Rate limits, no bulk API, audit; accepted residual |
| A6 | Fake "clean" verdict | Renormalised scoring, coverage display, no manual override |
| A7 | Demo confusion | Persistent badge, `data_mode` in API and export |
| A8 | Graph pivot bomb | Confirmation dialog, depth 1, 25-node cap, separate limit |
| A9 | Log injection | Structured JSON logs, control characters stripped |
| A10 | Deletion evasion | Tombstone retained; single-user impact is low |
| A11 | Quota-state inference | Quota detail authenticated only (D24) |
| A12 | Consent bypass for AI | Server-side gate; no client-only flag |

### 20.5 Privacy principles

| Principle | Implementation |
|---|---|
| Data minimisation | AI receives a projection, not raw payloads; API never returns raw payloads |
| Purpose limitation | Evidence is used for assessment and display only |
| Retention limits | Raw payloads 30 days; cache ≤ 24 h; investigations 365 days or until deleted |
| Deletion | Hard delete of investigation data; tombstone without IOC |
| Transparency | Disclosure before AI; data-sources and licence page |
| Consent | Deployment-wide AI consent plus per-investigation opt-in |
| No covert collection | No telemetry beyond operational logs; no third-party analytics |

### 20.6 Data leaving the system

| Recipient | What is sent | When |
|---|---|---|
| VirusTotal | The normalised IOC | Every live investigation of a supported type |
| AbuseIPDB | IP address | Live IP investigations |
| OTX | The normalised IOC | Live investigation of a supported type |
| IPinfo | IP address | Live IP investigations |
| AI provider | Projection in §18.4 | Only with consent and opt-in |
| Hosting platform | Standard request metadata | Always |

This table is reproduced on the "Data sources and privacy" page in the UI.

### 20.7 Accepted risks

| Risk | Why accepted | Mitigation |
|---|---|---|
| Public DEMO reveals product logic | Transparency is the point | No real data or keys |
| Provider data may be inaccurate | Product reports what sources say | Confidence and provenance |
| Rate limits bypassable with many IPs | Cost of defence exceeds impact | Daily provider budget caps total damage |
| Single-instance limits | One deployment | Documented; shared store if scaled |

---

## 21. Investigation Deletion and Cache Retention

### 21.1 The separation (D20, D27)

| Concern | Investigation data | Shared provider cache |
|---|---|---|
| Scope | One submission | Any IOC, any investigation |
| Key | `investigation_id` | `(ioc_type, ioc_normalised, provider_key, capability)` |
| Lifetime | Until deleted, or 365 days | Per-provider TTL, **max 24 h** |
| Deleted with investigation | Yes | **Never** |
| Contains user identity | No | No |
| Purpose | History and evidence | Quota and latency reduction |

Deleting an investigation removes what the user submitted and what was concluded. It does not remove a provider response that any future investigation of the same IOC would fetch again anyway.

### 21.2 Deletion lifecycle

```mermaid
flowchart TD
    A["DELETE investigation"] --> B{"Owner or ADMIN?"}
    B -- "No" --> C["404 not found"]
    B -- "Yes" --> D["Begin transaction"]
    D --> E["Cascade delete jobs, provider_results, risk_assessments, ai_analyses, result_techniques, idempotency_keys"]
    E --> F["Null ioc_relationships.first_investigation_id"]
    F --> G{"Other investigations reference this IOC?"}
    G -- "Yes" --> H["Keep iocs row; clear last_verdict and last_risk_score"]
    G -- "No" --> I{"Referenced by any edge?"}
    I -- "Yes" --> H
    I -- "No" --> J["Delete iocs row"]
    H --> K["Hard delete investigation row"]
    J --> K
    K --> L["Insert audit tombstone: id, action, timestamp only"]
    L --> M["Commit"]
    M --> N["204 No Content"]
    O["provider_cache untouched"] -.-> M
```

### 21.3 Tombstone contents

| Stored | Never stored |
|---|---|
| Investigation UUID | IOC value or normalised form |
| Action (`INVESTIGATION_DELETED`) | Score, band, verdict |
| Actor type | Provider payloads |
| Timestamp | AI text |
| Request ID | IP address in clear (hash only) |

### 21.4 Cache retention controls

| Control | Value |
|---|---|
| Maximum TTL | 24 hours, absolute |
| Per-provider TTL | VT 12 h, AbuseIPDB 6 h, OTX 6 h, IPinfo 24 h (proposed) |
| Automatic expiry | Cleanup job deletes expired rows |
| Manual purge | `POST /api/v1/admin/cache/purge` (ADMIN), optional provider filter, audited |
| Deletion coupling | None |

### 21.5 Privacy implications, stated plainly

1. Deleting an investigation does **not** immediately remove the provider response for that IOC from the shared cache; it remains for at most the provider TTL (≤ 24 h).
2. The cached record contains the provider's response, not the user's identity or the investigation's conclusion.
3. If the user requires immediate removal, an administrator can run the manual purge for that IOC or provider.
4. Graph edges are provider-derived and survive deletion; they contain no user data.
5. Audit tombstones are retained for 90 days and contain no IOC value.

### 21.6 Retention summary

| Data | Retention |
|---|---|
| Investigation, assessment, AI text | Until deleted, or 365 days |
| Provider raw payload | 30 days, then nulled |
| Provider cache | ≤ 24 h |
| Graph edges | Indefinite (provider facts) |
| Audit events | 90 days |
| Sessions | 7 days idle / 30 days absolute |
| Idempotency keys | 24 h |

---

## 22. Provider Quotas, Rate Limits, and Failure Handling

### 22.1 Verified limits

| Provider | Limit | Status |
|---|---|---|
| VirusTotal | 4 req/min, 500/day, non-commercial | **Verified** |
| AbuseIPDB | 1,000 checks/day, non-commercial | **Verified** |
| OTX | Free with key; limits undocumented | **Unverified** |
| IPinfo Lite | Unlimited country + ASN | **Verified** (fair-use caveat unknown) |
| AI (Gemini free) | No published numbers; observed ~5 RPM/20 RPD Flash, 15 RPM/500 RPD Flash-Lite | **Observed only** |

### 22.2 Public versus private information (D24)

| Endpoint | Auth | Returns |
|---|---|---|
| `GET /providers` | Public in DEMO; session in PRIVATE | Key, display name, capabilities, `OK`/`DEGRADED`/`UNCONFIGURED` |
| `GET /providers/quota` | Session (ADMIN) | `used`, `limit`, `reset_at`, per provider and window |
| `GET /ai/usage` | Session | Daily used/limit and consent state |

**Never public:** API keys, account identifiers, remaining quota, reset times, usage history, or error bodies that contain credentials.

### 22.3 Budget guard

- Check `provider_quota` before every call.
- Stop live calls at 90% of the daily limit; serve cache and mark `missing`.
- Warn at 20% remaining in the authenticated UI.
- Never prefetch or speculate.
- Cancellation does not refund quota already consumed.

### 22.4 Failure behaviour

| Condition | Investigation | Score | Confidence | User message |
|---|---|---|---|---|
| Timeout | `PARTIAL` | Renormalised | Lower | "Source timed out." |
| Rate limited | `PARTIAL` | Renormalised | Lower | "Quota reached; retry after reset." |
| Unauthorised | `PARTIAL`/`FAILED` | Renormalised or none | Lower | "Source is not configured correctly." |
| Bad response | `PARTIAL` | Renormalised | Lower | "Source returned an unexpected response." |
| Not applicable | Unchanged | Unchanged | Unchanged | Listed under excluded, not missing |
| All fail | `FAILED` | None | `UNKNOWN` | Per-provider reasons |
| Cancelled | `CANCELLED` | Optional, provisional | Lower | "Cancelled; evidence incomplete." |

### 22.5 Retry matrix

| Status | Retry | Delay |
|---|---|---|
| Timeout | 2 | 1 s, 4 s |
| 5xx | 2 | 2 s, 8 s |
| 429 | Scheduled after reset | Not busy-wait |
| 401/403/422 | No | — |
| Malformed body | No | Adapter defect |

---

## 23. API Design and Endpoint Planning

### 23.1 Conventions

- Base path `/api/v1`; JSON only.
- Errors: RFC 9457 `application/problem+json`.
- `X-Request-Id` on every response.
- `Idempotency-Key` on create.
- Cursor pagination, `limit` ≤ 100.
- Rate-limit headers: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, `Retry-After`.
- Session cookie auth; no key in the SPA.
- ISO 8601 UTC timestamps.
- No raw provider payloads in any response.

### 23.2 Endpoints

| Method | Path | Purpose | Auth | Success |
|---|---|---|---|---|
| GET | `/health` | Liveness | Public | 200 |
| GET | `/ready` | DB and config readiness | Public | 200/503 |
| GET | `/config` | Mode, supported types, versions, AI availability | Public | 200 |
| POST | `/auth/login` | Authenticate | Public | 200 |
| POST | `/auth/logout` | Revoke session | Session | 204 |
| GET | `/auth/session` | Current session | Public | 200/401 |
| GET | `/providers` | Provider status and capabilities | Public in DEMO; session in PRIVATE | 200 |
| GET | `/providers/quota` | Account-specific quota | ADMIN | 200 |
| POST | `/investigations` | Create and enqueue | Session | 202 |
| GET | `/investigations` | List and search | Session | 200 |
| GET | `/investigations/{id}` | Full detail | Session | 200 |
| GET | `/investigations/{id}/status` | Lightweight polling | Session | 200 |
| GET | `/investigations/{id}/graph` | Bounded graph | Session | 200 |
| POST | `/investigations/{id}/cancel` | Cancel | Session | 202/409 |
| POST | `/investigations/{id}/refresh` | Re-run with fresh data | Session | 202 |
| POST | `/investigations/{id}/analysis` | Request AI summary | Session | 202/403 |
| GET | `/investigations/{id}/export` | JSON export | Session | 200 |
| DELETE | `/investigations/{id}` | Delete investigation | Session | 204 |
| GET | `/dashboard/summary` | Basic totals | Session | 200 |
| GET | `/attack/techniques` | Technique lookup | Public | 200 |
| GET | `/attack/techniques/{id}` | Technique detail | Public | 200 |
| GET | `/ai/usage` | AI budget and consent | Session | 200 |
| POST | `/me/ai-consent` | Grant or revoke consent | Session | 200 |
| POST | `/admin/cache/purge` | Manual cache purge | ADMIN | 200 |
| GET | `/audit` | Security events | ADMIN | 200 |

### 23.3 Error model

```json
{
  "type": "https://threatintel.example/errors/unsupported-ioc-type",
  "title": "Unsupported IOC type",
  "status": 422,
  "code": "UNSUPPORTED_IOC_TYPE",
  "detail": "Email indicators are not supported in V1. Supported: IP, domain, URL, file hash.",
  "requestId": "req_01J...",
  "errors": []
}
```

| Status | When |
|---|---|
| 400 | Malformed JSON or missing field |
| 401 | No session |
| 403 | Authenticated but not allowed, or consent missing |
| 404 | Not found or not owned |
| 409 | Idempotency conflict, terminal state, cancel too late |
| 422 | Valid syntax, unsupported semantics |
| 429 | Rate limited; `Retry-After` present |
| 503 | Provider or database degraded |

### 23.4 Create investigation

```http
POST /api/v1/investigations
Idempotency-Key: 5b1c...
Content-Type: application/json

{ "ioc": "203.0.113.10", "forceRefresh": false, "ai": false }
```

```json
{
  "id": "inv_01J8...",
  "status": "QUEUED",
  "ioc": "203.0.113.10",
  "iocType": "IP",
  "dataMode": "LIVE",
  "pollUrl": "/api/v1/investigations/inv_01J8.../status",
  "createdAt": "2026-11-25T10:15:00Z"
}
```

### 23.5 Detail response (abridged)

```json
{
  "id": "inv_01J8...",
  "ioc": "203.0.113.10",
  "iocType": "IP",
  "status": "PARTIAL",
  "dataMode": "LIVE",
  "risk": {
    "score": 44,
    "band": "SUSPICIOUS",
    "confidence": 0.90,
    "confidenceLabel": "HIGH",
    "sourceCount": 3,
    "sourceBreadthNote": "Evidence from 3 of 3 applicable sources.",
    "verdict": "SUSPICIOUS",
    "qualifier": null,
    "scoringVersion": "risk-v1.1.0",
    "breakdown": [
      { "key": "abuse_confidence", "value": 0.87, "weight": 0.30, "contribution": 29.0, "provider": "abuseipdb" }
    ],
    "missing": [{ "key": "otx_pulse_pressure", "reason": "RATE_LIMITED" }]
  },
  "providers": [
    { "key": "virustotal", "status": "OK_WITH_DATA", "sourceMode": "LIVE", "latencyMs": 412 },
    { "key": "abuseipdb", "status": "OK_WITH_DATA", "sourceMode": "LIVE", "latencyMs": 220 },
    { "key": "otx", "status": "RATE_LIMITED", "errorCode": "PROVIDER_RATE_LIMITED" }
  ],
  "attack": [
    { "id": "T1566", "name": "Phishing", "tactics": ["initial-access"], "source": "OTX_PULSE", "sourceRef": "pulse_123" }
  ],
  "ai": null,
  "cancelledAt": null,
  "createdAt": "2026-11-25T10:15:00Z",
  "completedAt": "2026-11-25T10:15:18Z"
}
```

### 23.6 Cancellation

```http
POST /api/v1/investigations/inv_01J8.../cancel
```

```json
{ "id": "inv_01J8...", "status": "CANCELLING", "cancelRequestedAt": "2026-11-25T10:15:12Z" }
```

`409` if the investigation is already terminal or already scoring.

### 23.7 API decisions

| Decision | Reason |
|---|---|
| `202` + polling | Avoids timeouts; supports partial results and cancellation |
| `Idempotency-Key` | Prevents duplicate jobs and quota burn |
| Problem+json | Standard, machine-readable |
| Cursor pagination | Stable under inserts |
| No raw payloads | Reduces XSS and disclosure surface |
| Separate `/status` | Cheap polling |
| Quota on a separate authenticated route | D24 |
| OpenAPI 3.1 as deliverable | Contract tests and generated types |

---

## 24. UI and User Experience Planning

### 24.1 Primary journey

1. Paste an indicator into the search box.
2. Client shows a format hint; the server decides the type.
3. Submit → progress panel appears, polling begins.
4. Per-provider rows advance: pending, running, done, failed, skipped.
5. Result appears: **SUSPICIOUS · 44/100 · Confidence HIGH**, with a breadth note.
6. Breakdown table shows each signal, weight, and contribution.
7. Missing panel states what was not checked and why.
8. Cancellation is available while the investigation is queued or collecting.
9. Export JSON for the write-up.

### 24.2 Screen inventory

| Screen | Purpose | Key states |
|---|---|---|
| Home / search | Entry point, recent investigations | Empty, typing, error |
| Investigation progress | Live status, cancel action | Queued, collecting, cancelling, failed |
| Investigation result | Score, confidence, breakdown, providers, ATT&CK, graph, AI | Complete, partial, failed, cancelled, unknown |
| History | List, filters, search | Empty, loading, error |
| IOC timeline | Prior investigations of one indicator | Empty, single, multiple |
| ATT&CK catalogue | Search and detail | Empty, results |
| Provider status | Availability; quota when authenticated | Public, authenticated |
| Settings | AI consent, data sources, retention | Default, consent granted |
| Delete confirmation | Irreversible action | Confirm, cancelled |

### 24.3 Result page composition

| Section | Content | Rules |
|---|---|---|
| Header | IOC, type, status, data mode badge | DEMO badge persistent |
| Verdict card | Score, band, confidence, breadth note, qualifier | Never colour-only |
| Breakdown | Signal, value, weight, contribution, provider | Contributions sum to score |
| Missing panel | Signal, reason, effect | Always present, even if empty |
| Provider panel | Status, latency, source mode, error code | No raw payloads |
| ATT&CK | Technique cards with provenance | Explicit empty state |
| Graph | React Flow + table fallback | Confirmation on click |
| AI | Advisory card, consent state | Never adjacent to score without label |

### 24.4 Interaction rules

- No business logic in components; the server decides verdict and capability.
- Every async section has four states: loading, empty, error with retry, success.
- Destructive actions require a typed or explicit confirmation.
- Cancellation is idempotent from the UI's perspective; the button disables after the request.
- The graph is never the only representation of a relationship.
- A "CLEAN" result always shows the sentence explaining what was checked.

### 24.5 Accessibility

- Keyboard completion of the primary journey.
- Visible focus on every control, including graph nodes.
- Table fallback for the graph, reachable by keyboard.
- Live region announcements for status changes.
- AA contrast for text and badges.
- `prefers-reduced-motion` respected.

### 24.6 Responsive behaviour

| Breakpoint | Behaviour |
|---|---|
| Desktop | Full layout, graph visible |
| Tablet | Graph collapsed by default, table first |
| Mobile | Table only; graph optional; sticky verdict header |

### 24.7 Empty and error copy

| Situation | Copy |
|---|---|
| No evidence | "No evidence found in the sources we could check." |
| Nothing applicable | "No configured source supports this indicator. This is not a clean result." |
| All providers failed | "No source returned usable data. See the reasons below." |
| Cancelled | "Investigation cancelled. Evidence collected before cancellation is shown and may be incomplete." |
| AI unavailable | "The summary is unavailable. Your assessment is unaffected." |

---

## 25. DEMO and PRIVATE Deployment Modes

### 25.1 Comparison

| Dimension | DEMO | PRIVATE |
|---|---|---|
| Data source | Mock provider only | Live providers |
| Read access | Public | Session required |
| Write access | None | Session required |
| AI | Always off | Consent-gated, opt-in |
| Quota | Not applicable | Enforced |
| Badge | Persistent "DEMO DATA" | None |
| Database | Separate from production | Production |
| Purpose | Portfolio, review, screenshots | Real investigations |

### 25.2 Mode rules

1. `DEPLOYMENT_MODE` is read at startup and exposed by `GET /config`.
2. DEMO rejects every write with `403`, including cancel and delete.
3. DEMO investigations are seeded fixtures, never generated on demand.
4. PRIVATE never serves mock data; missing keys produce `FAILED`, not fake results.
5. A DEMO investigation can never be promoted to LIVE.
6. Export includes `dataMode`, so a downloaded report cannot be mistaken for live.

### 25.3 Topology

```mermaid
flowchart LR
    subgraph Demo["DEMO deployment"]
        D1["Static SPA"]
        D2["API - read only"]
        D3[("Demo database - mock")]
        D1 --> D2 --> D3
    end
    subgraph Prod["PRIVATE deployment"]
        P1["Static SPA"]
        P2["API + worker"]
        P3[("Production database")]
        P1 --> P2 --> P3
    end
```

Separate databases are mandatory. Sharing one would let mock rows appear in real history.

### 25.4 Cost and availability trade-off

| Option | Cost estimate | Cold start | Suitable for |
|---|---|---|---|
| DEMO on free hosting | $0 | 30–60 s after idle | Public portfolio, with a wake-up notice |
| PRIVATE on Railway Hobby | ~$5/month | None | Reliable demo and real use |
| Local Docker | $0 | None | Development, offline demo |

Free operation is **possible but not guaranteed**: free tiers can change, and a sleeping service may discourage a reviewer. This is a product trade-off, not an architectural one.

---

## 26. Logging, Monitoring, and Auditability

### 26.1 Logging

| Rule | Implementation |
|---|---|
| Format | Structured JSON, one line per request |
| Correlation | `requestId` on every log line and response |
| Content | Route, status, duration, error code |
| Redaction | No keys, cookies, headers, or raw IOC values in PRIVATE mode |
| IOC handling | Log a hash, not the value, at info level |
| Levels | `error`, `warn`, `info`, `debug`; debug never on in production |

### 26.2 Metrics

| Metric | Purpose |
|---|---|
| Investigations by status | Throughput and failure rate |
| Provider errors by code | Adapter health |
| Provider latency | Pacing and ETA |
| Quota remaining | Budget guard |
| AI status counts | Cost and availability |
| Job age | Stuck work detection |

### 26.3 Audit events

| Event | Actor | Target | Metadata |
|---|---|---|---|
| `LOGIN_SUCCESS` | Anonymous | User | IP hash |
| `LOGIN_FAILURE` | Anonymous | — | IP hash, reason |
| `LOGOUT` | Owner | Session | — |
| `INVESTIGATION_CREATED` | Owner | Investigation | IOC type only |
| `INVESTIGATION_CANCELLED` | Owner | Investigation | — |
| `INVESTIGATION_DELETED` | Owner | Investigation | **No IOC value** |
| `CACHE_PURGED` | Admin | Provider | Scope |
| `AI_CONSENT_GRANTED` | Owner | User | — |
| `AI_CONSENT_REVOKED` | Owner | User | — |
| `AI_ANALYSIS_REQUESTED` | Owner | Investigation | Provider, model |

Audit events never contain IOC values, scores, provider payloads, or secrets.

### 26.4 Health and readiness

| Endpoint | Checks | Failure behaviour |
|---|---|---|
| `/health` | Process alive | 200 always if responding |
| `/ready` | DB reachable, migrations applied, required config present | 503 with a safe reason |

### 26.5 Alerting

PaaS email on deploy failure and repeated 5xx. No pager. Quota warnings appear in the authenticated UI, not as alerts.

### 26.6 Operational visibility limits

Single-instance rate limiting and in-process metrics mean the numbers are accurate for one process only. This is documented rather than hidden; horizontal scaling would require a shared limiter and external metrics.

---

## 27. Testing and Quality Strategy

### 27.1 Test pyramid

| Layer | Tool | Scope | Target |
|---|---|---|---|
| Unit | Vitest | Validators, normalisers, scoring, confidence, bands, ATT&CK parsing | ≥ 90% domain coverage |
| Integration | Vitest + test DB | Repositories, job claiming, cache TTL, quota ledger, handlers | Every endpoint and error code |
| Contract | Vitest + fixtures | Adapters against recorded payloads | One fixture per provider per type |
| Component | Testing Library | Breakdown, missing panel, provider status, graph fallback | Four states per section |
| E2E | Playwright | Full journeys | 8 critical paths |
| Accessibility | axe-core | Core flows | Zero critical violations |
| Performance | k6 or autocannon | Status, detail | NFR-01 to NFR-05 |
| Security | Scripts + audit | Auth, IDOR, rate limits, headers, secrets | All pass |

### 27.2 Risk-driven tests

| Risk | Test |
|---|---|
| Missing data biases score | VT unavailable → renormalised score, not zero-filled |
| Boundary errors | 19/20, 39/40, 59/60, 79/80 |
| False clean | No signal → `UNKNOWN`, never `CLEAN` |
| Breadth cap ignored | Two sources → MEDIUM maximum |
| ATT&CK blank cells | Unknown technique rejected at assertion |
| Tactic many-to-many | Two tactics render both |
| Revoked technique shown | Filtered |
| Partial shown as failure | One 500 → `PARTIAL` with score |
| Duplicate jobs | Same key twice → one investigation |
| Quota overrun | Fifth VT call in a minute waits or skips |
| Stale lock | Kill worker → reclaimed |
| Cancel race | Cancel during claim and during call |
| Cancel too late | `409` after scoring |
| AI invalid output | Prose → `INVALID_OUTPUT`, investigation unchanged |
| AI changes score | Static check: no AI import in scoring |
| Consent bypass | No consent → `403`, no external call |
| Mock mistaken for real | `dataMode` in API, UI, export |
| XSS in pulse name | Rendered as text |
| Private range | `10.0.0.1` → `422`, no provider call |
| Email IOC | `422` with V1 scope message |
| Deletion leaves cache | Cache rows remain |
| Tombstone leaks | No IOC value in audit row |
| Quota leak | Anonymous call to `/providers/quota` → `401` |

### 27.3 Fixtures

| Set | Contents |
|---|---|
| `valid-iocs` | 30 valid indicators across all types |
| `invalid-iocs` | 30 malformed, private, unsupported |
| `provider-ip` | VT, AbuseIPDB, OTX, IPinfo responses, redacted |
| `provider-domain` | VT, OTX |
| `provider-url` | VT, OTX |
| `provider-hash` | VT, OTX |
| `provider-errors` | 401, 429, 500, timeout, malformed |
| `scoring` | 30–50 combinations with expected outputs |
| `attack` | STIX subset plus revoked and deprecated |
| `ai` | Valid, prose, injected, refusal |

Recorded payloads are captured once, redacted, and committed. Tests never call a live provider.

### 27.4 CI gates

Type check, lint, format, unit, integration, contract, build, bundle secret scan, dependency audit (high/critical), axe, E2E smoke, migration dry-run on a fresh database.

### 27.5 Definition of done

Requirement ID referenced; unit tests; integration test; error and empty states; accessibility checked; no new `any`; docs updated; manual verification against acceptance criteria.

### 27.6 Not tested

Live provider availability, subjective AI quality, load beyond single-user volume, browsers beyond Playwright defaults.

### 27.7 V1 feature traceability

| Feature | API | Tables | Control | Criterion |
|---|---|---|---|---|
| Validation | `POST /investigations` | `investigations` | Allowlist, caps, normalisation | Input accepted/rejected correctly |
| Async job | `POST`, `GET /status` | `jobs`, `idempotency_keys` | Rate limit, idempotency | `202` + polling works |
| Collection | worker | `provider_results`, `provider_cache`, `provider_quota` | Server-side keys, capability filter, budget | Degrades to `PARTIAL` |
| Scoring | `GET /{id}` | `risk_assessments` | Deterministic, no AI | Hand-recomputable |
| Confidence | `GET /{id}` | `risk_assessments` | Caps, breadth | 2 sources → MEDIUM |
| ATT&CK | `GET /attack/*` | `attack_*`, `result_techniques` | Provenance required | Real IDs resolve |
| Graph | `GET /{id}/graph` | `iocs`, `ioc_relationships` | Caps, confirmation, escaping | No request on click |
| AI | `POST /analysis`, `/ai/usage`, `/me/ai-consent` | `ai_analyses`, `users` | Consent, budget, isolation | Consent required |
| History | `GET /investigations` | `investigations` | Owner filter | Filters and pagination |
| Export | `GET /{id}/export` | read-only | Auth | JSON with provenance |
| Delete | `DELETE /{id}` | cascade | Auth, tombstone | Cache untouched |
| Cancel | `POST /{id}/cancel` | `jobs` | Auth, race handling | Queued and running |
| Dashboard | `GET /dashboard/summary` | `investigations` | Auth | Totals reconcile |
| Providers | `GET /providers`, `/providers/quota` | `provider_quota` | Quota authenticated | No public quota |
| Auth | `/auth/*` | `users`, `sessions` | CSRF, cookie, rate limit | Bypass fails |
| Audit | `GET /audit` | `audit_events` | ADMIN | `403` otherwise |
| Health | `/health`, `/ready` | — | No secrets | 200/503 |
| Config | `GET /config` | — | No secrets | Mode correct |
| Demo | all | `data_mode` | Badge, read-only | Writes rejected |
| Retention | cleanup job | all | 30 d raw, 365 d history, 24 h cache | Expiry verified |
| Rate limit | all | — | Per IP and session | `429` + `Retry-After` |
| Cache purge | `POST /admin/cache/purge` | `provider_cache` | ADMIN, audited | Rows removed |

---

## 28. Milestones and Implementation Roadmap

### 28.1 Principles

- Each milestone ends with a demonstrable, testable outcome.
- No milestone depends on a later one.
- Provider verification happens before adapter work, not after.
- Scope is fixed per milestone; new ideas go to the V1.1 backlog.

### 28.2 Milestones

| Milestone | Focus | Hours | Depends on |
|---|---|---|---|
| **M0** | Foundations, tooling, schema design, provider verification | 12–16 | — |
| **M1** | Data layer, validation, job claiming | 20–26 | M0 |
| **M2** | Provider adapters, cache, quota | 28–36 | M1 |
| **M3** | Scoring, confidence, REST API | 24–30 | M2 |
| **M4** | Frontend core | 30–38 | M3 |
| **M5** | ATT&CK ingest and graph | 22–28 | M3 |
| **M6** | AI, auth, security hardening | 24–30 | M3 |
| **M7** | Deployment, docs, accessibility, polish | 20–26 | M4, M5, M6 |
| **Milestone sum** | | **180–230** | |
| **D25 cancellation** | Cross-cutting addition (API, worker, UI, tests) | **+6–10** | M3, M4 |
| **Revised base** | | **186–240** | |

Cancellation is delivered inside M3 and M4 but costed separately so the original milestone ranges remain comparable with v1.0.

### 28.3 Milestone detail

**M0 — Foundations (12–16 h)**

Repository, TypeScript strict, lint, format, test runner, CI skeleton, Docker Compose Postgres, `.env.example`, ADRs, ERD review, **one real request per provider** with response shapes documented, risk register imported.

*Exit:* CI green on an empty project; every provider shape documented; no adapter written yet.

**M1 — Data layer and validation (20–26 h)**

17-table migrations, repositories, validators, normalisation, private-range rejection, job claiming with `SKIP LOCKED`, lock timeout, retry policy, idempotency keys.

*Exit:* an IOC can be validated, stored, queued, claimed, and completed by a stub worker; invalid input creates no row.

**M2 — Provider adapters (28–36 h)**

VT, AbuseIPDB, OTX, IPinfo, Mock; normalisation into signals, context, assertions; capability filtering; cache with TTL; quota ledger; budget guard; failure mapping; contract fixtures.

*Exit:* an IP investigation collects four providers, degrades correctly, and never exceeds quota in a simulated burst.

**M3 — Scoring, verdict, API (24–30 h)**

Renormalised scoring, confidence with breadth cap, verdict matrix, explainability payload, all REST endpoints including auth, cancel, config, providers, quota separation, OpenAPI, calibration fixtures.

*Exit:* fully explained assessment for every type; boundary and breadth tests pass; cancellation returns correct codes.

**M4 — Frontend core (30–38 h)**

Search, progress, cancellation UI, result view, breakdown, missing panel, provider panel, history, timeline, JSON export, delete confirmation, four states everywhere.

*Exit:* primary journey completes without documentation; keyboard-only works; axe clean.

**M5 — ATT&CK and graph (22–28 h)**

STIX ingest, sanity checks, lookup API, technique cards, empty state, graph extraction, bounded API, React Flow, table fallback, confirmation dialog.

*Exit:* real pulses produce labelled graphs; no request on node click; real technique IDs resolve with provenance.

**M6 — AI, auth, hardening (24–30 h)**

Consent model, disclosure, AI adapter, schema validation, failure matrix, budget, session auth, CSRF, rate limits, security headers, threat-model tests.

*Exit:* PRIVATE rejects anonymous writes; DEMO read-only; consent enforced; AI cannot affect results.

**M7 — Deployment and polish (20–26 h)**

Cloudflare Pages verification or fallback, Railway deploy, migrations in CI, demo/production separation, observability, backup restore drill, docs, accessibility pass, performance measurement, demo dataset.

*Exit:* every acceptance criterion passes; a stranger can use the demo unaided.

### 28.4 Dependency graph

```mermaid
flowchart LR
    M0["M0 Foundations"] --> M1["M1 Data layer"]
    M1 --> M2["M2 Providers"]
    M2 --> M3["M3 Scoring and API"]
    M3 --> M4["M4 Frontend"]
    M3 --> M5["M5 ATT&CK and graph"]
    M3 --> M6["M6 AI and auth"]
    M4 --> M7["M7 Deploy and polish"]
    M5 --> M7
    M6 --> M7
```

M5 and M6 may run in parallel after M3.

### 28.5 Acceptance criteria by milestone

| Milestone | Criteria |
|---|---|
| M0 | Fresh clone runs tests; CI fails on type, lint, and test errors; provider shapes documented; ADRs present |
| M1 | Migrations apply cleanly; private ranges rejected; normalisation correct; duplicate IOC allowed; job claim exclusive; stale lock reclaimed |
| M2 | Correct providers per type; missing key → `PARTIAL`; all missing → `FAILED`; fifth VT call paced; cache hit costs zero; malformed response contained |
| M3 | `202` + poll; idempotency; boundary bands; renormalisation fixture; breadth cap; `UNKNOWN` without evidence; contributions sum; version recorded |
| M4 | Progress advances; polling stops; four states per section; breadth note visible; `CLEAN` explained; DEMO badge; keyboard journey; axe clean |
| M5 | 15 tactics; technique counts in range; every technique has a tactic and URL; sub-technique rollup; revoked filtered; 20-IOC cap; no click request; table fallback |
| M6 | DEMO writes `403`; anonymous reads `401`; IDOR `404`; cookie flags; login backoff; CSRF enforced; consent `403` without grant; AI failure isolated |
| M7 | Demo/production databases separate; migrations gate deploy; restore drill done; logs redacted; quota not public; NFRs measured; README and runbook complete |

### 28.6 Schedule risks

| Risk | Likelihood | Impact | Response |
|---|---|---|---|
| Provider shape differs | High | 1–2 days | Verify in M0 |
| VT quota blocks iteration | High | 1–2 days | Mock first; fixtures |
| OTX lacks usable ATT&CK IDs | Medium | 1–2 days | ATT&CK becomes display-only; scope note |
| AI free tier unavailable | Medium | 0.5 day | AI optional |
| Scope creep | High | Weeks | §5/§6 are the contract |
| Accessibility rework | Medium | 2–3 days | axe in CI from M4 |

---

## 29. Effort and Cost Estimates

### 29.1 Effort, with contingency (D19)

| Line | Hours |
|---|---|
| Original milestone sum (M0–M7) | 180–230 |
| D25 cancellation addition | +6–10 |
| **Revised base** | **186–240** |
| 15% contingency | +27.9–36.0 |
| **Contingency-adjusted total** | **214–276** |

Arithmetic, shown explicitly:

- Low: `186 × 1.15 = 213.9 → 214`
- High: `240 × 1.15 = 276.0 → 276`

**Calendar**

| Basis | Base | With contingency |
|---|---|---|
| Part-time, 12–15 h/week | 13–20 weeks | **15–23 weeks** |
| Full-time, 40 h/week | 5–6 weeks | **6–7 weeks** |

- Low part-time: `186 ÷ 15 = 12.4 → 13`; `214 ÷ 15 = 14.3 → 15`
- High part-time: `240 ÷ 12 = 20`; `276 ÷ 12 = 23`

### 29.2 What the estimate includes and excludes

| Included | Excluded |
|---|---|
| Design, implementation, tests, docs | Learning a new language or framework |
| Deployment and runbook | Marketing, video production |
| Accessibility and performance passes | V1.1 features |
| Provider verification | Waiting for provider approvals |
| Demo dataset | Long-term maintenance |

Estimates are **focused hours** for one developer with existing web experience. They assume no major rework and no blocked external dependency.

### 29.3 Infrastructure cost estimates

All figures are **estimates** based on published pricing checked on 25 November 2026. They are not quotes and may change.

| Service | Free entitlement | Paid step | Status |
|---|---|---|---|
| VirusTotal API | 4/min, 500/day, non-commercial | Enterprise quote | Verified |
| AbuseIPDB | 1,000/day, non-commercial | Paid tiers | Verified |
| OTX | Free with key | — | Limits unverified |
| IPinfo Lite | Unlimited country + ASN | Paid detail | Verified |
| Neon Postgres | 1 GB, 100 CU-hours/project/month | Paid plan | Verified |
| Railway | $1 credit; $5 trial | Hobby $5/month | Verified |
| Render | Free sleeps after 15 min; free Postgres expires in 30 days | Starter $7/month | Verified |
| Cloudflare Pages | Free static hosting | Pro $20/month | **Unverified** |
| Gemini API | No published free numbers | Pay-as-you-go | Observed only |

### 29.4 Scenario costs

| Scenario | Monthly estimate | Notes |
|---|---|---|
| Strict free | $0 | Cold starts; no guarantee; demo read-only |
| Reliable V1 | ~$5–9 | Railway Hobby + domain; Neon free; AI free or negligible |
| Product path | ~$50–100+ | Paid hosting, database, AI, and provider agreements; VT commercial is the gating cost |

**No promise of $0 operation.** Free tiers can change, quotas can be reduced, and a sleeping service may fail a reviewer's patience. The reliable scenario is the recommendation for anything that must be demonstrated.

### 29.5 Cost risks

| Risk | Impact | Mitigation |
|---|---|---|
| VT quota exhausted | Degraded results | Cache-first, budget guard, demo uses mock |
| Neon CU-hours exhausted | Database unavailable | Scale-to-zero, low volume |
| AI free tier withdrawn | Feature unavailable | AI optional |
| Provider terms change | Feature removed | Capability model |
| Domain renewal | ~$12/year | Budgeted |

---

## 30. Risks, Assumptions, and Mitigations

### 30.1 Assumption register

| ID | Assumption | Status | Verify by |
|---|---|---|---|
| A1 | VT endpoints and `last_analysis_stats` shape | Assumption | M0 |
| A2 | VT engine count excludes timeouts from denominator | Assumption | M0 |
| A3 | VT per-type endpoint paths | Assumption | M0 |
| A4 | AbuseIPDB field names and semantics | Assumption | M0 |
| A5 | OTX `pulse_info.pulses[].attack_ids` exists per pulse | **Assumption — highest risk** | M0 |
| A6 | OTX pulse contains indicator list usable for edges | Assumption | M0 |
| A7 | OTX rate limits | Requires verification | M0 |
| A8 | IPinfo Lite fields and token requirement | Assumption | M0 |
| A9 | VT 4/min, 500/day | Verified | — |
| A10 | AbuseIPDB 1,000/day | Verified | — |
| A11 | IPinfo Lite unlimited | Verified | — |
| A12 | Neon free limits | Verified | — |
| A13 | Railway Hobby $5 | Verified | — |
| A14 | Cloudflare Pages limits | **Unverified** | M7 |
| A15 | Gemini free limits | Observed | M6 |
| A16 | ATT&CK v20.1 counts | Verified, drift allowed | M5 |

### 30.2 Product and design assumptions

| ID | Assumption | Consequence if wrong |
|---|---|---|
| P1 | Cancelled investigations should still show a provisional score when evidence exists | Users may prefer no score; UI copy and tests change |
| P2 | Cache TTLs (12/6/6/24 h) are appropriate | Stale or over-fresh data; tune without schema change |
| P3 | Scoring weights are a reasonable starting point | Calibration may shift weights; version bump required |
| P4 | Two-source domain investigations are acceptable at MEDIUM confidence | If not, email/URLhaus coverage becomes a V1 requirement |
| P5 | A single owner account is sufficient | Multi-user moves earlier; schema already supports it |
| P6 | JSON export satisfies report needs in V1 | Markdown moves earlier |
| P7 | Free-tier hosting is acceptable for a portfolio | Paid hosting required earlier |

### 30.3 Technical risks

| Risk | Severity | Mitigation |
|---|---|---|
| Provider field shape differs from assumption | High | Verify in M0 before adapters |
| OTX lacks per-pulse ATT&CK IDs | High | ATT&CK becomes display-only; document |
| VT quota blocks development | Medium | Mock provider and fixtures |
| Job worker stalls | Medium | Heartbeat, lock timeout, reclaim |
| Cancellation race | Medium | Transactional state checks; tests |
| Cache serves stale malicious verdict | Medium | Short TTLs; `forceRefresh` |
| Score misinterpreted as probability | Medium | UI copy; no percentage claims |
| AI output misread as authoritative | Medium | Advisory label; separate card |
| Deletion leaves data in backups | Low | Documented retention; PITR window |

### 30.4 Security risks

| Risk | Severity | Mitigation |
|---|---|---|
| Key leakage via logs or bundle | High | Redaction, CI scan |
| Open proxy abuse | High | PRIVATE mode, rate limits, budget guard |
| Prompt injection | Medium | Projection, closed lists, validation |
| XSS via provider text | Medium | Escaping, CSP |
| IDOR | Medium | Owner checks, `404` |
| Session theft | Medium | `HttpOnly`, `Secure`, rotation |

### 30.5 Product risks

| Risk | Severity | Mitigation |
|---|---|---|
| Scope creep from blueprint | High | §5/§6 contract |
| Effort overrun | Medium | 15% contingency; milestone gates |
| Reviewer expects accuracy metrics | Low | "Calibrated against N fixtures" wording |
| Demo mistaken for live | Medium | Persistent badge, `dataMode` in export |
| Claims not defensible | High | Assumption register; verified labels |

### 30.6 Explicitly unresolved at approval time

| Item | Why unresolved | Owner action |
|---|---|---|
| Cancellation partial-score rule (P1) | Elaboration of D25, not separately decided | Confirm or choose evidence-only |
| Cache TTL values (P2) | Proposed, not measured | Confirm at M2 |
| Scoring weights (P3) | Starting point, needs calibration | Confirm at M3 |
| Cloudflare Pages (A14) | Not verified | Verify at M7 or choose fallback |
| AI model ID (A15) | Model retirement schedule | Confirm at M6 |

---

## 31. Future Enhancements

| Horizon | Item | Precondition |
|---|---|---|
| V1.1 | Email IOC support | Verified provider with acceptable terms |
| V1.1 | URLhaus signal | Terms review |
| V1.1 | Markdown export | None |
| V1.1 | Advanced dashboard | ≥ 50 investigations |
| V1.1 | SSE live updates | None |
| V1.1 | Analyst ATT&CK tagging | Audit maturity |
| V1.1 | Depth-2 graph | Quota headroom |
| V1.1 | Multi-user and OAuth | A second real user |
| V2 | Shodan enrichment | Paid or verified access |
| V2 | ATT&CK Navigator export | User demand |
| V2 | STIX bundle export | Interoperability need |
| V2 | Bulk import | Volume justifies it |
| V2 | Self-hosted model | GPU available |
| V2 | Public API keys | Product decision |

**Explicitly never:** scanning, detonation, attribution, blocklist generation, redistribution of raw provider data, commercial use on free keys.

---

## 32. Approved Decision Register D19–D28

| ID | Decision | How it is implemented in this report | Consequence |
|---|---|---|---|
| **D19** | Include a 15% contingency | §1.5, §29.1: base 180–230, +6–10 for D25, revised 186–240, contingency 214–276, calendar 15–23 weeks | Estimates are honest and traceable; no hidden padding |
| **D20** | Never auto-purge shared cache on investigation deletion | §13.7, §21.1–21.4: cache has no FK to investigations; max TTL 24 h; manual purge endpoint | Deletion is immediate for investigation data, bounded for cache; privacy window disclosed |
| **D21** | Breadth note and MEDIUM cap below three sources | §15.5, §15.7, §23.5: `sourceCount`, `sourceBreadthNote`, cap rule | Domain/URL/hash can never be HIGH; IP can reach HIGH only with three sources |
| **D22** | Deployment-wide AI consent with per-investigation override | §18.2–18.4, §19.7, §23.2: two gates, disclosure, audit, `CONSENT_REQUIRED` | No external AI call without recorded consent; AI remains advisory |
| **D23** | Defer email IOC to V1.1 | §2.3, §4.1, §5.2, §6, §23.3: `422` with scope message | Objective narrowed to network and file indicators; no unverified dependency |
| **D24** | Separate public provider status from private quota | §22.2, §23.2, §19.4: `/providers` vs `/providers/quota` | No quota leakage; failure behaviour documented |
| **D25** | Include job cancellation in V1 | §4.2, §12.2, §14.4, §23.6: states, races, partial results, idempotency | Users can stop work; no claim of reversing external requests |
| **D26** | Defer dashboard, SSE, Markdown to V1.1 | §5.2, §6, §24.1, §28: excluded from V1 scope and estimates | No accidental V1 scope |
| **D27** | Hard delete with non-sensitive tombstone | §21.2–21.3, §11.5: cascade, tombstone without IOC | Deletion is real; accountability retained |
| **D28** | One seeded owner account | §19.2–19.6, §11.2: `users`, `sessions`, `owner_id` | Consistent ownership model; multi-user path documented |

### 32.1 Decision interactions

| Interaction | Effect |
|---|---|
| D20 + D27 | Deletion removes investigation data but not cache; the residual window is explicit |
| D21 + D23 | Email deferral means fewer types; breadth cap means domain/hash never HIGH |
| D22 + D26 | AI is V1 but optional; consent gates it; no dashboard dependency |
| D24 + D25 | Cancellation does not refund quota; quota visibility is authenticated |
| D28 + D27 | Ownership is enforced before deletion; tombstone records actor type only |

### 32.2 Decisions still open for review

| Item | Reference | Recommendation |
|---|---|---|
| Cancellation partial-score rule | §30.2 P1 | Keep provisional score; confirm |
| Cache TTL values | §30.2 P2 | Start with proposed values |
| Scoring weights | §30.2 P3 | Start with proposed values; calibrate |
| Cloudflare Pages | §30.1 A14 | Verify or use fallback |
| AI model ID | §30.1 A15 | Configure, do not hard-code |

---

## 33. Final Architecture Consistency Checklist

| # | Check | Result | Evidence |
|---|---|---|---|
| 1 | V1 vs V1.1 boundary consistent | **Pass** | §5, §6, §28, §32 |
| 2 | Email IOC absent from V1 | **Pass** | §2.3, §4.1, §5.2, §6, §23.3 |
| 3 | Dashboard, SSE, Markdown deferred | **Pass** | §5.2, §6, §24, §28 |
| 4 | Cancellation in V1 | **Pass** | §4.2, §12, §14.4, §23.6, §27.7 |
| 5 | Deletion vs cache retention separated | **Pass** | §13.7, §21 |
| 6 | AI consent deployment-wide + override | **Pass** | §18.2–18.4 |
| 7 | Single owner and ownership model consistent | **Pass** | §11, §19 |
| 8 | Public status vs private quota | **Pass** | §22.2, §23.2 |
| 9 | Confidence cap and breadth note | **Pass** | §15.5, §15.7 |
| 10 | Scoring explainable and versioned | **Pass** | §15.8, §11.4 |
| 11 | Provider limits and failures documented | **Pass** | §13.8, §22 |
| 12 | DEMO vs PRIVATE differences | **Pass** | §25 |
| 13 | Security, auth, secrets, privacy | **Pass** | §19, §20 |
| 14 | Milestone dependencies and effort | **Pass** | §28, §29 |
| 15 | Original vs contingency-adjusted estimate | **Pass** | §1.5, §29.1 |

### 33.1 Contradictions found and resolved in this consolidation

| Contradiction | Resolution |
|---|---|
| Three effort figures in v1.0 | Single arithmetic chain in §29.1 |
| `owner_id` without a `users` row | Seeded owner in V1 (D28) |
| `sessions` in prose but not schema | Table added |
| Cache "tied to" an investigation | Cache is global; deletion decoupled (D20) |
| `deleted_at` vs hard delete | Hard delete + tombstone (D27) |
| `parent_investigation_id` used but undefined | Column added |
| Idempotency required but unstored | Table added |
| `raw_ref` with no storage | JSONB payload + expiry |
| `REJECTED` state unreachable | Removed; validation pre-persist |
| Cache-hit path bypassed worker | Always enqueue |
| URLhaus weighted in V1 but deferred | Marked V1.1 |
| `source_quality` weighting undefined | Risk-weighted |
| §28.3 promised V1.1 features in V1 | Reconciled (D26) |
| Journey referenced Markdown export | Changed to JSON |
| Public quota exposure | Split endpoints (D24) |
| Domain "reduced coverage" claim | Breadth note replaces it (D21) |
| Email listed in blueprint, excluded silently | Explicit deferral and message (D23) |
| `ioc_relationships` shared vs owned | Global edges, `SET NULL` provenance |
| Cache key omitted `ioc_type` | Added to unique key |
| `jobs.EXPAND` unused | Removed |

### 33.2 Verification performed on this document

| Check | Method | Result |
|---|---|---|
| All 34 sections present | Heading scan | Pass |
| D19–D28 referenced consistently | Cross-reference scan | Pass |
| Email deferred everywhere | Keyword scan | Pass |
| V1.1 features absent from V1 scope and estimates | Scope table review | Pass |
| 15% arithmetic | Recomputed manually | Pass (214–276) |
| Mermaid syntax | Manual review of node and edge syntax | Pass |
| Table pipe consistency | Automated scan | Pass |
| No implementation claims | Manual review | Pass |

---

## 34. Implementation Readiness Assessment

### 34.1 Verdict

**Ready for architectural review. Not ready for implementation.**

The plan is internally consistent, the scope boundary is explicit, the data model has defined ownership and delete behaviour, and every V1 feature maps to an endpoint, a table, a control, and a criterion. What remains is external verification, not design.

### 34.2 Readiness gates

| Gate | Status | Blocking? |
|---|---|---|
| Architecture approved | Awaiting owner approval | **Yes** |
| Scope boundary approved | Awaiting owner approval | **Yes** |
| Provider response shapes verified | Not started | **Yes, before M2** |
| Cloudflare Pages limits verified | Not started | No, fallback exists |
| AI model confirmed | Not started | No, AI optional |
| Scoring weights confirmed | Proposed | No, calibrate in M3 |
| Cache TTLs confirmed | Proposed | No, tune in M2 |
| Cancellation partial-score rule confirmed | Proposed | No, decide before M4 |

### 34.3 What a reviewer should challenge

1. **The confidence cap.** Is MEDIUM-max for every domain and hash acceptable, or does it make the product look weak? The alternative is to add a third domain-capable source in V1, which changes scope and cost.
2. **The scoring weights.** They are defensible but uncalibrated. Ask for the fixture set before trusting the numbers.
3. **The provider dependency.** Four free providers, none contractually guaranteed. Ask what happens on the day one changes its terms.
4. **The effort estimate.** 214–276 hours is a range, not a promise. Ask for the milestone gates to be enforced.
5. **The single-owner model.** It is correct for now, but it limits sharing and audit granularity.

### 34.4 What happens next

1. Owner reviews this document and confirms or amends §30.6.
2. Owner approves the architecture and the V1/V1.1 boundary.
3. A separate instruction authorises M0.
4. M0 begins with repository setup and **one real request per provider** — the point at which assumptions become facts.

No implementation step is authorised by this document.

---

## Appendix A — Glossary

| Term | Meaning |
|---|---|
| **IOC** | Indicator of compromise: an observable artefact associated with potential compromise |
| **Signal** | A normalised, named piece of evidence derived from a provider response |
| **Risk score** | 0–100 estimate of how threatening the available evidence is |
| **Confidence** | 0–1 estimate of how complete and corroborated the evidence is |
| **Coverage** | Proportion of applicable risk weight for which data was available |
| **Breadth** | Number of independent sources that contributed evidence |
| **Verdict** | Band derived from the score, plus qualifiers and `UNKNOWN` |
| **Provisional** | A verdict whose evidence base is incomplete |
| **Assertion** | A technique attributed to an investigation by a named source |
| **Provenance** | The source, reference, confidence, and date behind an assertion |
| **Capability** | A provider's supported IOC type or output class |
| **Data mode** | `DEMO` (mock) or `LIVE` (real providers) |
| **Tombstone** | A non-sensitive audit record left after deletion |

## Appendix B — Source documents

| Document | Role in this consolidation |
|---|---|
| `ThreatIntel-Hub-Phased-Blueprint.md` | Historical input; superseded |
| `ThreatIntel-Hub-Refined-Blueprint.md` | Narrative base; corrected here |
| `ThreatIntel-Hub-Complete-Blueprint (1).md` | Feature inventory; triaged |
| `ThreatIntel-Hub-Technical-Planning-Report.md` | v1.0 technical report; superseded by this document, preserved unmodified |
| v1.1 correction review | Defect and gap findings; incorporated |
| Decisions D19–D28 | Approved constraints; implemented throughout |

## Appendix C — Document status

| Property | Value |
|---|---|
| Version | 1.1 Final |
| Date | 25 November 2026 |
| Implementation status | **None. Planning only.** |
| Next action | Owner architectural review and approval |
| Authorisation to build | Not granted by this document |

---

*End of report. This is a planning artefact. No application code, database, infrastructure, or external integration was created, and no implementation milestone was started.*








