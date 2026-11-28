# Phase 2 — Provider cache

The LIVE collector now reuses normalized provider results from the independent
`provider_cache` table. Cache keys combine IOC type, normalized IOC, and provider
key, so one investigation's deletion does not remove reusable provider data.

| Provider       | Cache lifetime |
| -------------- | -------------: |
| VirusTotal     |       12 hours |
| AlienVault OTX |        6 hours |
| Hard maximum   |       24 hours |

Only successful LIVE results (`OK_WITH_DATA` and `OK_NO_DATA`) are cached. The
cache stores the normalized result used by the application; it does not store
the providers' raw response bodies. DEMO fixtures and the gated AbuseIPDB
fallback bypass the cache.

Stubbed checks in `tests/provider-cache.test.js` verify that a cache hit avoids
an additional provider call, expired data triggers a fresh lookup, and data
older than 24 hours is rejected even if its stored expiry is later. These
checks use an in-memory store and make no external provider calls or Neon cache
writes. A live Neon integration check remains pending.

## Daily provider call guard

On a cache miss, the LIVE collector atomically reserves one call in the
`provider_usage` table before contacting VT or OTX. Counters use UTC calendar
days, so concurrent requests cannot pass the same remaining slot. Cache hits
do not consume the daily budget. If the guard is unavailable, the provider is
not called; if the configured limit is reached, the provider result is marked
`RATE_LIMITED` with `DAILY_LIMIT_REACHED`.

Initial application safety caps are 400 VT calls and 100 OTX calls per UTC day.
These are configurable with `VIRUSTOTAL_DAILY_REQUEST_LIMIT` and
`OTX_DAILY_REQUEST_LIMIT`; the OTX value is an application cap, not a claim
about OTX's undocumented provider quota. Stubbed tests verify that a denied or
unavailable guard prevents a provider call. Verification against the actual
Neon counter and concurrent database reservations remains pending.

## Provider failure handling

Stubbed adapter checks in `tests/provider-failures.test.js` cover all four IOC
types for VT and OTX, including endpoint paths, normalized signal fields, and
OTX ATT&CK IDs. They also cover 429, 401/403, 5xx, malformed JSON and malformed
provider shapes, plus 404 as `OK_NO_DATA` rather than a clean finding. The
transport timeout is exercised with a deliberately slow stub; another test
confirms a 5xx from one provider does not discard the other provider's score.
Investigation status checks cover `PARTIAL` when a score exists but at least
one provider is not `OK_WITH_DATA`, and `FAILED` when no score is available.
All these tests use synthetic fixtures and make no live calls. Manual provider
response capture and real-provider shape validation remain open.
