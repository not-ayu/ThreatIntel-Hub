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
writes. A live Neon integration check remains pending. Daily provider usage
limits and the pre-call usage guard are a separate Phase 2 item; the plan does
not assign numeric daily limits.
