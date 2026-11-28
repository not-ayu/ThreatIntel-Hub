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

Runtime checks for a cache hit making zero provider calls and for expiry are
still pending. Daily provider usage limits and the pre-call usage guard are a
separate Phase 2 item; the plan does not assign numeric daily limits.
