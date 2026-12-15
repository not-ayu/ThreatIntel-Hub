# Security Policy

ThreatIntel Hub handles API keys, a database connection, and indicators that may
be sensitive, so security reports are taken seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| V0.1 (`main`) | Yes |
| Anything else | No |

This is a student-built project maintained on a best-effort basis. There is no
bug bounty, and response times are not guaranteed, but every report will be read.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting instead: open the repository's
**Security** tab and choose **Report a vulnerability**. This sends the report
privately to the maintainers.

Please include:

- What the problem is and which part of the app it affects
- Steps to reproduce it, or a proof of concept
- The impact you expect
- Whether you have tested against the public instance (see the note below)

You can expect an acknowledgement within a few days. We will keep you informed
while the issue is investigated, fix confirmed problems as soon as reasonably
possible, and credit you in the fix if you would like that.

## Scope

In scope:

- The application code in this repository
- Authentication, session handling, CSRF/origin checks, and rate limiting
- Leaks of secrets, provider data, or indicators through logs, responses, or the
  browser
- Injection, XSS, and access-control problems

Out of scope:

- Vulnerabilities in third-party providers (VirusTotal, AlienVault OTX,
  AbuseIPDB), Render, or Neon. Report those to the vendor.
- Denial-of-service through volume, and automated scanner output with no
  demonstrated impact
- Social engineering of the maintainers or collaborators
- Findings that require physical access, or a compromised device or account

## Testing the public instance

The live service at <https://threatintel-hub.onrender.com> is a real deployment
backed by a real database and live provider API quotas. If you test it, please:

- Stay within the app's normal interface and do not attempt to read, modify, or
  delete other people's data
- Do not run high-volume or automated attacks, including password guessing
  against the login (it is rate limited)
- Stop and report immediately if you encounter secrets or personal data

Where possible, run your own copy locally in DEMO mode instead. See the
[README](README.md#getting-started).

## What is already in place

Session cookies are signed and `HttpOnly`, `Secure`, and `SameSite=Lax`; login
attempts are throttled; state-changing requests are origin checked; a strict
Content Security Policy and standard security headers are set; errors never
include stack traces; provider keys never reach the browser; and raw provider
payloads are not stored. Dependencies are audited with `npm audit`.

## If you find a leaked secret

If you notice a credential in this repository or its history, report it
privately as above. Do not use it. The maintainers will rotate it.
