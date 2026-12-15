# Contributing to ThreatIntel Hub

Thanks for taking an interest. This started as a college submission project, so
the process is deliberately light, but a few rules keep it safe and consistent.

## Scope

V0.1 scope is **frozen** for the submission deadline. That means:

- Bug fixes, tests, accessibility improvements, and documentation are welcome.
- New features (for example more indicator types, more providers, multi-user
  accounts, or analytics) should start as an issue for discussion, not a pull
  request. They are likely to be scheduled after V0.1.
- Scoring weights are provisional by design. Changes to weights, bands, or the
  confidence rules need a clear justification and must bump the scoring version.

## Development setup

You need Node.js 24.11.x, npm 11.6.x, and a PostgreSQL 16+ database. A free
[Neon](https://neon.tech) branch works well. Use a **development** database, not
one that holds data you care about.

```sh
npm ci
cp .env.example .env      # fill in DATABASE_URL, SESSION_PASSPHRASE, SESSION_SECRET
npm run build
npm run prisma:deploy
npm run prisma:seed
npm run dev
```

Keep `DEMO_MODE=true` while developing. It needs no provider keys and makes no
external calls. Tests never call real providers, and new tests must not either:
use stubbed transports and fixtures.

## Before opening a pull request

Run the same checks CI runs and make sure they all pass:

```sh
npm run check
npm run build
npm test
npm run lint
npm run format:check      # npm run format fixes most issues
```

Also:

- Add or update tests for behaviour you change.
- Keep pull requests small and focused on one thing.
- If you change the database schema, add a Prisma migration. Never edit an
  existing migration.
- Do not hand-edit `src/generated/prisma/`; it is produced by `npm run build`.
- Update the README or `docs/` when behaviour, configuration, or setup changes.

## Pull request workflow

1. Fork the repository, or create a branch if you are a collaborator.
2. Branch from `main` with a descriptive name such as `fix/url-normalisation`.
3. Commit with clear messages in the imperative mood, for example
   `Reject URLs with non-HTTP schemes`.
4. Open a pull request against `main` and fill in the template.
5. CI must be green before review.

## Secrets and sensitive data

- **Never commit** API keys, passphrases, session secrets, or connection
  strings. `.env` is ignored by Git; keep it that way.
- Do not paste secrets into issues, pull requests, screenshots, or logs.
- Do not include real confidential indicators in tests, fixtures, or issues.
  Use public examples such as `example.com` and the documented test addresses.
- If you accidentally commit a secret, rotate it immediately, then tell a
  maintainer. Removing it from a later commit is not enough.

To report a security vulnerability, do not open a public issue. Follow
[SECURITY.md](SECURITY.md).

## Code style

- TypeScript in strict mode, formatted by Prettier and checked by ESLint.
- The frontend in `public/` is plain JavaScript with no build step. Render all
  untrusted text with `textContent`; do not introduce `innerHTML` sinks.
- Errors returned by the API use `application/problem+json` with a stable code
  and must never expose stack traces or secrets.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
