# Optional Render deployment

The submission plan treats public hosting as optional. This guide prepares a
single Render web service using the repository's `render.yaml` Blueprint.
It starts in DEMO mode, so the public app does not call intelligence providers
until its owner intentionally changes the setting and adds provider keys.

## Before connecting the repository

- Create a Render account and connect it to the GitHub account that can access
  `not-ayu/ThreatIntel-Hub`.
- Confirm the Neon database branch you intend to use. The app needs its
  PostgreSQL connection string with TLS enabled.
- Choose a private workspace passphrase of at least 16 characters. Do not send
  the passphrase, database URL, or provider keys in chat or commit them.

## Create the service

1. In Render, choose **New → Blueprint** and select this GitHub repository and
   its `main` branch.
2. Review the service settings from `render.yaml`. The build runs `npm ci` and
   `npm run build`; startup deploys the committed Prisma migrations before
   starting the app. Render uses the `/health` endpoint for health checks.
3. During setup, enter the Neon connection string as `DATABASE_URL` and your
   passphrase as `SESSION_PASSPHRASE`. Render generates `SESSION_SECRET`.
   `APP_ORIGIN` is linked to the service's assigned public URL.
4. Keep `DEMO_MODE=true` and leave provider keys unset for the first deploy.
   Wait for the service to become healthy, then open its URL and confirm the
   DEMO badge and login flow.

## Database and public-service cautions

The Render app writes investigations to the database in `DATABASE_URL`, even
in DEMO mode. Use a development/test Neon branch for the first deployment and
verify that branch before creating or deleting records. A public login page is
reachable from the internet; use a unique passphrase and do not share it.
The free Render plan may sleep when idle and can make the first request slower.

To enable LIVE mode later, add provider keys in Render's private environment
settings, set `DEMO_MODE=false`, and choose the approved `PROVIDER_PROFILE`.
VirusTotal can receive submitted indicators; do not send confidential IOCs.

## Rollback

In the Render dashboard, use the service's previous successful deploy to roll
back. For code changes, revert the deployment commit on `main` and let the
service redeploy. Do not put secret values into the rollback commit.
