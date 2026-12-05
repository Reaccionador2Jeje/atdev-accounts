# AtDev Accounts — Cloudflare Worker

This Worker is the replacement runtime for the FastAPI service. It keeps the existing Neon PostgreSQL schema and password format, and serves the account UI from `public/`.

## Required Cloudflare binding

Create a Hyperdrive configuration named `atdev-accounts-neon` pointing to the existing Neon production branch/database (`neondb`). Disable Hyperdrive query caching for authentication data. Add it to this Worker as a binding named `HYPERDRIVE`.

Do not put `DATABASE_URL`, Neon passwords, private signing keys, or other credentials in `wrangler.toml`, GitHub, or browser code. Hyperdrive owns the database connection credentials.

## Deployment settings

- Runtime entrypoint: `src/index.ts`
- Static assets: `public/`, binding `ASSETS`
- Required binding: `HYPERDRIVE`
- Required variables: `ISSUER`, `ALLOWED_ORIGINS`
- Optional variables: `SESSION_COOKIE`, `SESSION_TTL_DAYS`, `REMEMBER_TTL_DAYS`, `ACCESS_TOKEN_TTL_MINUTES`, `REFRESH_TOKEN_TTL_DAYS`, `ALLOW_REGISTRATION`, `ADMIN_TOKEN`

Set `ISSUER` to the final public Worker URL before enabling OAuth clients. Update every OIDC client to use that issuer only after discovery, JWKS, authorization-code + PKCE, refresh, and userinfo checks pass. Keep Render available for rollback until then.

## Local development

Run `npm install`, configure a local Hyperdrive binding with `wrangler dev`, then run `npm run typecheck`. Never use production user data for destructive tests.
