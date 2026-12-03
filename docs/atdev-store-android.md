# AtDev Store Android — OIDC integration

AtDev Store for Android is a public OAuth/OIDC client of AtDev Accounts.

- Client ID: `atdev-store-android`
- Client type: public native application
- Redirect URI: `dev.atdev.store://oauth/callback`
- Scopes: `openid profile email offline_access`
- Flow: Authorization Code with PKCE (S256)
- Issuer: `https://atdev-accounts.onrender.com`

The client is included in the `SEED_CLIENTS` list in `render.yaml`. Sync the
Render Blueprint and deploy the Accounts service so the client is seeded into
the active database. Seeding is insert-only: if a client with this ID already
exists, startup does not overwrite its existing registration.

The Android app uses AppAuth and opens the Accounts authorization endpoint in
the system browser. It never collects the account password. The access and
refresh tokens are kept in process memory; the refresh token is revoked through
`POST /oauth/revoke` when the user signs out. Closing the app clears tokens
from memory and requires another sign-in.

Do not add a client secret to this native app. Public Android clients must use
PKCE and cannot safely keep a shared secret.
