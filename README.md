# AtDev Accounts

Servidor central de cuentas, sesiones, API keys y SSO (OAuth 2.0 / OpenID Connect) para los repos y servicios de **AtDev**.

Incluye:

- Registro y login con email + contraseña (hash `scrypt`, nunca se guardan contraseñas en claro).
- Sesiones con cookies `HttpOnly`, `SameSite=Lax`, expiración y revocación por dispositivo.
- Gestión de perfil, cambio de contraseña y borrado de cuenta.
- API keys (`atdev_...`) para llamar a los servicios desde scripts. Solo se muestran una vez.
- Proveedor OIDC completo para conectar OpenWeb Linux y futuros servicios:
  - `authorization_code` + PKCE (`S256`)
  - `refresh_token` con rotación
  - `userinfo`, descubrimiento (`/.well-known/openid-configuration`) y JWKS (RS256)
  - consentimiento y gestión de apps conectadas
- Panel de cuenta en `/account.html`.
- PostgreSQL administrado para producción (Neon recomendado) y SQLite para desarrollo local.
- Clave privada OIDC persistida en PostgreSQL para sobrevivir a reinicios y redeploys.

## Estructura

```
atdev-accounts/
├── backend/
│   ├── main.py              # App FastAPI, middleware, estáticos
│   ├── config.py            # Configuración por variables de entorno
│   ├── db.py                # PostgreSQL + SQLite local
│   ├── migrate_sqlite.py    # Migración segura SQLite → PostgreSQL
│   ├── security.py          # scrypt, tokens, JWT RS256, PKCE
│   ├── deps.py              # Sesión, bearer, admin
│   ├── schemas.py           # Modelos Pydantic
│   ├── oauth_utils.py       # Utilidades OIDC
│   ├── cli.py               # Gestión de clientes OAuth
│   └── routers/             # auth, account, api-keys, admin, oauth
├── tests/test_api.py
├── index.html               # Landing + login/registro
├── account.html             # Panel de cuenta
├── app.js / account.js
├── style.css
├── Dockerfile
├── docker-compose.yml
└── .env.example
```

## Inicio rápido (local)

Requiere Python 3.11+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
cp .env.example .env
# edita .env, al menos ADMIN_TOKEN
set -a && . ./.env && set +a
.venv/bin/uvicorn backend.main:app --reload
```

Abre http://localhost:8000. La documentación interactiva de la API está en http://localhost:8000/api/docs.

> En local, `DATA_DIR` contiene `atdev.db` y la clave RSA de respaldo. En producción, configura `DATABASE_URL` con PostgreSQL; la clave OIDC queda guardada en la tabla `app_settings` de esa base.

## Docker / VPS

```bash
cp .env.example .env
# edita .env con tu dominio real, ADMIN_TOKEN y SECURE_COOKIES=true
docker compose up -d --build
```

El volumen `atdev-data` guarda la base de datos y la clave de firma. Haz copia de seguridad de ese volumen.

Detrás de Nginx/Caddy, activa `TRUST_PROXY=true` y `SECURE_COOKIES=true`. El contenedor escucha en `127.0.0.1:8000` si publicas el puerto solo en local:

```yaml
ports:
  - "127.0.0.1:8000:8000"
```

Ejemplo de Caddy:

```
accounts.tudominio.com {
  reverse_proxy 127.0.0.1:8000
}
```

## Persistencia de producción (PostgreSQL)

La API puede seguir ejecutándose en Render u otro host, pero los datos ya no
dependen del disco de esa instancia. Configura `DATABASE_URL` con la URL de
conexión PostgreSQL de Neon (usa la URL pooled recomendada por Neon). Mantén
esa URL como secreto y nunca la publiques en GitHub ni en el frontend.

Cuando `DATABASE_URL` está definida, la API utiliza PostgreSQL para usuarios,
sesiones, API keys, clientes OAuth, autorizaciones, refresh tokens y la clave
privada OIDC. Cuando está vacía, usa SQLite local para desarrollo y pruebas.

### Migrar la base SQLite existente

1. Haz una copia de seguridad de `DATA_DIR/atdev.db` y de
   `DATA_DIR/keys/oidc-private.pem` (si existe).
2. Crea un proyecto/base de datos PostgreSQL vacía.
3. En un entorno seguro con Python y dependencias instaladas, ejecuta:

```bash
python -m pip install -r requirements.txt
export DATABASE_URL='postgresql://...'
python -m backend.migrate_sqlite \
  --sqlite /ruta/segura/atdev.db \
  --signing-key /ruta/segura/oidc-private.pem
```

El importador se detiene si la base destino ya contiene filas. Copia IDs,
usuarios, hashes de contraseña, sesiones, claves API, clientes OAuth, grants,
códigos y refresh tokens. También importa la clave RSA existente para que los
tokens OIDC sigan verificándose. No borres el SQLite original hasta verificar
los recuentos y probar login y SSO.

4. Configura el mismo `DATABASE_URL` como variable secreta en el host de la API.
5. Redepliega y comprueba `/healthz`, registro/login y el flujo OAuth.

El endpoint `/healthz` prueba una consulta real contra el backend configurado.
La clave OIDC se guarda en `app_settings` de PostgreSQL y no se regenera al
reiniciar el contenedor.

## Configuración

Todas las variables son opcionales salvo `ADMIN_TOKEN` en producción.

| Variable | Por defecto | Descripción |
| --- | --- | --- |
| `APP_ORIGIN` | `http://localhost:8000` | URL pública del servidor |
| `ISSUER` | igual a `APP_ORIGIN` | Emisor OIDC; debe ser estable |
| `DATA_DIR` | `./data` | Datos locales y ruta de respaldo de la clave RSA |
| `DATABASE_URL` | vacío | URL privada de PostgreSQL; si está vacía se usa SQLite local |
| `REQUIRE_DATABASE_URL` | `false` | Impide arrancar si falta PostgreSQL; activado en el blueprint de Render |
| `SECURE_COOKIES` | automático según `APP_ORIGIN` | Cookies solo por HTTPS |
| `TRUST_PROXY` | `false` | Usa `X-Forwarded-For` |
| `ALLOW_REGISTRATION` | `true` | Permite crear cuentas |
| `ADMIN_TOKEN` | vacío | Protege `/api/admin/*` y la CLI |
| `ALLOWED_ORIGINS` | vacío | Orígenes extra permitidos (coma) |
| `SESSION_TTL_DAYS` | `14` | Duración de sesión normal |
| `REMEMBER_TTL_DAYS` | `30` | Duración con “Remember me” |
| `ACCESS_TOKEN_TTL_MINUTES` | `60` | Vida del access token OIDC |
| `REFRESH_TOKEN_TTL_DAYS` | `30` | Vida del refresh token |
| `DEFAULT_CLIENT_*` | ver `.env.example` | Cliente OAuth sembrado al arrancar |
| `SEED_CLIENTS` | vacío | Lista JSON de clientes OAuth adicionales sembrados al arrancar |

`SEED_CLIENTS` acepta un array JSON de clientes que se crean al arrancar si aún no existen. Cada elemento admite `client_id`, `name`, `redirect_uris`, `scopes`, `public` y, para clientes confidenciales, `client_secret`. Es útil en despliegues con disco efímero:

```json
[
  {
    "client_id": "openweb-linux",
    "name": "OpenWeb Linux",
    "redirect_uris": ["https://example.github.io/openweb-linux/oauth/callback"],
    "scopes": ["openid", "profile", "email", "offline_access"],
    "public": true
  }
]
```

## Clientes AtDev integrados

La configuración del cliente Android de AtDev Store está documentada en [`docs/atdev-store-android.md`](docs/atdev-store-android.md). El cliente público usa Authorization Code + PKCE y no contiene un secreto compartido.

## MGOA Registry API

AtDev Accounts also provides the authenticated publishing API for the Memingo package registry:

- `GET /api/mgoa/registry`: public registry index, merged with the curated Memingo catalog.
- `GET /api/mgoa/packages/mine`: packages owned by the authenticated AtDev account.
- `POST /api/mgoa/packages`: register a package or publish a new immutable version. Requires an access token issued to the `mgoa-registry` OIDC client.
- `GET /api/mgoa/packages/{name}/{version}/archive`: public release archive download.

The Worker stores package ownership, release metadata and ZIP archives in the configured PostgreSQL database. Ownership is tied to the verified AtDev user ID; only the owner can publish later versions or update metadata. The Worker creates the `mgoa_packages` and `mgoa_releases` tables automatically.

Package uploads are limited to 8 MiB. The server calculates SHA-256, rejects official-name collisions and prevents overwriting an existing version. The MGOA CLI validates the downloaded digest and checks that package identity and declared command metadata match the archive before installing global commands.

The Memingo Pages origin must remain in `ALLOWED_ORIGINS` for browser publishing requests.

The MGOA CLI authenticates with the same public OIDC client using Authorization Code + PKCE and a temporary loopback callback on `127.0.0.1`. The Worker permits dynamic callback ports only for the registered `http://127.0.0.1/callback` loopback pattern. The CLI validates OAuth state and PKCE and stores its short-lived access token in the user's private configuration directory.


## Conectar un servicio por SSO (OIDC)

### 1. Registrar el cliente

Con la CLI (recomendado en el VPS):

```bash
# Cliente público para una web estática (PKCE obligatorio)
.venv/bin/python -m backend.cli create-client \
  --name "OpenWeb Linux" \
  --redirect-uri "https://openweb.tudominio.com/oauth/callback" \
  --scope openid --scope profile --scope email --scope offline_access \
  --public

# Cliente confidencial para un backend
.venv/bin/python -m backend.cli create-client \
  --name "Mi Backend" \
  --redirect-uri "https://api.tudominio.com/auth/callback"
```

O por API (necesita `X-Admin-Token`):

```bash
curl -X POST https://accounts.tudominio.com/api/admin/clients \
  -H "X-Admin-Token: $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "OpenWeb Linux",
    "redirect_uris": ["https://openweb.tudominio.com/oauth/callback"],
    "scopes": ["openid", "profile", "email", "offline_access"],
    "public": true
  }'
```

Guarda el `client_id` y, si es confidencial, el `client_secret` (se muestra solo al crearlo).

### 2. Descubrimiento

```
GET https://accounts.tudominio.com/.well-known/openid-configuration
```

Devuelve `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint` y `jwks_uri`. Cualquier librería OIDC estándar puede configurarse con el issuer.

### 3. Flujo desde una web estática (PKCE)

```js
const config = {
  issuer: "https://accounts.tudominio.com",
  clientId: "openweb-linux-xxxxxx",
  redirectUri: location.origin + "/oauth/callback",
};

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function startLogin() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(48)));
  sessionStorage.setItem("pkce_verifier", verifier);
  const challenge = base64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
  );
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
  sessionStorage.setItem("oauth_state", state);

  const params = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: "openid profile email offline_access",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  location.assign(`${config.issuer}/oauth/authorize?${params}`);
}

async function handleCallback() {
  const params = new URLSearchParams(location.search);
  if (params.get("state") !== sessionStorage.getItem("oauth_state")) {
    throw new Error("State mismatch");
  }
  const response = await fetch(`${config.issuer}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: config.clientId,
      code: params.get("code"),
      redirect_uri: config.redirectUri,
      code_verifier: sessionStorage.getItem("pkce_verifier"),
    }),
  });
  const tokens = await response.json();
  // Guarda tokens.access_token / tokens.refresh_token según tu modelo de seguridad.
  const userinfo = await fetch(`${config.issuer}/oauth/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  }).then((r) => r.json());
  return { tokens, userinfo };
}
```

Para clientes confidenciales, autentica el token endpoint con `client_secret_basic` (cabecera `Authorization: Basic ...`) o `client_secret_post` y verifica el `id_token` contra `jwks_uri`.

## API principal

### Sesión / cuenta

| Método | Ruta | Descripción |
| --- | --- | --- |
| `GET` | `/api/auth/config` | Configuración pública |
| `POST` | `/api/auth/register` | Crear cuenta |
| `POST` | `/api/auth/login` | Iniciar sesión |
| `GET` | `/api/auth/me` | Usuario actual |
| `POST` | `/api/auth/logout` | Cerrar sesión actual |
| `POST` | `/api/auth/logout-all` | Cerrar todas las sesiones |
| `GET` | `/api/account` | Perfil |
| `PATCH` | `/api/account` | Actualizar nombre |
| `POST` | `/api/account/password` | Cambiar contraseña |
| `DELETE` | `/api/account` | Borrar cuenta (body: `{"password": "..."}`) |
| `GET` | `/api/account/sessions` | Sesiones activas |
| `DELETE` | `/api/account/sessions/{id}` | Revocar sesión |
| `DELETE` | `/api/account/sessions?keep_current=true` | Revocar las demás |
| `GET` | `/api/account/connections` | Apps conectadas |
| `DELETE` | `/api/account/connections/{client_id}` | Revocar acceso OAuth |

### API keys

| Método | Ruta | Descripción |
| --- | --- | --- |
| `GET` | `/api/account/api-keys` | Listar |
| `POST` | `/api/account/api-keys` | Crear (devuelve la clave una vez) |
| `DELETE` | `/api/account/api-keys/{id}` | Revocar |

Uso:

```bash
curl https://accounts.tudominio.com/api/account \
  -H "Authorization: Bearer atdev_xxx"
```

### OAuth / OIDC

| Método | Ruta | Descripción |
| --- | --- | --- |
| `GET` | `/oauth/authorize` | Autorización (redirige al login si hace falta) |
| `POST` | `/oauth/authorize/consent` | Aprobar/denegar consentimiento |
| `POST` | `/oauth/token` | Canjear código o refrescar |
| `GET` | `/oauth/userinfo` | Claims del usuario |
| `POST` | `/oauth/revoke` | Revocar refresh token |
| `GET` | `/.well-known/openid-configuration` | Descubrimiento OIDC |
| `GET` | `/.well-known/jwks.json` | Clave pública de firma |

### Administración

Todas requieren `X-Admin-Token: $ADMIN_TOKEN`.

| Método | Ruta | Descripción |
| --- | --- | --- |
| `GET` | `/api/admin/clients` | Listar clientes OAuth |
| `POST` | `/api/admin/clients` | Crear cliente |
| `DELETE` | `/api/admin/clients/{client_id}` | Eliminar cliente |

## Seguridad

- Contraseñas con `scrypt` (N=16384, r=8, p=1) y salt aleatorio.
- Sesiones y API keys se guardan como hash SHA-256; el valor original solo existe en la cookie o en la respuesta de creación.
- Cookies `HttpOnly`, `SameSite=Lax` y `Secure` cuando hay HTTPS.
- Validación de `Origin` en peticiones que modifican estado (protección CSRF).
- Access tokens e ID tokens firmados con RS256; clave privada generada y persistida en `DATA_DIR/keys`.
- PKCE obligatorio para clientes públicos y códigos de autorización de un solo uso (10 minutos).
- Límite de intentos de login: no incluido todavía; se recomienda poner rate limiting en el proxy (Caddy/Nginx/Cloudflare).

Checklist de producción:

1. `APP_ORIGIN` e `ISSUER` con tu dominio HTTPS.
2. `SECURE_COOKIES=true`, `TRUST_PROXY=true`.
3. `ADMIN_TOKEN` largo y aleatorio; nunca lo expongas en el frontend.
4. Backups periódicos de `DATA_DIR` (base de datos + clave RSA).
5. Rate limiting en el proxy para `/api/auth/login` y `/api/auth/register`.

## Tests

```bash
.venv/bin/python -m pytest -q
```

Cubren registro/login, sesiones, API keys, CSRF, borrado de cuenta, flujo OIDC con PKCE, refresh tokens, clientes confidenciales, discovery y JWKS.

## Licencia

Proyecto privado de AtDev. Ajusta la licencia según tus necesidades.

## Android SSO integration

The public OIDC client for Memingo IDE for Android is registered in the Render blueprint as `memingo-ide-android`. Its callback URI, PKCE requirements, scopes, and native-app flow are documented in [MEMINGO_ANDROID_OIDC.md](docs/MEMINGO_ANDROID_OIDC.md).

## Walletie identity roadmap

AtDev Accounts is the target OIDC/SSO provider for future Walletie-wide identity, but Walletie V1 currently accepts AtDev Cloud HS256 tokens only. See [the Walletie identity roadmap](docs/WALLETIE_INTEGRATION.md).
