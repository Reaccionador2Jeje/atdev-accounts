import type { Client } from "pg";

type RegistryEnv = { ISSUER: string };

const STATIC_INDEX = "https://reaccionador2jeje.github.io/Memingo/mgoa/index.json";
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const MAX_ARCHIVE_BYTES = 8 * 1024 * 1024;

function json(data: unknown, status = 200, headers: HeadersInit = {}) {
  const result = new Headers(headers);
  result.set("content-type", "application/json; charset=utf-8");
  result.set("cache-control", "no-store");
  return new Response(JSON.stringify(data), { status, headers: result });
}

function fail(detail: string, status = 400) {
  return json({ detail }, status);
}

function validName(value: unknown): value is string {
  return typeof value === "string" && NAME_RE.test(value);
}

function validVersion(value: unknown): value is string {
  return typeof value === "string" && VERSION_RE.test(value);
}

function bytesToBase64(bytes: Uint8Array) {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(value: string) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

async function sha256(bytes: Uint8Array) {
  const input = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(input).set(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return [...digest].map(value => value.toString(16).padStart(2, "0")).join("");
}

async function ensureSchema(client: Client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS mgoa_packages (
      name TEXT PRIMARY KEY,
      owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      description TEXT NOT NULL DEFAULT '',
      package_type TEXT NOT NULL DEFAULT 'library',
      license TEXT NOT NULL DEFAULT '',
      homepage TEXT NOT NULL DEFAULT '',
      executables JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await client.query(`
    CREATE TABLE IF NOT EXISTS mgoa_releases (
      package_name TEXT NOT NULL REFERENCES mgoa_packages(name) ON DELETE CASCADE,
      version TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      archive_base64 TEXT NOT NULL,
      executables JSONB NOT NULL DEFAULT '{}'::jsonb,
      published_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(package_name, version)
    )
  `);
  await client.query("ALTER TABLE mgoa_releases ADD COLUMN IF NOT EXISTS executables JSONB NOT NULL DEFAULT '{}'::jsonb");
}

async function staticRegistry() {
  try {
    const response = await fetch(STATIC_INDEX, { headers: { "cache-control": "no-cache" } });
    if (!response.ok) throw new Error("static registry unavailable");
    const value = await response.json() as any;
    if (!value || typeof value !== "object") throw new Error("invalid static registry");
    if (!value.approved || typeof value.approved !== "object") value.approved = { packages: {} };
    if (!value.approved.packages || typeof value.approved.packages !== "object") value.approved.packages = {};
    if (!value.packages || typeof value.packages !== "object") value.packages = {};
    return value;
  } catch {
    throw new Error("The curated MGOA catalog could not be verified");
  }
}

async function registryDocument(client: Client, issuer: string) {
  await ensureSchema(client);
  let registry: any;
  try { registry = await staticRegistry(); }
  catch { registry = { schema: "memingo-registry/v1", approved: { packages: {} }, packages: {} }; }
  const result = await client.query(
    `SELECT p.name,p.owner_id,p.description,p.package_type,p.license,p.homepage,p.executables,
            r.version,r.sha256,r.executables AS release_executables,r.published_at
       FROM mgoa_packages p
       JOIN mgoa_releases r ON r.package_name=p.name
      ORDER BY p.name,r.published_at`
  );
  for (const row of result.rows as any[]) {
    const record = registry.packages[row.name] && typeof registry.packages[row.name] === "object"
      ? registry.packages[row.name] : { versions: {} };
    if (!record.versions || typeof record.versions !== "object") record.versions = {};
    record.description = row.description;
    record.latest = row.version;
    record.approved = false;
    record.type = row.package_type;
    record.license = row.license;
    record.homepage = row.homepage;
    record.executables = row.executables || {};
    record.owner = { id: String(row.owner_id) };
    record.versions[row.version] = {
      archive: issuer.replace(/\/$/, "") + "/api/mgoa/packages/" +
        encodeURIComponent(row.name) + "/" + encodeURIComponent(row.version) + "/archive",
      sha256: row.sha256,
      executables: row.release_executables || {},
      published_at: row.published_at
    };
    registry.packages[row.name] = record;
  }
  return registry;
}

async function publishPackage(request: Request, client: Client, issuer: string, user: any) {
  const form = await request.formData();
  let metadata: any;
  try { metadata = JSON.parse(String(form.get("metadata") || "")); }
  catch { return fail("Package metadata must be valid JSON"); }

  const name = metadata?.name;
  const version = metadata?.version;
  const description = String(metadata?.description || "").trim();
  const packageType = String(metadata?.type || "library");
  const license = String(metadata?.license || "").trim();
  const homepage = String(metadata?.homepage || "").trim();
  const executables = metadata?.executables ?? {};
  const archive = form.get("archive");

  if (!validName(name)) return fail("Invalid package name");
  if (!validVersion(version)) return fail("Invalid package version");
  if (description.length > 500) return fail("Description cannot exceed 500 characters");
  if (!["library", "application", "tool"].includes(packageType)) return fail("Invalid package type");
  if (license.length > 80) return fail("License cannot exceed 80 characters");
  if (homepage && (!/^https?:\/\//i.test(homepage) || homepage.length > 500)) return fail("Homepage must be an HTTP(S) URL");
  if (!executables || typeof executables !== "object" || Array.isArray(executables)) return fail("Executables must be a JSON object");
  const executableEntries = Object.entries(executables);
  if (executableEntries.length > 30) return fail("A package can declare at most 30 commands");
  for (const [command, relative] of executableEntries) {
    if (!validName(command) || typeof relative !== "string" || !relative.endsWith(".mgo") ||
        relative.startsWith("/") || relative.split(/[\\/]/).includes("..")) {
      return fail("Each executable must map a valid command to a safe .mgo file path");
    }
  }
  if ((packageType === "application" || packageType === "tool") && executableEntries.length === 0) {
    return fail("Applications and tools must declare at least one command in executables");
  }
  if (!(archive instanceof File) || archive.size < 1 || archive.size > MAX_ARCHIVE_BYTES) {
    return fail("Upload a ZIP archive up to 8 MiB");
  }
  if (!archive.name.toLowerCase().endsWith(".zip")) return fail("Package archive must be a ZIP file");

  const bytes = new Uint8Array(await archive.arrayBuffer());
  if (bytes.length < 4 || bytes[0] !== 0x50 || bytes[1] !== 0x4b || ![0x03,0x05,0x07].includes(bytes[2]) || ![0x04,0x06,0x08].includes(bytes[3])) {
    return fail("The uploaded file does not have a valid ZIP signature");
  }
  const digest = await sha256(bytes);
  let staticData: any;
  try { staticData = await staticRegistry(); }
  catch { return fail("The official catalog is temporarily unavailable; publishing is paused to protect package names.", 503); }
  if (staticData.approved?.packages && Object.prototype.hasOwnProperty.call(staticData.approved.packages, name)) {
    return fail("That package name belongs to the official catalog", 409);
  }
  if (staticData.packages && Object.prototype.hasOwnProperty.call(staticData.packages, name)) {
    const oldOwner = staticData.packages[name]?.owner?.id;
    if (String(oldOwner || "") !== String(user.id)) {
      return fail("That package name is already registered in the community catalog", 409);
    }
  }

  await ensureSchema(client);
  const existing = await client.query("SELECT owner_id FROM mgoa_packages WHERE name=$1", [name]);
  if (existing.rows[0] && String(existing.rows[0].owner_id) !== String(user.id)) {
    return fail("Only the package owner can publish new versions or edit its metadata", 403);
  }
  const versionExists = await client.query(
    "SELECT sha256 FROM mgoa_releases WHERE package_name=$1 AND version=$2", [name, version]
  );
  if (versionExists.rowCount) {
    return fail("This package version already exists and is immutable. Publish a new version.", 409);
  }

  await client.query("BEGIN");
  try {
    await client.query(
      `INSERT INTO mgoa_packages(name,owner_id,description,package_type,license,homepage,executables,created_at,updated_at)
       VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,NOW(),NOW())
       ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description,package_type=EXCLUDED.package_type,
         license=EXCLUDED.license,homepage=EXCLUDED.homepage,executables=EXCLUDED.executables,updated_at=NOW()`,
      [name, user.id, description, packageType, license, homepage, JSON.stringify(executables)]
    );
    await client.query(
      "INSERT INTO mgoa_releases(package_name,version,sha256,archive_base64,executables,published_at) VALUES($1,$2,$3,$4,$5::jsonb,NOW())",
      [name, version, digest, bytesToBase64(bytes), JSON.stringify(executables)]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  }

  return json({
    ok: true, name, version, sha256: digest,
    archive_url: issuer.replace(/\/$/, "") + "/api/mgoa/packages/" +
      encodeURIComponent(name) + "/" + encodeURIComponent(version) + "/archive",
    owner: { id: String(user.id) }
  }, 201);
}

export async function handleMgoaRegistry(
  request: Request,
  client: Client,
  issuer: string,
  resolveUser: () => Promise<any>
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === "/api/mgoa/registry" && method === "GET") {
    return json(await registryDocument(client, issuer), 200, { "cache-control": "public, max-age=60" });
  }

  if (path === "/api/mgoa/packages/mine" && method === "GET") {
    const user = await resolveUser();
    if (!user) return fail("Sign in with AtDev Accounts to view your packages", 401);
    await ensureSchema(client);
    const result = await client.query(
      `SELECT p.name,p.description,p.package_type,p.license,p.homepage,p.executables,
              COALESCE(json_agg(json_build_object('version',r.version,'sha256',r.sha256,'published_at',r.published_at)
              ORDER BY r.published_at DESC) FILTER (WHERE r.version IS NOT NULL),'[]'::json) AS versions
         FROM mgoa_packages p LEFT JOIN mgoa_releases r ON r.package_name=p.name
        WHERE p.owner_id=$1 GROUP BY p.name ORDER BY p.name`,
      [user.id]
    );
    return json(result.rows);
  }

  const archiveMatch = path.match(/^\/api\/mgoa\/packages\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._+-]+)\/archive$/);
  if (archiveMatch && method === "GET") {
    const name = decodeURIComponent(archiveMatch[1]);
    const version = decodeURIComponent(archiveMatch[2]);
    await ensureSchema(client);
    const result = await client.query(
      "SELECT archive_base64,sha256 FROM mgoa_releases WHERE package_name=$1 AND version=$2",
      [name, version]
    );
    if (!result.rows[0]) return fail("Package release not found", 404);
    const bytes = base64ToBytes(String(result.rows[0].archive_base64));
    return new Response(bytes, {
      headers: {
        "content-type": "application/zip",
        "content-length": String(bytes.byteLength),
        "content-disposition": `attachment; filename="${name}-${version}.zip"`,
        "cache-control": "public, max-age=31536000, immutable",
        "x-content-sha256": String(result.rows[0].sha256)
      }
    });
  }

  if (path === "/api/mgoa/packages" && method === "POST") {
    const user = await resolveUser();
    if (!user) return fail("Sign in with AtDev Accounts to publish packages", 401);
    return publishPackage(request, client, issuer, user);
  }

  return null;
}
