# Operating Dependably

Reference for people running a Dependably instance: every environment variable, storage
backends, tokens and capabilities, multitenancy, proxy caching, high-availability
deployment, the security model, internationalization, and architecture notes.

Building, testing, and shipping a code change to this repository is covered in
[CONTRIBUTING.md](CONTRIBUTING.md) instead.

## Environment variables

This table is the canonical reference — other docs (including `CLAUDE.md`) link here rather than duplicating it.

> **Naming:** variables written `Section__Key` (double underscore) are the environment-variable form of the `Section:Key` configuration keys used in `appsettings.json` and code. Both spellings refer to the same setting.

### Core

| Variable | Default | Description |
|---|---|---|
| `BASE_URL` | `http://localhost:8080` | Public base URL. Unless `APEX_HOST` is set, the host portion (scheme and port stripped) is the apex hostname for multi-tenant subdomain routing and host-header filtering. When the host is non-localhost, the `AllowedHosts` allowlist is derived at startup — unknown `Host` headers are rejected before tenant resolution. In `DEPLOYMENT_MODE=single`, only the apex host and localhost are permitted. In `DEPLOYMENT_MODE=multi`, the apex host, `*.tenantdomain` (all tenant subdomains; the tenant domain is `TENANT_DOMAIN` when set, otherwise the apex), and localhost are permitted. When `BASE_URL` is unset or localhost (local/dev), filtering fails closed to loopback hosts only (`localhost`/`127.0.0.1`/`[::1]`, plus `*.localhost`, and `*.TENANT_DOMAIN` when it is set, in `DEPLOYMENT_MODE=multi`) — never `AllowedHosts=*` — and a startup warning is logged; a reverse-proxied deployment that never sets `BASE_URL` has every non-loopback `Host` header rejected. |
| `APEX_HOST` | unset | Optional. Overrides the apex hostname that is otherwise the host portion of `BASE_URL`: the host that serves the system administrator in `DEPLOYMENT_MODE=multi`, whose subdomains are the tenants, and which host-header filtering admits. Accepts a bare host or a URL (scheme, port and path are stripped). Leave unset unless the apex differs from the `BASE_URL` host. Tenants are its subdomains unless `TENANT_DOMAIN` places them elsewhere. A blank value falls back to `BASE_URL`; a loopback value leaves no usable apex. |
| `TENANT_DOMAIN` | unset | Optional, `DEPLOYMENT_MODE=multi` only. The parent domain tenants are served under (`<slug>.<TENANT_DOMAIN>`), when it differs from the apex. Set `APEX_HOST=master.mydomain.com` and `TENANT_DOMAIN=mydomain.com` to run the system administrator at `master.mydomain.com` while tenants resolve at `acme.mydomain.com`. Accepts a bare host or a URL (scheme, port and path are stripped). Unset or blank, tenants are subdomains of the apex, as before. The apex host is always the system surface and never a tenant, and its label directly below the tenant domain (`master` in the example) cannot be used as a tenant slug at create time or at resolve time; an existing org with that slug is unreachable and a startup warning names it. A loopback or unparseable value (`https://`, `:8080`, `user@`) stops startup. In any other mode a set value logs a warning and is ignored: it reserves no slug and changes no host filter. A trailing dot is dropped. Host-header filtering admits `*.TENANT_DOMAIN` at any depth, which is wider than `*.apex` was when the apex is the tenant parent: hosts such as `acme.master.mydomain.com` pass the filter and then receive `404` from tenant resolution. Session cookies are host-only (no `Domain`), but any host under a shared parent domain can set a parent-scoped cookie that its siblings receive (cookie tossing), so keep `TENANT_DOMAIN` on a domain where every subdomain is yours. Setting it on a running multi deployment moves every tenant to a new host: the old `acme.<apex>` hosts answer `404` from then on, so re-point package-manager and CI configuration at `acme.<TENANT_DOMAIN>`, update each SAML identity provider with the new ACS URL (and the SP entity ID, unless the org set its own), and regenerate lockfiles whose tarball URLs name the old host. |
| `DB_PATH` | `/data/dependably.db` | SQLite database file path |
| `DB_PROVIDER` | `sqlite` | Database backend: `sqlite` (default, uses `DB_PATH`) or `postgres` (requires `DB_CONNECTION_STRING`). Case and surrounding whitespace are ignored; any other value (`postgresql`, `pg`, …) fails startup rather than falling back to SQLite. |
| `DB_CONNECTION_STRING` | — | Postgres connection string. Required when `DB_PROVIDER=postgres`; ignored for SQLite. Npgsql 11 removed multiplexing, so a leftover `Multiplexing` or `Write Coalescing Buffer Threshold Bytes` keyword is ignored with a startup warning rather than failing boot; remove it. |
| `DB_PASSWORD` | — | Postgres password. When set, overrides any `Password=` in `DB_CONNECTION_STRING`, so an orchestrator that injects secrets as separate variables (ECS task-definition `secrets`, a rotated RDS/Aurora managed credential) can supply it without splicing it into the string. Applies to the app and to the `migrate-to-postgres` / `verify-postgres-migration` default target; an explicit `--target` is used verbatim. |
| `DB_USERNAME` | — | Postgres username, with the same override rule as `DB_PASSWORD`. |
| `DB_ROW_LEVEL_SECURITY` | `enforce` on multi-tenant Postgres, else `off` | Postgres only: `off` or `enforce`. Unset, it is `enforce` when `DB_PROVIDER=postgres` and `DEPLOYMENT_MODE` is `multi` or `header`, and `off` otherwise; an explicit `off` on such a deployment is honoured and logged as a warning at startup. **The default never blocks startup:** if the database cannot host it — the connecting role lacks `CREATEROLE` (and no pre-provisioned role, below), the server is older than Postgres 15, or the connection goes through a transaction-mode pooler such as PgBouncer `pool_mode=transaction`, which startup detects by checking that tenant connections keep their backend and tenant across statements — the node boots with it off, exactly as before, logs a warning naming the reason, and reports `dependably.db.rls_enforced=0`; fix the cause to enable it, or set `off` to acknowledge. An explicit `enforce` instead refuses to boot on any of these. With `enforce`, row-level security backs the application's `org_id` filter: tenant connections switch to `DB_ROW_LEVEL_SECURITY_ROLE` and can read or write only their own tenant's rows, and a connection with no tenant raises rather than returning an empty result. Startup applies the policies to every table with an `org_id`/`tenant_id` column — and, through their parent row, to `package_versions` and its version-scoped tables — and, with an explicit `enforce`, refuses to boot if any table or view is left uncovered, the server is older than Postgres 15, the role is a superuser, has `BYPASSRLS` or inherits the owner, or the connection goes through a transaction-mode pooler (a defaulted `enforce` falls back to off in those cases). A session-mode pool (PgBouncer `pool_mode=session`), a direct connection, and RDS Proxy are fine. Any other value fails startup. Refusals are counted on `dependably.db.rls_violations`; `dependably.db.rls_enforced` reports the state. A code path that reaches a tenant table with no tenant fails with SQLSTATE `DR001` rather than reading another tenant's rows; the whole integration suite runs this way in CI. On Postgres 15 and later the read-model views (`artifact_inventory`, `artifact_license`, `org_storage_bytes`, `org_billable_storage_bytes`) are created `security_invoker` whatever this setting says, because they are shared by every node on the database and a boot that omitted the option would remove it for every enforcing node; a role other than the connecting role that reads those views therefore needs `SELECT` on their base tables. Residual during an upgrade: a node running an earlier release, or that release's `migrate-to-postgres` command, that boots with this backstop off or fallen back recreates the views without the option, and enforcing nodes then read them with owner rights until an enforcing node next boots. During a blue-green cutover from such a release, treat the backstop as soft until the old slot drains; the application's `org_id` filter is unaffected. |
| `DB_ROW_LEVEL_SECURITY_ROLE` | `dependably_rls` | The non-login role tenant connections switch to under `DB_ROW_LEVEL_SECURITY=enforce`. Startup creates it and grants it to the connecting role, which needs `CREATEROLE`; to pre-provision it instead, create it `NOLOGIN NOBYPASSRLS` and grant it to the connecting role (with `SET` on Postgres 16+). Must be a lower-case identifier. |
| `UPGRADE_FLOOR_OVERRIDE` | `false` | Startup refuses, before changing anything, a database older than the [supported upgrade floor](#supported-upgrade-path) (v0.13.3), and the error says so. Set `true` to apply the schema to such a database anyway; startup logs an error naming the risk, and columns or rows may be lost. Back the database up first, and remove the setting once that boot has completed. Every database on a supported upgrade path starts without it, including a Postgres database created by 0.2.2 to 0.4.4 — except one on which a 0.14.0 or later boot has already failed partway, which needs `true` for one boot (see [Supported upgrade path](#supported-upgrade-path)). `migrate-to-postgres` reads the setting too, for a target database that is already occupied and below the floor. Any value other than `true` (in any case) leaves the check on. |
| `DEFAULT_ORG_SLUG` | `default` | Slug of the org created on first boot |
| `DEFAULT_TENANT_SLUG` | — | Preferred spelling of `DEFAULT_ORG_SLUG`; when both are set, `DEFAULT_TENANT_SLUG` takes precedence. |
| `DEPLOYMENT_MODE` | `single` | Tenancy mode: `single` or `multi`. `multi` requires a non-localhost apex: `APEX_HOST`, or the host portion of `BASE_URL`; tenants are its subdomains unless `TENANT_DOMAIN` names another parent domain. `header` routes each request to the tenant named by `TENANT_HEADER_NAME` (default `X-Dependably-Tenant`), for transparent-intercept deployments where the host belongs to an impersonated public registry and cannot carry the slug; it **requires `TRUSTED_PROXIES`**, because the header is accepted only from a listed socket peer (an unlisted caller resolves to no tenant, so an unset `TRUSTED_PROXIES` serves nothing). `bound` pins every request to `BOUND_TENANT_SLUG` regardless of host (single-tenant intercept mode). `edge` runs a headless cache-only node whose sole upstream for every ecosystem is one central master (requires `EDGE_MASTER_URL` + `EDGE_MASTER_TOKEN`; collapses to one implicit realm; no admin user is created). |
| `BOUND_TENANT_SLUG` | — | Required when `DEPLOYMENT_MODE=bound`. Every request resolves to this tenant slug; the request host is ignored. |
| `TENANT_HEADER_NAME` | `X-Dependably-Tenant` | Header carrying the tenant slug when `DEPLOYMENT_MODE=header`. Honoured only on requests whose socket peer is in `TRUSTED_PROXIES` — the header decides which org's artifacts are served, including on anonymous protocol routes, so an unauthenticated caller reaching the app port directly must not be able to name one. |
| `EDGE_MASTER_URL` | — | Required when `DEPLOYMENT_MODE=edge`. Base URL of the central master dependably instance the edge pulls through to for every ecosystem. First boot seeds one upstream registry row per ecosystem pointing at this URL; a changed value is re-applied on the next restart. The host is admitted through the SSRF guard so an internal/private master over a LAN link is reachable (only this exact host is exempted). Missing in edge mode is a hard startup error. |
| `EDGE_MASTER_TOKEN` | — | Required when `DEPLOYMENT_MODE=edge`. A reader-scoped service token minted on the master (in the org whose packages this edge serves), presented on every upstream fetch. Stored encrypted at rest in the seeded upstream rows when `DEPENDABLY_MASTER_KEY` is set. Revoking it on the master takes the edge cold-only immediately, and so does suspending or deleting its tenant on the master, which revokes it for good: mint a new one after the restore (see [Containing an incident in a tenant](#containing-an-incident-in-a-tenant)). Missing in edge mode is a hard startup error. |
| `EDGE_ACCESS_TOKEN` | — | Optional, `DEPLOYMENT_MODE=edge` only. Pre-shared token that inbound edge clients present to the edge node. When set, it is seeded as a reader-scoped service token in the edge's own DB and anonymous pull is turned off, so clients must authenticate (`Authorization: Bearer <token>`, or Basic for PyPI/NuGet); rotating the value replaces the row on the next restart. When **unset**, the edge accepts anonymous reads (anonymous pull on) and logs a startup warning — intended for trusted networks only. Never logged. |
| `Proxy__MetadataCacheTtlSeconds` | `0` (disabled), `120` in edge mode | Positive TTL for the upstream-metadata cache (packuments, PyPI simple-index/JSON, NuGet registration, maven-metadata). `0` disables it — the default on a standard instance, where every metadata request forwards upstream as before. Edge mode defaults to `120` so a headless pull-through node absorbs metadata load and keeps resolving versions during a brief master outage; an explicit value (including `0`) overrides the edge default. |
| `Proxy__MetadataCacheMaxStaleSeconds` | `86400` | Serve-stale window: how long past its TTL an expired cached metadata document may still be served when the refresh fetch fails with a *transient* upstream failure (network error, timeout, 5xx). Only meaningful when the cache is enabled. A 404 is not transient and is never served stale. The deprecation refresh never reads a stale document as an answer: it asks the next configured upstream, or records nothing for that package. |
| `Proxy__MetadataCacheNegativeTtlSeconds` | `60` | TTL for cached upstream 404s, so repeated misses for a missing package don't stampede the master. `0` disables negative caching. Only meaningful when the cache is enabled. |
| `Proxy__MetadataCacheMaxBytes` | `134217728` (128 MB) | Total memory bound for cached metadata bodies. Entry size is the buffered body length plus a small overhead constant; the byte-bounded cache evicts least-recently-used entries under pressure. A single document larger than the 32 MB metadata cap passes through uncached rather than evicting the cache. |
| `METADATA_LOCAL_CACHE_TTL_SECONDS` | `600` | TTL for the rendered-response cache of **locally-owned** metadata (npm packument, NuGet registration, PyPI simple index, Maven metadata, RPM repodata) — distinct from the `Proxy__MetadataCache*` family above, which caches the *upstream-fetch* result. Invalidated on publish/unpublish, and (when `REDIS_CONNECTION_STRING` is set) fanned out to every other replica, so this TTL is a backstop for a dropped broadcast rather than the primary convergence mechanism — see [Metadata caches are per-instance, invalidated across replicas over Redis](#metadata-caches-are-per-instance-invalidated-across-replicas-over-redis). The default is the recommended value in multi-instance deployments too. |
| `METADATA_PROXY_CACHE_TTL_SECONDS` | `300` | TTL for the rendered-response cache of **proxy-merged** metadata (same four ecosystems), shorter than the local TTL because the upstream can change independently of any local publish. |
| `RESERVED_SUBDOMAINS` | — | Comma-separated slugs to add to the built-in reserved list (e.g. `api,status,docs`). Prevents those subdomains from being claimed as tenant slugs in multi-tenant mode. |
| `DEPENDABLY_DEPLOYMENT_MODE` | `standalone` | Set to `ha` to require Redis and enable distributed locking |
| `DEPENDABLY_INSTANCE_ROLE` | `single` | Attached to OTel resource attributes as `dependably.instance.role`. Use to distinguish control-plane vs data-plane replicas in distributed traces. |
| `DEPLOYMENT_ENVIRONMENT` | `unknown` | Attached to OTel resource attributes as `deployment.environment` (e.g. `production`, `staging`). |
| `REDIS_CONNECTION_STRING` | — | Required when `DEPENDABLY_DEPLOYMENT_MODE=ha` |
| `REDIS_PASSWORD` | — | Password for the Redis connection. Applied on top of `REDIS_CONNECTION_STRING` when set. |
| `REDIS_SSL` | `false` | Set `true` to require TLS for the Redis connection. |
| `REDIS_DATABASE` | `0` | Redis logical database index. |
| `REDIS_KEY_PREFIX` | `dependably:` | Prefix for all Redis keys written by Dependably. Change when sharing a Redis instance with other applications. |
| `TRUSTED_PROXIES` | — (fail-closed: forwarded headers ignored) | Comma-separated IPs/CIDRs whose `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` headers are trusted (e.g. `10.0.1.0/24,172.18.0.1`). **When unset, all three forwarded headers are ignored** (fail-closed): `Connection.RemoteIpAddress`, `Request.Host`, and `Request.Scheme` reflect the real socket peer. A startup warning is logged. Set this to your reverse proxy's address(es) in any deployment that sits behind a TLS-terminating or IP-forwarding proxy — without it, `X-Forwarded-*` from the proxy are discarded, so `/metrics`/`/version` see the proxy's socket address, HSTS is not emitted, and scheme-dependent redirects may break. **A co-located proxy (same host/docker network, forwarding to Kestrel over loopback) additionally defeats the `/metrics`, `/version`, and management docs/OpenAPI loopback-default IP allowlists** — every caller it forwards appears as `127.0.0.1`, an allowlisted operator; see [Security model](#security-model). Forwarded-header processing walks the whole `X-Forwarded-For` chain to the first untrusted hop, so **every host inside a trusted CIDR is itself a trusted forwarding hop and can present its own forged address as the client-facing source IP** — this matters most for a broad range like a whole VPC CIDR, where every in-VPC client (not just the reverse proxy) gains that power. **`DEPLOYMENT_MODE=header` depends on this setting for its tenant routing**: the tenant header (`TENANT_HEADER_NAME`, default `X-Dependably-Tenant`) is honoured only from a socket peer listed here, on the same fail-closed footing as `X-Forwarded-*` — unset means no peer qualifies, every request resolves to no tenant, and a startup warning names it. A `/0` entry is rejected outright at startup; a narrower-but-still-broad entry (wider than `/22` for IPv4, wider than `/64` for IPv6) is not rejected — a large proxy subnet can be a legitimate deployment — but logs a startup warning naming the entry, and the full resolved trusted-network set is logged at `Information` on every boot so the effective configuration is auditable. |
| `DEPENDABLY_MASTER_KEY` | — (opt-in; secrets stored unencrypted, startup warning) | Operator master key (KEK) that envelope-encrypts the DB-resident secrets — `jwt_secret`, `mfa_encryption_key`, the instance SMTP password (`smtp_password`), the operator Slack webhook URL (`system_slack_webhook_url`), per-org Slack webhook URLs, webhook signing secrets, and the DataProtection key ring — at rest. Value is an inline base64-encoded **32-byte** key (AES-256) **or** a path to a file containing one. When set, those secrets are transparently encrypted (`enc:v1:` envelope) and migrated in place on startup; **when unset, they are stored unencrypted** and a startup warning is logged — place the SQLite file / Postgres data directory on an OS-encrypted volume (LUKS/dm-crypt, encrypted EBS) instead. The key lives **outside** the database and must be injected identically into every replica. **Fail-closed:** if encrypted secrets exist but the key is absent (or invalid), the server refuses to start rather than mint new ones. Losing the key is unrecoverable for the encrypted data (`jwt_secret`/DataProtection regenerate at the cost of forced re-login; losing `mfa_encryption_key` forces MFA re-enrollment). Rotation is a manual offline re-wrap. See `ADR-envelope-encryption-db-secrets`. |
| `SECRETS_VERIFY_ON_STARTUP` | `true` | After the server starts listening, try to decrypt every stored secret once in the background and log a warning for each kind that does not decrypt, naming the rows but never the values. It never delays or fails startup. Set `false` to skip it on every boot, for example on a fleet where each replica would otherwise repeat the same read-only sweep on a rolling restart; the on-demand endpoint still works. Any other value keeps the check on and logs a warning. See [Verifying stored secrets](#verifying-stored-secrets). |
| `Auth__JwtSigningKeyRefreshSeconds` | `1` | How often each replica re-reads `instance_settings.jwt_secret` to pick up a rotation performed elsewhere (`POST /api/v1/system/jwt-secret/rotate`, apex + `scope=system`). The rotating replica reloads synchronously, so this bounds only how long *other* replicas keep honouring the superseded secret — the single trust window rotation leaves open. `0` re-reads on every validation, closing the window at the cost of a DB round trip per authenticated request. There is no old-key grace period: rotation invalidates every session, including the caller's. |
| `HOST_ROUTING` | — | Comma-separated `host=ecosystem` pairs that map incoming `Host` headers to an ecosystem prefix (e.g. `registry.npmjs.org=npm,pypi.org=pypi`), so clients that hardcode ecosystem registry hostnames reach the right controller without needing the prefix in the request they send. For every ecosystem but PyPI the mapping is a fixed per-host prefix (`/npm`, `/nuget`, `/maven`, `/rpm`, `/v2`) prepended to the path unless it's already there. `pypi` is path-dependent: a request already under `/simple/` or `/packages/` (PyPI's PEP 503 index and download routes, already unprefixed) passes through unchanged, while everything else routed to a `pypi`-mapped host (the legacy JSON API, and twine's bare-host `/legacy/` upload endpoint) gets `/pypi` prepended so it reaches the route that actually exists. |
| `CLAIM_ENFORCEMENT` | `off` | Set `on` to require packages to carry an upstream-provenance claim before publish is accepted. `off` (default) disables the gate; `on` enforces it on every push handler. |
| `PUBLISH_NAME_BINDING` | `off` | Set `on` to enforce name-level publish authorization: the first principal to hosted-publish a `(ecosystem, name)` owns it, and a later publish by a different principal (a token bound to a different identity) is refused with 403 unless it holds a grant. Applies to every hosted push path (npm, PyPI, NuGet, Maven, RPM, OCI, Cargo). Ownership is recorded on first publish **regardless** of this flag (so enabling it later has authoritative first-publisher data, and so a deleted internal name never silently reverts to upstream resolution — the dependency-confusion resurrection guard). Default `off` because binding a name to its first post-upgrade publisher would otherwise break orgs that publish one name from several principals (rotated CI tokens, shared packages); enable it once grants are in place. A user token's principal is its owning user; a service token's is the token itself. Grants are managed through the management API (caller needs `tenant:configure`): `GET /api/v1/name-bindings` lists the org's bound names, `GET`/`POST /api/v1/name-grants` list and create co-publish grants against a bound name, and `DELETE /api/v1/name-grants/{grantId}` revokes one. The surface is API-only — there is no Settings page for grants; use the management docs at `/api/v1/docs/` or direct calls. |
| `AIR_GAPPED` | `false` | Set `true` (or `1`) to declare the instance air-gapped. Skips all outbound network calls (OSV queries, deprecation refresh, threat-feed, healthcheck pings) and logs a warning if any network-dependent setting is configured. Does not stop SBOM policy re-evaluation, which makes no outbound call — see the note below the table. Also see `OSV_MODE=local`. |
| `DISABLE_BACKGROUND_JOBS` | — (no job disabled) | Disables background jobs without fully air-gapping the instance. Set `true` (or `1`, or `all`; any case) to disable **every** background job except the three local housekeeping jobs `cache-eviction`, `oci-staging-janitor` and `npm-manifest-rescan`, or give a comma-separated list of job names to disable only those (e.g. `vuln-scan,deprecation-refresh`). `false`, `0`, blank, or unset disables none. **Any other value stops startup** with an error naming the unrecognized token and listing the known job names, including a typo of a job name and a switch value mixed into a list (`true,vuln-scan`). See [Disabling background jobs](#disabling-background-jobs) below the table for the job names, the housekeeping exemption, and how this differs from `AIR_GAPPED=true`, which disables the same jobs and takes precedence. **`sbom-scan` disables scanning only, not SBOM policy re-evaluation** — see the note below the table. |
| `REQUIRE_MFA` | — | Set `true` (or `1`) to enforce MFA enrollment instance-wide. When set, every authenticated user (tenant and system_admin) must complete TOTP enrollment before accessing any API endpoint. Composes with the per-tenant `require_mfa` setting in org_settings: either signal triggers enforcement. |
| `REQUIRE_SECURE_COOKIES` | — | Set `true` to force the `Secure` flag on the session/MFA/trusted-device cookies unconditionally, regardless of the inbound request's scheme or `BASE_URL`. Without it, `Secure` is set only when the live request is HTTPS, the request carries `X-Forwarded-Proto: https` (read even when `TRUSTED_PROXIES` left the header untrusted — for this decision a forged value only restricts the forger's own cookie), or `BASE_URL` declares an https scheme — a plain-HTTP deployment ships the session cookie without `Secure`, letting a MITM capture the session JWT. A startup warning is logged whenever cookies may be issued without `Secure` on a non-HTTPS-declared deployment. Do not set this on local plain-HTTP dev — the browser will refuse to store a `Secure` cookie over `http://`, and login will silently fail to persist a session. |
| `TRUSTED_DEVICE_TTL_DAYS` | `30` | Days a "remember this device" MFA cookie remains valid before re-prompting for a TOTP code. |
| `Mfa__AcceptLegacyRecoveryCodes` | `false` | Set `true` to keep accepting MFA recovery codes stored in the legacy unsalted SHA-256 format. Codes issued before recovery-code hashes became keyed and salted (releases before v0.2.1) are stored as a bare SHA-256 digest over a ~47-bit code space — brute-forceable offline from a database dump, and usable as a second factor against a known password. A legacy digest cannot be rewritten into the keyed form (the code's plaintext is known only while it is being redeemed, at which point it is consumed), so the fallback is **off by default** and affected users regenerate their recovery codes from Settings → Security instead. New installs have no legacy codes and need no opt-in. Set this only to open a temporary migration window on an instance upgraded from a pre-v0.2.1 release; a warning is logged the first time a legacy code is rejected. Users whose codes stop verifying still hold their TOTP authenticator. |
| `SHUTDOWN_GRACE_PERIOD` | `30` | Seconds the host waits for in-flight requests to drain after SIGTERM before forcefully exiting. Passed to ASP.NET Core's `ShutdownTimeout`. |
| `SHUTDOWN_PRESTOP_DELAY` | `0` | Seconds to sleep after SIGTERM and before draining, so a load balancer can remove this replica from rotation before the server stops accepting new connections. The sleep runs *before* any background service shuts down, so a value that exceeds the container's stop timeout (Docker's default is 10s) means SIGKILL lands before the queues flush and the instance lock is released. Set it only with a matching stop grace period — `docker-compose.yml` reserves 45s; on Kubernetes, pair a 10s delay with a `terminationGracePeriodSeconds` of 45s so the pre-stop sleep and the in-flight drain both fit inside it. |
| `INSTANCE_LOCK_STALE_SECONDS` | `90` | SQLite-only. Staleness window for the shared-database single-writer guard. On startup a file-backed SQLite deployment claims a heartbeat lock. A holder whose heartbeat is already older than this window (a crashed predecessor) is taken over at once; a holder whose heartbeat is still fresh is watched — startup waits up to this window and takes the lock over if the heartbeat stays frozen (an orphaned row), or fails as soon as it advances (a live peer). The heartbeat refreshes every third of this window. The lock is released on graceful shutdown. No effect on Postgres (legitimately multi-writer) or in-memory stores. |
| `REPLICA_HINT` / `INSTANCE_ROLE` | — | Set `REPLICA_HINT=true` (or `INSTANCE_ROLE=replica`) on each multi-replica instance so Dependably logs a startup warning reminding operators that OCI chunked-upload session affinity is required — see "OCI chunked uploads — session affinity required" under [High-availability deployment](#high-availability-deployment). |

#### Disabling background jobs

`DISABLE_BACKGROUND_JOBS=true` stops every scheduled and queued background job that reaches the
network or does tenant work: the OSV vulnerability scans (`vuln-scan`, `vuln-rescan`, `sbom-scan`),
the CISA KEV and FIRST.org EPSS refresh (`threat-feed`), the npm/PyPI/NuGet deprecation refresh
(`deprecation-refresh`), the healthcheck ping (`healthcheck-pinger`), and the rest of the
registry (retention, orphan-blob and OCI blob sweeps, usage rollups, stats refresh, and so on).
An isolated instance that sets it makes no outbound call from a job.

Three local jobs keep running under `DISABLE_BACKGROUND_JOBS=true` and under
`AIR_GAPPED=true`: `cache-eviction`, which applies the `CACHE_MAX_*` caps to the proxy cache,
`oci-staging-janitor`, which reclaims abandoned OCI uploads and proxy staging files, and
`npm-manifest-rescan`, a one-shot pass over stored npm tarballs that flags any with several
top-level manifests so the install-script and licence gates see them. It ticks on its own short
schedule (`NPM_MANIFEST_RESCAN_SCHEDULE`) until every stored tarball has been read, then ends. None makes an outbound call.
Stopping the first two would only leave the cache and the staging volume growing without bound, and
stopping the rescan would leave an already-stored ambiguous tarball unflagged. Name
`npm-manifest-rescan` in the list to stop it; it resumes once the name is removed and the server restarts.

`oci-scan-sweep` keeps running under `AIR_GAPPED=true` too, but `DISABLE_BACKGROUND_JOBS=true`
stops it. It reads and writes the database only, and an air-gapped scanner re-matches images
against the OSV dumps you sideload, so stopping it would freeze each image at the dumps it was first
scanned against. A re-extraction it queues that needs an evicted proxied layer is refused without a
fetch, as every upstream fetch is under air-gap. To stop one of them, name it in the list, for example
`DISABLE_BACKGROUND_JOBS=cache-eviction`; a named entry stops it whatever else is set. On an edge
node the switch therefore stops the size gauge and the healthcheck ping and leaves eviction and
the janitor running.

The job names a list accepts are `blob-size-poller`, `cache-eviction`, `cache-size-alert`,
`deprecation-refresh`, `healthcheck-pinger`, `license-backfill`, `oci-blob-sweep`,
`oci-reference-graph-backfill`, `npm-manifest-rescan`, `oci-scan-sweep`, `oci-staging-janitor`, `orphan-reconciler`, `retention`,
`saml-cert-expiry`, `sbom-scan`, `stats-refresh`, `tenant-count-poller`, `tenant-hard-delete`,
`threat-feed`, `usage-reconcile-weekly`, `usage-rollup-daily`, `usage-rollup-hourly`,
`usage-storage-snapshot`, `vuln-rescan`, and `vuln-scan`. Names are matched in any case. The
startup error for an unrecognized value lists the same names, so the instance itself is the
authority when this list and a release disagree.

How it differs from `AIR_GAPPED=true`:

- `DISABLE_BACKGROUND_JOBS=true` stops background jobs only. Requests still reach the network
  where they normally would: a proxy cache miss still fetches from the configured upstream, and the
  vulnerability scan a publish triggers still queries OSV.dev unless `OSV_MODE=local`.
- `AIR_GAPPED=true` disables every background job apart from the three housekeeping jobs and
  `oci-scan-sweep` above, and
  in addition refuses every request-time
  upstream fetch with a clear error, never writes the proxy cache, and turns off the package-lookup
  metadata fetch. Use it when the instance must make no outbound call at all, and pair it with
  `OSV_MODE=local`.

Neither setting covers deliveries to endpoints you configure: outgoing webhooks, the SIEM
forwarder, Slack notifications, and the alert email outbox are not background jobs and are not
gated by `DISABLE_BACKGROUND_JOBS` or `AIR_GAPPED`. Each is governed by its own configuration (the
`SIEM_*` variables, the instance SMTP and operator Slack settings, and each organization's
webhook and Slack settings), so on an isolated instance leave them unconfigured or point them at internal endpoints.

`GET /api/v1/instance/background-jobs` reports why each job is off in `disabled_reason`:
`AIR_GAPPED=true` (never for `oci-scan-sweep`, which air-gap leaves running), `DISABLE_BACKGROUND_JOBS=true` (the whole-set switch, whichever of `true`, `1`
or `all` was set), `DISABLE_BACKGROUND_JOBS` (the job is named in a list), `DEPLOYMENT_MODE=edge`
(an edge node's forced disable), or `null` when the job runs. It lists every job name above. The system health report (`GET /api/v1/system/health`) lists a disabled job with status
`disabled`.

#### `sbom-scan` disables scanning, not SBOM policy re-evaluation

The nightly SBOM pass has two halves and only one of them reaches the network. **Scanning** queries
OSV to refresh the advisory links on `sbom_components`; **policy re-evaluation** reads stored
components, stored advisory rows and the tenant's own settings, and makes no outbound call.

`AIR_GAPPED=true`, `DISABLE_BACKGROUND_JOBS=sbom-scan`, and edge mode's forced disable all stop the
scanning half. They deliberately do **not** stop re-evaluation, and there is no switch that does.
Re-evaluation is what turns already-stored facts into a verdict — a withdrawn `not_affected`
statement, a CVE joining KEV, an EPSS score crossing a tenant's tolerance. Disabling it does not
reduce egress (there is none to reduce); it silently freezes `policy_status` and
`sbom_policy_findings` at whatever the last evaluation produced, with no next-pass floor to recover
them. An operator would be turning off a security verdict, not a network call, so the switch is not
offered.

The cost on a node with no projects — an edge node, or a fresh instance — is one indexed query that
returns no rows per pass.

### First boot

These variables are consumed once, on the very first startup (when the `orgs` table is empty), to seed the initial admin account. They have no effect on subsequent starts.

| Variable | Default | Description |
|---|---|---|
| `FIRST_BOOT_ADMIN_EMAIL` | `admin@dependably.local` | Email address for the initial admin user created on first boot. |
| `FIRST_BOOT_ADMIN_PASSWORD` | random (logged) | Password for the initial admin user. When unset a random password is generated and printed to the startup log. Set this to skip the log-scrape step in automated deployments. |
| `FIRST_BOOT_SYSTEM_ADMIN_EMAIL` | `system@dependably.local` | Email for the `system_admin` operator account created on first boot (multi-tenant mode). Falls back to `FIRST_BOOT_ADMIN_EMAIL` when unset. |
| `FIRST_BOOT_SYSTEM_ADMIN_PASSWORD` | — | Password for the `system_admin` account. Falls back to `FIRST_BOOT_ADMIN_PASSWORD` when unset. |

### Blob storage

Storage has two tiers: **cache** (proxy artefacts, eviction-friendly) and **registry** (published artefacts, durable, never auto-evicted). Every storage variable below also accepts `_CACHE` / `_REGISTRY` suffixed variants for per-tier overrides; the unsuffixed value applies to both tiers.

| Variable | Default | Description |
|---|---|---|
| `STORAGE_BACKEND` | `local` | Blob storage backend: `local`, `s3`, or `azure` |
| `LOCAL_STORAGE_PATH` | `/data/blobs` | Root directory for local blob storage |
| `S3_BUCKET` | — | S3 bucket name (required when `STORAGE_BACKEND=s3`) |
| `S3_REGION` | — | AWS region (required when `STORAGE_BACKEND=s3`) |
| `S3_ENDPOINT` | — (AWS) | Endpoint URL of an S3-compatible service (Cloudflare R2, MinIO, Backblaze B2, Wasabi). Unset, the client binds to the AWS region in `S3_REGION`; set, the client talks to this URL and `S3_REGION` is still used for SigV4 signing (R2 accepts `auto`). |
| `S3_FORCE_PATH_STYLE` | `false` | Address the bucket as a path (`<endpoint>/<bucket>/<key>`) rather than as a virtual host. Required by R2 and MinIO. Parsed as a boolean (`true` / `false`, case-insensitive); an unparseable value reads as `false`. |
| `AZURE_CONNECTION_STRING` | — | Azure Storage connection string (required when `STORAGE_BACKEND=azure`) |
| `AZURE_CONTAINER` | — | Azure blob container name (required when `STORAGE_BACKEND=azure`) |
| `STORAGE_PRESIGNED_READS` | `false` (off) | When on, a full artefact `GET` in an ecosystem named in `STORAGE_PRESIGNED_READ_ECOSYSTEMS` that hits the local store is answered with a `307` (a `302` for apk) to a short-lived presigned URL, so the artefact bytes never transit the application tier. The redirect is issued **after** the same authorization, tenancy, claim, and block-gate checks the streaming path runs, and only for immutable artefacts — metadata, `HEAD`, ranged reads, and cache misses always stream. With the default `store` signer this applies only to object-store backends that can sign (`s3`, and `azure` when the container client holds an account key); the `local` backend and any store that cannot sign stream as before. `STORAGE_PRESIGNED_READ_SIGNER=cloudfront` signs through a CloudFront distribution instead. Off by default: the URL is a replayable bearer credential for that one object until it expires, and a redirected read is not observable by this instance beyond the moment it is granted. See [Presigned reads](#presigned-reads). |
| `STORAGE_PRESIGNED_READ_ECOSYSTEMS` | `oci` | Comma-separated list of the ecosystems whose artefact downloads may redirect when `STORAGE_PRESIGNED_READS` is on: any of `apk`, `cargo`, `go`, `hex`, `maven`, `npm`, `nuget`, `oci`, `pypi`, `rpm`, `terraform`. Case and surrounding spaces are ignored; an unknown name fails startup rather than silently leaving an ecosystem streaming. The default keeps an upgrade from redirecting anything that did not redirect before. Remove an ecosystem from the list if one of its clients turns out to mishandle a redirect. |
| `STORAGE_PRESIGNED_READ_TTL_SECONDS` | `60` | Lifetime of a minted presigned read URL. Clamped to `5`–`900`; an unparseable value falls back to the default. Keep it just long enough for a client to follow the redirect — it bounds the window in which a leaked URL is useful, and how long a URL minted before a block or new advisory keeps working (see [Presigned reads](#presigned-reads)). |
| `STORAGE_PRESIGNED_READ_SIGNER` | `store` | Which signer mints presigned read URLs: `store` (the object store's own signer — S3 SigV4 or an Azure SAS) or `cloudfront` (CloudFront signed URLs; see [Signing with CloudFront](#signing-with-cloudfront)). `cloudfront` requires `STORAGE_BACKEND=s3` with no `_CACHE` / `_REGISTRY` storage overrides; any other layout, or any other signer value, fails startup. |
| `CLOUDFRONT_URL_BASE` | — | Required with the `cloudfront` signer. The distribution's base URL, e.g. `https://d111111abcdef8.cloudfront.net` — absolute, `https`, no query string. |
| `CLOUDFRONT_KEY_PAIR_ID` | — | Required with the `cloudfront` signer. The ID of the CloudFront public key (in a trusted key group on the distribution) whose private half is `CLOUDFRONT_PRIVATE_KEY`. |
| `CLOUDFRONT_PRIVATE_KEY` | — | Required with the `cloudfront` signer. **Secret.** The PEM-encoded RSA private key (PKCS#1 or PKCS#8) the URLs are signed with; a single-line value with literal `\n` escapes is accepted. Parsed and checked at startup — a missing, malformed, or public-only key fails startup — and never written to a log or error message. Supply it from a secret store, not a checked-in file. |
| `CLOUDFRONT_CACHED_PATH_PREFIX` | — (distribution root) | Path prefix for **public proxied** objects, which the distribution may cache at the edge: an object at key `k` is signed as `{CLOUDFRONT_URL_BASE}/{prefix}/k`. A proxied object is public only when every upstream its org has configured for that ecosystem is credential-free; see [Signing with CloudFront](#signing-with-cloudfront). |
| `CLOUDFRONT_UNCACHED_PATH_PREFIX` | — (unset) | Path prefix for **private** objects (uploaded ones, and proxied ones from an org with any credentialed upstream for the ecosystem), which the distribution must map to a behaviour with caching disabled. **While unset, private objects are never signed through CloudFront**: they use the object store's own signer, or stream when the store cannot sign. Setting it is the deliberate act that routes customer-owned bytes through the CDN — check it against any data-residency commitment first. |
| `PROXY_STAGING_PATH` | OS temp dir | Hash-and-stage directory for the proxy-fetch MISS path. Container deployments expecting large artefacts should set this to a disk-backed volume (e.g. `/data/staging`) — `/tmp` is often tmpfs (RAM-backed), which defeats the memory-bounding goal. |
| `PROXY_SOURCE_PINNING` (`Proxy__SourcePinning`) | `false` (off) | Dependency-confusion guard for non-OCI proxying. When on, the **first** upstream host to successfully serve a proxied `(org, ecosystem, package-name)` binds that name to that host; a later proxy fetch resolving the same name from a **different** upstream host is refused (before any version row is written). Off by default so it never surprises an existing multi-mirror deployment or blocks proxying after an operator legitimately re-points an upstream. **Set this to `true` on any deployment that mixes a private/internal registry with a public one** (the confusion window a public squatter would exploit); OCI already gets equivalent protection from per-upstream repository-prefix routing. Note the two fail-open skips: when pinning is off, or when an upstream row has no parseable URL, the pin check is bypassed. |
| `STAGING_DISK_WARN_THRESHOLD_PERCENT` | `10` | Serilog `Warning` is emitted when available space on the staging volume falls below this percentage of total volume size. Set `0` to disable the warning. |
| `STAGING_DISK_FLOOR_BYTES` | `536870912` (512 MiB) | Hard floor: proxy fetches are rejected with 507 Insufficient Storage when available staging disk space falls below this value. When `Content-Length` is present the effective floor is `max(STAGING_DISK_FLOOR_BYTES, 2 × Content-Length)`. An explicit `0` is a deliberate opt-out that disables the guardrail entirely — both the absolute floor and the dynamic `2 × Content-Length` floor are skipped, and a startup `Warning` is logged (not recommended). A negative or unparseable value falls back to the default rather than disabling. |
| `STAGING_DISK_POLL_INTERVAL_SECONDS` | `60` | How often the background staging-disk monitor samples free/used space on the staging volume and evaluates `STAGING_DISK_WARN_THRESHOLD_PERCENT`. Independent of the per-request `STAGING_DISK_FLOOR_BYTES` check, which is evaluated live on each proxy fetch. |
| `DOTNET_GCHeapHardLimit` | — | Hex byte count; caps the .NET GC heap to protect the host from OOM-kill on memory-constrained hosts (Raspberry Pi, small ARM64 containers). Set to ~75 % of the container `mem_limit`; for a 1 GiB host use `0x30000000` (768 MiB), for 2 GiB use `0x60000000` (1.5 GiB), for 4 GiB use `0xC0000000` (3 GiB). See the `docker-compose.yml` environment block for a ready-to-uncomment example. This is a runtime hint — no code reads it; it is consumed by the .NET runtime before the process starts. |
| `CACHE_EVICT_SCHEDULE` | `0 * * * *` | Cron schedule (standard 5-field) for the cache eviction pass. Defaults to hourly. The pass evicts nothing unless at least one of the three cap variables below is set. |
| `CACHE_MAX_AGE_DAYS` | — (no limit) | Evict proxy-cache artefacts not accessed within this many days. Opt-in: with this and the two caps below all unset, the eviction pass evicts nothing. A proxied version's only catalogue row lives on the cache plane, so a cap here expires packages that per-org `keep_versions` retention — the intended control, and unlimited by default — would have retained. |
| `CACHE_MAX_SIZE_BYTES` | — (no limit) | Evict oldest-accessed proxy-cache artefacts until total cache size is at or below this byte count. |
| `CACHE_MAX_ARTIFACTS` | — (no limit) | Evict oldest-accessed proxy-cache artefacts until the row count is at or below this value. |
| `BLOB_STORE_SIZE_POLL_INTERVAL_SECONDS` | `300` | How often the blob-store size metric is refreshed. Set `0` to disable the background poller. |

### Uploads

| Variable | Default | Description |
|---|---|---|
| `MAX_UPLOAD_BYTES` | unlimited | Instance-wide upload size limit (bytes) |
| `MAX_UPLOAD_BYTES_PYPI` | — | PyPI-specific upload size limit (bytes) |
| `MAX_UPLOAD_BYTES_NPM` | — | npm-specific upload size limit (bytes) |
| `MAX_UPLOAD_BYTES_NUGET` | — | NuGet-specific upload size limit (bytes) |

### Tenant limits

Instance-wide defaults for per-tenant caps.

| Variable | Default | Description |
|---|---|---|
| `DEFAULT_STORAGE_QUOTA_BYTES` | — (unlimited) | Default aggregate hosted-storage quota (bytes) applied to every tenant that has no explicit per-tenant override. Seeded into `instance_settings` at first boot, and only when set — upgrading an existing install does not suddenly impose a ceiling. Editable afterward from the system_admin Settings page. |
| `USAGE_CAP_INFO_URL` | — (unset) | Absolute `http`/`https` URL that a tenant refused for reaching a [usage cap](#usage-caps) is pointed to. When set, it becomes the `type` of the `402` problem response and a `Link: <…>; rel="help"` header, and the `detail.infoUrl` of the OCI `DENIED` error. Unset, or any value that is not an absolute web URL, leaves `type` as `about:blank` and adds no link. |
| `DEFAULT_USAGE_CAPS` | — (unset) | `DEPLOYMENT_MODE=multi` or `header` only; ignored in other modes. Default [usage caps](#usage-caps) for every tenant, as comma-separated `meter=quantity` pairs over `egress_bytes`, `egress_metadata_bytes`, `storage_bytes` and `artifact_count` (for example `egress_bytes=500000000000,artifact_count=10000`). A tenant inherits the default on each meter where it has no explicit cap. Unset or empty means no defaults. An unknown meter, a repeated meter, or a quantity that is not a positive whole number stops startup with an error naming the bad pair. Ignored in single and edge mode. Read at startup, so a change takes a restart. |
| `MAX_ACTIVE_TOKENS_PER_TENANT` | `1000` | Maximum number of active (non-revoked) tokens a single tenant may hold at once. Seeded into `instance_settings` at first boot; editable afterward from the system_admin Settings page. |
| `MAX_CONCURRENT_OCI_UPLOADS_PER_TENANT` | `32` | Maximum number of concurrent OCI chunked-upload sessions a single tenant may have open. Bounds staging-volume exposure from abandoned `docker push` sessions. Seeded into `instance_settings` at first boot; editable afterward from the system_admin Settings page. |
| `OCI_UPLOAD_TTL_MINUTES` | `60` | Age (minutes) after which an OCI upload session's `created_at` makes it eligible for cleanup by the staging janitor. Read directly from configuration on every janitor pass — not an `instance_settings` value, so it can be changed by restarting with a new value. |

### Upstream proxies

| Variable | Default | Description |
|---|---|---|
| `PyPI__Upstream` | `https://pypi.org` | Upstream PyPI registry for proxy cache, seeded for new orgs. Per-org registries are managed from Settings → Proxy; this value seeds the initial row. |
| `Npm__Upstream` | `https://registry.npmjs.org` | Upstream npm registry for proxy cache, seeded for new orgs. Per-org registries are managed from Settings → Proxy; this value seeds the initial row. |
| `Npm__AcceptSha1Shasum` | `false` | Set `true` to let a hex SHA-1 `dist.shasum` count as the integrity check that admits an npm tarball to the proxy cache. npm publishes a `sha512` SRI in `dist.integrity` for anything published this decade; only older packuments carry `dist.shasum` alone. SHA-1 is chosen-prefix-collision-broken, so **off by default** a shasum-only packument is treated as **unverified** rather than verified: the tarball still serves — exactly like an upstream that publishes no digest at all — but the registry does not record a broken digest as an integrity guarantee. Cache placement is unaffected either way (the blob is stored under its own SHA-256, so a SHA-1 collision cannot displace an existing entry). Packages carrying a `sha512` SRI are unaffected by this setting, and every other algorithm (SHA-256, SHA-512) still decides admission normally. A warning is logged once per process the first time a shasum-only packument is admitted. |
| `NuGet__Upstream` | `https://api.nuget.org/v3` | Upstream NuGet registry for proxy cache, seeded for new orgs. Per-org registries are managed from Settings → Proxy; this value seeds the initial row. |
| `Maven__Upstream` | `https://repo1.maven.org/maven2` | Upstream Maven registry (Maven Central) for proxy cache, seeded for new orgs. Per-org registries are managed from Settings → Proxy; this value seeds the initial row. |
| `Maven__NegativeCacheTtl` | `01:00:00` | TTL (`TimeSpan` format) for negative (not-found) cache entries in the Maven proxy |
| `Maven__VerifyWithUpstreamSha256` | `true` | Verify Maven artifacts against the upstream-published `.sha256` sidecar |
| `Go__Upstream` | `https://proxy.golang.org` | Upstream Go module proxy (GOPROXY) seeded for new orgs. Override to point at a corporate mirror or GOPROXY-compatible proxy (e.g. `https://goproxy.cn`). Per-org registries are managed from the web UI; this value seeds the initial row. |
| `Go__SumDb` | `sum.golang.org` | The single Go checksum database (sumdb) proxied at `/go/sumdb/{name}/…` per the GOPROXY spec. A request naming any other sumdb returns 404 so the go client falls back to verifying directly; only this configured host is fetched (never a client-chosen host). Accepts a bare host or a full URL. To consume private modules whose checksums are not in the public sumdb, clients still set `GOPRIVATE` (or `GONOSUMDB`/`GONOSUMCHECK`) for those module prefixes so the go toolchain skips checksum-database verification for them. |
| `Cargo__Upstream` | `https://index.crates.io` | Upstream Cargo sparse registry index seeded for new orgs. Override to point at a mirror (the value must be a sparse index base URL, not the crates.io git index). Per-org registries are managed from the web UI; this value seeds the initial row. |
| `Rpm__Upstream` | — (no default URL) | Upstream RPM repo base URL. Proxy passthrough is enabled by default per-org (`ProxyPassthroughEnabled`), like every ecosystem — RPM is not disabled by default. It just has **no built-in default upstream** (RPM repos are distro/release-specific), so set this to give RPM a fetch target. |
| `Rpm__UpstreamMode` | `passthrough` | `passthrough` forwards upstream repodata verbatim and refuses hosted publish (a local package would shadow upstream); `merged` serves a combined `repomd.xml`/`primary.xml.gz` (local ∪ upstream, local shadows on NEVRA collision) and allows hosted publish alongside proxying. **Group (comps) and module (modulemd) metadata limitation**: Dependably does not generate comps or modulemd documents for locally published RPMs — group definitions and module streams are authored independently of packages. In merged mode, upstream group/module entries with content-addressed (hash-prefixed) hrefs are forwarded verbatim; plain-named entries (e.g. `comps.xml.gz` from classic createrepo) are dropped from the merged repomd so no unreachable href is advertised. In local/hosted-only mode, `comps.xml.gz`, `modules.yaml`, and similar requests return 404. `dnf install` works for all published RPMs; `dnf group install` and modular stream installs work only for packages that have definitions in the upstream repo. |
| `Rpm__VerifyRepomdSignature` | derived | Instance-level override for RPM `repomd.xml` signature verification. When unset, verification is enabled iff the org has at least one RPM trust anchor in `signature_trust_anchor`. Setting `true` with no per-org anchor configured fails every resolution closed. Trust anchors are per-org and managed via Settings → Trust Anchors (or `POST /api/v1/trust-anchors`), not via an env key. |
| `Rpm__PrimaryMapCacheSizeLimitBytes` | `314572800` (300 MiB) | Size bound, in bytes, for the dedicated in-memory cache of parsed `primary.xml.gz` package maps. Kept separate from the shared metadata cache because a Fedora/EPEL-scale primary map (tens to 100+ MB) would otherwise evict the rest of that cache, or silently fail to insert if it exceeds the shared budget. Size up for a deployment mirroring several large distro repos at once. |
| `Oci__ManifestTagTtl` / `Oci__TokenCacheDuration` / `Oci__UpstreamHttpTimeout` | 1h / 55m / 30m | Instance-level OCI proxy tunings. **Upstream OCI registries are no longer configured here** — they are per-org and managed in Settings → Proxy → Upstream registries (host + repository-prefix routing + auth type), like every other ecosystem. Every org is seeded with Docker Hub and `mcr.microsoft.com` defaults. `ManifestTagTtl` bounds how long a cached tag → digest mapping is served before upstream is *asked* again (moving tags rebuild on the order of days/weeks, so hourly is ample and cuts Docker Hub 429 exposure ~12× vs the old 5m; lower it for faster tag pickup). A 1h TTL does **not** delay acceptance by an hour — it only spaces out the asking; whether a newly observed digest is *promoted* is governed independently by the org's `min_release_age_hours` (Settings → Proxy), measured from the digest's first local observation. The two compose; they do not stack. |
| `Oci__ManifestTagStaleGrace` | `1.00:00:00` (24h) | How long past its TTL a tag's last accepted digest may still be served while the upstream is unavailable (429/5xx/timeout/transport failure). Within the window the pull succeeds with `X-Cache: STALE` and the serve is audited; past it the pull fails 502. Measured from the moment the entry became stale (`last_revalidated + ManifestTagTtl`) and never extended by further failed attempts, so an outage cannot become serve-stale-forever. A genuine upstream 404 is a miss, never a stale serve. |
| `Oci__MaxBlobProxyBytes` | `10737418240` (10 GiB) | Largest single blob this registry will proxy from an OCI upstream. The OCI plane needs its own bound because its unit of transfer is an image layer: a CUDA/ML base image routinely ships one layer several GB wide, where a metadata document or an npm tarball does not — so this is sized here rather than by raising the shared upstream-fetch constant, which would widen every other ecosystem's bound at the same time. **This is a disk bound, not a memory one:** blobs stream straight into the cache-tier blob store and are never buffered whole, so raising it commits cache-tier storage (`LOCAL_STORAGE_PATH_CACHE` and the eviction settings governing it), not process memory. Size the cache tier before raising it. A blob over the cap is refused with **502 `UNAVAILABLE`**, never 404 — a refusal is not an absence, and reporting it as one sends operators looking for a corrupt cache. Minimum accepted value is 1 MiB; the instance refuses to start below it. On an S3 cache tier a proxied blob is uploaded in 8 MiB parts and S3 allows at most 10,000 parts per object, so S3 cannot store a blob over about 78 GiB, whatever this cap is set to. |
| `Sbom__MaxUploadBytes` | `52428800` (50 MiB) | Instance-level ceiling, in bytes, on one uploaded SBOM/VEX/SARIF document. Checked before any byte is written to the blob store, so an oversized document is refused with `413` rather than staged and discarded. Instance-level on purpose: these are analysis documents about a team's own build, not registry artefacts, so they do not walk the per-org ecosystem/global upload-limit ladder. |
| `Apk__Upstream` | `https://dl-cdn.alpinelinux.org/alpine` | Upstream Alpine apk mirror seeded for new orgs. The route is 1:1 with dl-cdn's `{release}/{repo}/{arch}/{file}` layout, so a sed rewrite of `/etc/apk/repositories` is the only client-side change. Per-org registries are managed from Settings → Proxy; this value seeds the initial row. apk is proxy-only (no hosted push, like Go). |
| `Terraform__Upstream` | `https://registry.terraform.io` | Upstream Terraform provider registry seeded for new orgs. Its **host** is also what admits a provider to the mirror: a provider is addressed by its own source address (`{hostname}/{namespace}/{type}`), and only providers whose hostname matches a configured upstream are served — the request path never becomes the fetch host. Note this registry serves metadata only; archives come from whatever host it names in `download_url` (`releases.hashicorp.com` for HashiCorp's own providers), discovered per version rather than configured. Terraform is proxy-only (no hosted push, like Go and apk), and the client must reach the mirror over **https** — terraform rejects an `http:` mirror while parsing its CLI config. |
| `Hex__Upstream` | `https://repo.hex.pm` | Upstream Hex repository (the read plane, not the `hex.pm/api` API) seeded for new orgs. Every Hex registry resource is RSA-signed, so an upstream is consulted only when its signing public key is known: the seeded hex.pm row uses the well-known hex.pm key, and any other upstream needs its PEM public key stored on the row (`public_key_pem`, set from Settings → Proxy → Upstream registries). Verified upstream resources are rebuilt and re-signed under the org's own key, which needs `DEPENDABLY_MASTER_KEY` to be set — without it the Hex read plane answers 503. Publishing needs a token with `publish:hex` and points Mix at `HEX_API_URL=<base>/hex/api`; retiring needs `yank:hex`. |
| `Apk__IndexTtl` | `00:01:00` (60s) | TTL (`TimeSpan` format) for the memory-cached passthrough of `APKINDEX.tar.gz` and other index-adjacent files (`.SIGN.RSA.*`, etc). `.apk` package blobs stay TOFU-only (see `Apk__NegativeCacheTtl` note); `APKINDEX.tar.gz` itself is signature-verified server-side — see `Apk__VerifyIndexSignature`. |
| `Apk__VerifyIndexSignature` | derived | Instance-level override for `APKINDEX.tar.gz` embedded RSA signature verification. When unset, verification is enabled iff the org has at least one apk `rsa` trust anchor in `signature_trust_anchor`. Setting `true` with no per-org anchor configured fails every resolution closed. `APKINDEX.tar.gz` is two concatenated gzip members — the first decompresses to a tiny tar of `.SIGN.RSA[256\|512].<keyname>` entries (raw PKCS#1v1.5 signatures over the raw compressed bytes of the second member); a failed check refuses to cache or serve the index (502). `.apk` package fetches remain TOFU regardless of this setting — only the index is verified. SHA-1 (`.SIGN.RSA.<keyname>`) signatures verify only under `Apk__AcceptSha1IndexSignatures`. Trust anchors are per-org and managed via Settings → Trust Anchors (or `POST /api/v1/trust-anchors`), not via an env key; anchor keys must clear the minimum-strength floor (RSA ≥ 2048 bits, elliptic curves ≥ 255-bit field) at import. |
| `Apk__AcceptSha1IndexSignatures` | `false` | Set `true` to let a SHA-1 `.SIGN.RSA.<keyname>` entry satisfy `APKINDEX.tar.gz` signature verification. The digest algorithm is named by the `.SIGN.*` entry inside the **upstream-supplied index**, so leaving SHA-1 acceptable lets the artefact under verification choose the broken arm — the reason it is **off by default**. With it off, only `.SIGN.RSA256.*` / `.SIGN.RSA512.*` entries can verify; an index that carries nothing else fails the check (reason `weak_signature_algorithm`, `dependably.apk.index_signature_failures`), and a failed check refuses to cache or serve the index. **Alpine's own mirrors still sign with SHA-1**, so an org that has pinned an apk trust anchor (or set `Apk__VerifyIndexSignature=true`) needs this opt-in to verify a stock Alpine index. Orgs with no apk trust anchor are unaffected — verification does not run at all. A warning is logged once per process the first time a SHA-1 index signature is accepted, and once the first time one is refused. |
| `Apk__NegativeCacheTtl` | `00:05:00` (5m) | TTL (`TimeSpan` format) for cached upstream 404s on `.apk` package fetches, so repeated misses for a missing package/arch combination don't repeat the upstream round-trip on every request. |

### Egress proxies

`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` are **deliberately not honoured.** Every outbound HTTP
handler this codebase constructs sets `UseProxy = false`, so an ambient proxy variable in the
container or host environment has no effect on upstream registry fetches, webhook and Slack
delivery, SIEM forwarding, OSV and threat-feed lookups, or healthcheck pings.

This is a security posture, not an oversight. Those clients carry an SSRF `ConnectCallback` that
resolves the target host, refuses the connection if any resolved address is in a blocked range, and
then dials one of those already-vetted addresses — closing the DNS-rebinding window a URL-level
check alone leaves open. **The callback vets the address the handler is about to dial, and under a
proxy that address is the proxy's.** The guard would pass, and the proxy would then resolve and
fetch the real target on the app's behalf — returning "allowed" about a host that is not the one
being reached. For most of these clients the connect gate is the *only* request-time check, since
write-time URL validation is IP-literal-only and a hostname resolving to a private address passes
it.

.NET makes this reachable by environment alone: `SocketsHttpHandler.UseProxy` defaults to `true`
and a null `Proxy` falls back to `HttpClient.DefaultProxy`, which on Unix is built from
`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`. No code or configuration file has to name a proxy for the
whole gate to stop applying — which is why the pairing is enforced by
`OutboundHttpHandlerComplianceTests` rather than left to review.

`NO_PROXY` is therefore not consulted either; there is nothing to exclude from.

**If you need an egress proxy**, the supported route is to add it deliberately rather than
ambiently: validate `request.RequestUri` on every hop in a `DelegatingHandler` (DNS-resolve plus the
same `SsrfGuard` predicate the connect callback uses), pin the proxy authority to an operator
allowlist, and take the gate's `// egress-ok: <reason>` marker on the handlers involved. Setting the
environment variable alone will not work, and is not made to work on purpose.

### Observability

| Variable | Default | Description |
|---|---|---|
| `LOG_FORMAT` | `json` | Console log output format. `json` (default) emits ECS (Elastic Common Schema) structured JSON to stdout via `EcsTextFormatter` — one object per line, `log.level` always present, suitable for Elastic Stack, AWS CloudWatch, Datadog, and Loki ingestion; `text` emits human-readable Serilog console output for interactive tailing. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | OTLP collector endpoint for logs, traces, and metrics push (e.g. `http://otel-collector:4317`). Logs ship via the Serilog OTLP sink (in addition to the always-on stdout JSON sink); traces and metrics ship via the OpenTelemetry SDK. When unset, logs go to stdout only and only the Prometheus scrape endpoint is active — no OTLP is exported. |
| `OTEL_SERVICE_NAME` | `dependably` | OTel `service.name` resource attribute. Override when running multiple Dependably instances in the same trace backend. |
| `OTEL_TRACES_SAMPLER_ARG` | `0.1` | Head-sampling ratio passed to `TraceIdRatioBasedSampler` (0.0–1.0). `1.0` records every trace; `0.0` disables tracing. |
| `TENANT_COUNT_POLL_INTERVAL_SECONDS` | `60` | How often the tenant-count metric is refreshed. Set `0` to disable the background poller. |
| `ADVISORY_INVENTORY_POLL_INTERVAL_SECONDS` | `300` | How often the advisory-inventory metric (`dependably.advisories.tracked`, grouped by ecosystem/severity) is refreshed. Set `0` to disable the background poller. |

**Local collector quickstart.** The base `docker-compose.yml` ships no telemetry plumbing. To bring up a local OpenTelemetry Collector and route the app's logs/traces/metrics to it, add the opt-in overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.observability.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.observability.yml logs -f otel-collector
```

The overlay sets `OTEL_EXPORTER_OTLP_ENDPOINT` for you and runs a collector whose `debug` exporter prints every received signal to its own stdout. Swap that exporter (in `otel-collector-config.yaml`) for a real backend to retain or query the telemetry.

The collector image resolves through `${DEP_IMAGE_REGISTRY}` like everything else, defaulting to
`dependably.northwardlabs.ca`. Without mirror credentials, name the public registry explicitly:

```bash
DEP_IMAGE_REGISTRY=docker.io docker compose -f docker-compose.yml -f docker-compose.observability.yml up -d --build
```

Emptying the variable does **not** fall back the way it does in `.gitlab-ci.yml` — compose's
`${VAR:-default}` treats an empty value as absent and re-selects the mirror. The pinned digest is
the same on either host, since a pull-through proxy serves the upstream manifest unchanged.

### Vulnerability scanning and stats

| Variable | Default | Description |
|---|---|---|
| `OSV_BASE_URL` | `https://api.osv.dev/v1` | OSV API base URL |
| `OSV_MODE` | — (online) | Set `local` to query a sideloaded offline OSV database instead of the live API. Requires `OSV_LOCAL_PATH`. Recommended when `AIR_GAPPED=true`. |
| `OSV_LOCAL_PATH` | — | Directory containing the sideloaded OSV database files. Required when `OSV_MODE=local`. |
| `OSV_LOCAL_REFRESH_MINUTES` | `60` | How often (minutes) the local OSV database is re-read from `OSV_LOCAL_PATH`. |
| `VULN_SCAN_SCHEDULE` | `0 4 * * *` | Cron for the vulnerability scan + rescan passes |
| `VULN_SCAN_JITTER_SECONDS` | `3600` | Random offset (0..N seconds) added to each scheduled scan to avoid a thundering herd against OSV. Set `0` to disable. |
| `VULN_RESCAN_AGE_HOURS` | `24` | Re-query OSV for previously-scanned versions older than this |
| `VULN_SCAN_BATCH_DELAY_MS` | `500` | Delay between OSV `/querybatch` calls |
| `THREAT_FEED_SCHEDULE` | `0 5 * * *` | Cron for the threat-feed refresh pass (CISA KEV membership + FIRST.org EPSS scores onto `vulnerabilities.is_kev` / `epss_score`, joined via CVE aliases; also keeps local copies of the whole KEV catalogue and EPSS file in `kev_catalog` / `epss_scores` for the package lookup) |
| `THREAT_FEED_JITTER_SECONDS` | `3600` | Random offset (0..N seconds) added to each scheduled threat-feed pass. Set `0` to disable. |
| `THREAT_FEED_FETCH_TIMEOUT_SECONDS` | `300` | Overall time one threat-feed fetch (the KEV catalogue, one EPSS batch, or the EPSS bulk file) may take, headers and body together. A mirror that sends headers and then trickles the body is cut off at this deadline and the fetch counts as failed. Non-numeric or non-positive values fall back to the default. |
| `KEV_FEED_URL` | CISA catalog URL | Override the KEV catalog JSON endpoint (mirrors, tests) |
| `EPSS_API_URL` | `https://api.first.org/data/v1/epss` | Override the EPSS API endpoint (mirrors, tests) |
| `EPSS_BULK_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Override the FIRST.org daily EPSS file (gzipped CSV; mirrors, tests). A redirect is followed only within the same host. |
| `STATS_REFRESH_INTERVAL_SECONDS` | `60` | How often `StatsRefreshService` recomputes the per-org dashboard snapshot (`org_stats_snapshot`). The `/api/v1/stats` endpoint reads this snapshot instead of running live aggregate queries on every page load. Raise it on large multi-tenant instances where the aggregate pass is expensive. |
| `NPM_MANIFEST_RESCAN_SCHEDULE` | `*/5 * * * *` | Cron schedule (five-field, UTC) on which `npm-manifest-rescan` reads the next bounded batch of stored npm tarballs (at most 2,000 blobs per tick) and flags any with several top-level manifests or an unreadable archive. It also runs once at startup, and it ends for good once the pass over every cached and uploaded tarball has finished, so a large cache is covered in hours rather than months. Raise the interval to spread the blob reads out; an unparseable value stops startup. Name `npm-manifest-rescan` in `DISABLE_BACKGROUND_JOBS` to stop the pass. |

### OCI image scanning

OSV has no advisories for a container image as a whole, so Dependably's own scan never covers OCI. An out-of-process image scanner covers it instead: it reads each image's layers, finds the packages inside, and matches those. With scanning off (the default), OCI images keep the `no_feed` status.

| Variable | Default | Description |
|---|---|---|
| `OCI_SCAN_ENABLED` | `false` | Turns on image scanning: pushed and pulled images are queued per org, the scan API under `/api/v1/oci-scan/` answers, and OCI versions take their status from the org's scan results. Off means the API answers 404 and nothing is queued. |
| `OCI_SCAN_HEARTBEAT_WINDOW` | `00:10:00` | How recently an org's scanner must have called the scan API for that org's unscanned images to read `unscanned` instead of `no_feed`. A scanner that stops calling drops its org back to `no_feed`; images it already scanned keep their status. |
| `OCI_SCAN_LEASE` | `00:15:00` | How long a claim holds a job. A scanner extends it with heartbeats; when it lapses, another claim may take the job, and the first scanner's result is refused with 409. Heartbeat, result and fail require the claim's `attempt` back as `?attempt=` (a call without it, or with a value below 1, is refused with 422); a superseded attempt is refused with 409 even while the new holder's lease is live. |
| `OCI_SCAN_MAX_ATTEMPTS` | `5` | Claims a job may use before a failure, or a lease that lapses, parks it as `failed`. A parked image stays `unscanned` until `oci-scan-sweep` queues a fresh job for it, one `OCI_SCAN_RESCAN_AGE_HOURS` window after it was parked. |
| `OCI_SCAN_SWEEP_SCHEDULE` | `17 * * * *` | Cron for `oci-scan-sweep`, which queues catalogued images that have no job yet, and re-matches or re-extracts scanned images whose last match is older than `OCI_SCAN_RESCAN_AGE_HOURS`. It runs only for orgs whose scanner has called the scan API. It reads and writes the database only, so it runs under `AIR_GAPPED=true`, where an air-gapped scanner re-matches against the OSV dumps you sideload. Edge mode, `DISABLE_BACKGROUND_JOBS=true`, and a `DISABLE_BACKGROUND_JOBS` list naming it all stop it; pushes and pulls still queue images then. |
| `OCI_SCAN_RESCAN_AGE_HOURS` | `24` | How old, in whole hours, an image's last OSV match may get before `oci-scan-sweep` queues a `rematch` job for it. The scanner re-matches the stored components against OSV without reading a layer, so an advisory published after the scan reaches the image, and one withdrawn leaves it. A result from a scanner that does not record content gaps, or one from an older extractor than the running scanner's, is re-extracted instead. Only orgs whose scanner claims with `?kinds=scan,rematch` get either; an older scanner never opts in, and its images keep their first result. A failed rematch keeps the previous result and is retried, and a parked one is queued again one age window later. The match age is reported as `matchedAt` on OCI versions and lookups, and the instance-wide oldest as the `dependably.oci.scan.oldest_match_age` gauge. Must be an integer of at least 1; any other value stops startup. |
| `OCI_SCAN_ADVISORY_FETCH_MAX` | `200` | How many advisory ids the instance does not hold yet one scan result may have fetched from the OSV source. Ids beyond it are recorded as a coverage gap and fetched on a later match, so one request cannot spend the instance's OSV rate budget, which every org's vulnerability scan and lookups share. `0` fetches none: only advisories already stored are linked. Must be an integer of at least 0; any other value stops startup. |
| `OCI_SCAN_RATE_LIMIT_PERMITS` | `240` | Scan API requests per minute per scanner credential, on top of the management API default. |

The scanner authenticates with a tenant API token carrying the `scan:oci` capability: a service token minted with the **OCI image scanner** preset, or an admin's user token. Only admins and owners can mint one. A scanner speaks for one org:
- It claims that org's queued images, and reads only the manifests and blobs of the image it has leased. These reads are not downloads: they record no activity and no egress.
- Its results become that org's view of each image. For a proxied image cached once for every tenant, each tenant that pulled it scans it separately, and one tenant's result never changes another's.

A result with coverage gaps and no advisories reads `partial`, never clean. A gap is anything the scanner could not inventory or match, such as an rpm-based image whose distro has no OSV ecosystem. For a pushed image, the result's advisories are also linked to the version, so the existing vulnerability alerts, KEV alerts and webhooks fire as they do for any other package. Advisory records are shared by every org, so the records a scanner posts are never stored. An advisory the instance already holds is linked as stored. Any other advisory is fetched by id from the instance's own OSV source (OSV.dev, or the dumps under `OSV_MODE=local`) and stored from that record, at most `OCI_SCAN_ADVISORY_FETCH_MAX` per result and within a third of the lease (two minutes at most, and at least 35 seconds while the lease leaves room, so a hanging OSV is reported by its own 30-second timeout). An id the source does not know, one it could not answer for, and one past the cap or the time budget is not stored or linked. It is recorded as a coverage gap on the platforms that named it, so the image never reads `clean` for it. `oci-scan-sweep` queues the image again one `OCI_SCAN_RESCAN_AGE_HOURS` window after its last match, as a `rematch` when the org's scanner claims rematch jobs and as a `scan` when it does not, so the source is asked again either way. Records fetched before another fetch fails are kept, and an id the source reported unknown is not asked about again for six hours. If the source answers none of the ids, including when the time budget runs out before it answers any, the result is refused with 503 and its job goes back to the queue after a backoff that doubles up to 15 minutes. These deferrals do not count against `OCI_SCAN_MAX_ATTEMPTS`, so an OSV outage never parks a job. Once a job's first deferral is `OCI_SCAN_RESCAN_AGE_HOURS` old, its result is stored with the gap instead; time a job spent queued before its first claim does not count. A score above the org's tolerance reads `vulnerable`. The package lookup answers an image with the pull gate's own verdict. Under `oci_scan_enforcement=block` it answers `blocked` for an image the pull refuses on its scan, its advisories or a manual block: `unscanned` for an image with no result or a partial result (`no_scan_result`, `scan_incomplete`) unless an operator approved it past that arm, the refusing arm (`vuln_score`, `kev`, `malicious`, ...) for a finding over a tolerance, and `manual` for an administrator's block. A licence the pull refuses reads `warn` in the lookup, not `blocked`. Under `off` and `warn` a pull is never refused for its scan, so the lookup answers `warn` for the same images.

#### Running the scanner

The scanner is the `dependably/oci-scanner` image. It is not published to a public registry: the compose file pulls it from `${DEP_IMAGE_REGISTRY}`, by default the Dependably project's private registry, which needs credentials for that registry (`docker login`). Its source, with its full settings, is in the separate container-scanner repository, which is not public either. Without access to one of them there is no scanner image to run, and OCI image scanning stays off. Dependably needs no scanner to work. With `OCI_SCAN_ENABLED` unset (the default) nothing is queued, OCI images read `no_feed`, and every other ecosystem's screening is unaffected. With it set but no scanner running, images still read `no_feed` and queue for a scanner that never comes, and the enforcement setting below stays at `off`. With docker compose:

1. Set `OCI_SCAN_ENABLED=true` and start Dependably.
2. In Settings → Service tokens, mint a token with the **OCI image scanner** preset.
3. Start the scanner beside Dependably, with that token in the environment:

   ```sh
   OCI_SCAN_ENABLED=true OCI_SCANNER_TOKEN=<token> docker compose --profile oci-scan up -d
   ```

The `oci-scanner` service shares the `dependably` service's network namespace and calls it on `localhost`. Dependably accepts only the hostnames it serves (the `BASE_URL` host and loopback), and single-org mode resolves loopback to the one org, so no reverse proxy or certificate sits between them. In multi-tenant mode the scanner speaks for one tenant: set `OCI_SCANNER_DEPENDABLY_URL` to that tenant's `https://<slug>.<domain>`, and run one scanner per tenant that wants scanning.

| Variable (compose) | Default | Description |
|---|---|---|
| `OCI_SCANNER_TOKEN` | — | The `scan:oci` service token, mounted as a compose secret. |
| `OCI_SCANNER_TAG` | `0.2.0` | The scanner image tag. Raise it to upgrade the scanner; the default is a release tag, so a scanner upgrade is a deliberate change. Use scanner `0.2.0` or later: `0.1.0` does not send the claim's `attempt`, which heartbeat, result and fail require, so it cannot complete a job. |
| `OCI_SCANNER_DEPENDABLY_URL` | `http://localhost:8080` | Where the scanner reaches Dependably. |
| `OCI_SCANNER_OSV_SOURCE` | `remote` | `remote` queries api.osv.dev. `local` reads OSV dumps, for air-gapped installs. The shipped compose file sets neither of the two things `local` needs: add `OSV_LOCAL_PATH` to the scanner's environment and a read-only volume mounting the dump directory at that path, in a compose override. The scanner does not read Dependably's `AIR_GAPPED`, so an air-gapped install sets this to `local` itself. |
| `OCI_SCANNER_PLATFORMS` | `linux/amd64,linux/arm64` | The platforms of a multi-arch image that are scanned. Platforms left out are recorded as a gap, so the image reads `partial`. |

The scanner runs with a read-only root filesystem, every capability dropped and a 1.5 GiB memory limit. It scans one image at a time, in memory. An image it refuses as hostile (a decompression bomb, path traversal, a digest mismatch) is parked as `failed` with the reason, and stays `unscanned` until the sweep queues it again an age window later.

#### Enforcing scan results on pulls

Each organization chooses whether its scan results gate OCI pulls, in Settings → Gates → **OCI image scan enforcement** (`oci_scan_enforcement` on `PUT /api/v1/proxy-settings`). It is per organization and needs no new environment variable.

- `off` (the default): OCI pulls are answered exactly as before, by the licence gate only.
- `warn`: images are served, and every refusal `block` would have made is recorded as a `gate_warned` activity row naming the arm. Run this first to see what `block` would refuse.
- `block`: a manifest pull is refused (403 `DENIED`, `X-Dependably-Block-Reason` naming the arm) when any vulnerability gate the organization already set refuses its findings (malicious, KEV, KEV ransomware, SSVC exploitation, EPSS, EPSS percentile, the CVSS ceiling), or when the organization holds no complete scan result for the image (`unscanned`).

Turning the setting on applies the organization's existing gate modes to images; `block_malicious` defaults to `block`, so malicious-advisory blocking takes effect at once. Under `block`:

- **A first pull is refused as `unscanned`**, because the scan is asynchronous. The pull still caches, catalogues and queues the image (a `HEAD` does too), so a retry after the scan lands is answered from it. A pull by digest is catalogued and queued the same way. A platform manifest of a multi-arch image takes its index's verdict; a platform the scanner skipped (see `OCI_SCANNER_PLATFORMS`) is `unscanned`.
- **A `partial` result is not clean.** Every advisory it found is enforced, and if none refuses the image it is refused as `unscanned`. The `blocked_unscanned` activity detail records why (`absent`, `partial` or `no_scanner`) and any arms that only warned. An image whose base the scanner cannot match (for example a RHEL UBI rpm image) stays refused until an administrator approves it in the quarantine queue. That approval waives only the `unscanned` arm and sets no manual allow, so a KEV or malicious finding that lands later still refuses the image and reopens its quarantine entry.
- **A moving tag keeps serving its last digest that passed** when the upstream moves it to an image this organization has not scanned. The new digest is fetched, catalogued and queued without moving the tag, and the next revalidation after its scan passes promotes it. The image's version page shows the hold, and the `dependably.oci.tag_pending_hold_age` gauge reports the oldest hold on the instance. A hold that lasts days usually means the scanner is not running.

Moving off `off` is refused while `OCI_SCAN_ENABLED` is unset, and while it is set but the organization's scanner has never called the scan API, because with no scanner every image would be refused as unscanned. `GET /api/v1/proxy-settings` reports the scanner's last call as `oci_scanner_last_seen_at` (null when none has called, and while scanning is disabled), and the Settings control stays at Off until one has. A scanner that called once and later stops does not reopen this check: the organization keeps its setting and, under `block`, refuses images it holds no complete scan for. If the instance flag is cleared later, a stored `block` keeps refusing every OCI image pull for that organization, and startup logs a warning naming it.

An edge node holds no scan results. The master states each organization's OCI scan enforcement on its manifest responses, to anonymous callers as well, and a response that does not state it tells the edge nothing. For an organization its master last reported at `warn` or `block`, the edge answers every manifest through the master rather than from its own cache, keeps caching layers, and refuses while the master is unreachable. An organization at `off` is answered from the edge cache for five minutes after the master last confirmed it, a confirmation that survives an edge restart, and through the master after that. While the master is unreachable, an organization at `off`, or one whose enforcement the master has not stated yet, is answered from the edge cache, digests included, and its tags are stale-served as usual. Startup on the edge logs a warning naming the organizations at `warn` or `block`. Upgrade the master before its edges: a 0.14.0 master states the enforcement only to token holders and only at `warn` or `block`, so an organization that moves from `block` to `off` on such a master stays recorded as `block` on an upgraded edge, and is refused during an outage, until the master is upgraded.

### Retention and GC

| Variable | Default | Description |
|---|---|---|
| `GC_SCHEDULE` | `0 3 * * *` | Cron schedule for the retention GC pass (per-org version limits, proxy eviction, activity pruning). |
| `AUDIT_EVENT_PII_DAYS` | `90` | Pseudonymization horizon for `audit_event`: the GC pass clears `source_ip` and `user_agent` on rows older than this while keeping the forensic skeleton (`actor_id`, `event_type`, `payload`, timestamp). Mirrors `AUDIT_LOG_PII_DAYS`. |
| `AUDIT_EVENT_RETENTION_DAYS` | `365` | Delete `audit_event` rows older than this many days. The GC pass enforces this on each run. Must be ≥ `AUDIT_EVENT_PII_DAYS` to get a pseudonymized window before deletion. |
| `ACTIVITY_RETENTION_DAYS` | `90` | Instance default for pruning `activity` rows (per-download IP/actor events) when an org's `activity_retention_days` is NULL. A per-org value overrides it; NULL means "use this default", not "retain forever". |
| `AUDIT_LOG_PII_DAYS` | `90` | Pseudonymization horizon for `audit_log`: the GC pass clears `source_ip` and `detail` (which carry IPs and email/SAML-NameID data) on rows older than this while keeping the forensic skeleton (actor, action, scope, timestamp). |
| `AUDIT_LOG_RETENTION_DAYS` | `365` | Deletion horizon for `audit_log`: the GC pass deletes rows older than this many days across every scope. Must be ≥ `AUDIT_LOG_PII_DAYS` to get a pseudonymized window before deletion. |
| `AUDIT_TRUNCATE_IP` | `false` | When true, audit events record the source **network** rather than the host: `/24` for IPv4, `/48` for IPv6 (e.g. `192.0.2.0/24`). Off by default because attribution is what an audit trail is for; turning it on trades that for a smaller personal-data footprint at write time. Applies only to the audit write path — rate-limit partition keys aggregate independently and are unaffected. |
| `AUDIT_DISABLE_USER_AGENT` | `false` | When true, audit events record no `user_agent` at all. A UA string is a browser/device fingerprint with little forensic value beyond "which client", so a deployment that does not want to hold one need not. |
| `LOGIN_ATTEMPTS_RETENTION_DAYS` | `30` | Delete idle, unlocked `login_attempts` rows older than this many days. The window is far beyond any lockout duration, so an active throttle is never dropped; it bounds the email-hash membership set. |
| `ACCOUNT_SEND_THROTTLE_RETENTION_DAYS` | `7` | Delete `account_send_throttle` rows whose window started more than this many days ago. A row that old is inert — the next request for that account restarts its window regardless — so the sweep changes no decision; it bounds the pseudonym set the same way `LOGIN_ATTEMPTS_RETENTION_DAYS` does. |
| `JOB_RUN_RETENTION_DAYS` | `14` | Delete successful `background_job_runs` rows older than this many days. Nothing else deletes from that table and its loudest writer is a 60-second timer, so this is the only bound on it. A non-positive or unparseable value falls back to the default — there is no value that disables the sweep. The latest run per job, and the latest success per job, are kept regardless of age so `/health` can always report a job’s last outcome. |
| `JOB_RUN_FAILURE_RETENTION_DAYS` | `90` | Delete `background_job_runs` rows whose outcome is not `success` older than this many days. Longer than `JOB_RUN_RETENTION_DAYS` on purpose: a failed or cancelled run is the forensic record an operator goes looking for, and there are few of them, so the short window is the one that removes almost all the volume. |
| `TENANT_HARD_DELETE_GRACE_DAYS` | `30` | Days after a tenant is marked for deletion before its data is permanently removed. During the grace period the deletion can be cancelled. On permanent removal the tenant's `scope='tenant'` `audit_log` rows are erased (no FK cascade covers them), and its `audit_event` rows are pseudonymized (`source_ip`/`user_agent` cleared) rather than deleted, since `audit_event.org_id`'s `ON DELETE SET NULL` foreign key means the schema already intends those rows to outlive the tenant. |
| `TENANT_HARD_DELETE_SCHEDULE` | `0 4 * * *` | Cron schedule for the tenant hard-delete sweep. |
| `ORPHAN_RECONCILE_SCHEDULE` | `0 4 * * *` | Cron schedule for the orphan-blob reconciliation pass. Lists the `hosted/` prefix in the registry tier and deletes blobs that no metadata row references. The referenced set is the union of every table that can hold a hosted blob key — `package_versions`, the secondary-file tables (`package_version_files`, `maven_version_files`, `nuget_symbol_index`), whose rows are the sole reference to artefacts such as a Maven `.pom`/sources jar, a PyPI sdist published alongside a wheel, or a NuGet symbols package, and `project_documents`, the sole reference to an uploaded SBOM/VEX/SARIF original. Registry tier only: the cache tier is `CacheEvictionService`'s concern, and the `proxy/`, `oci/`, `go/`, `cargo/`, and `apk/` key namespaces fall outside the `hosted/` prefix this sweep walks. Set to a non-parseable value to disable. **Disabling has a cost beyond deferred cleanup for uploaded SBOM/VEX/SARIF documents**: this sweep is their only reclamation path — a re-upload rewrites the `(project version, kind)` row and the document it replaced simply stops being referenced, with nothing deleting it inline — so with the sweep off, every superseded document's bytes stay on the registry tier for good. The same applies when `AIR_GAPPED` or `DISABLE_BACKGROUND_JOBS` disables the job. Superseded documents are outside the per-org storage quota (`org_storage_bytes` does not count `project_documents`), so the leak shows up as registry-tier disk, not as a tenant hitting its ceiling. |
| `ORPHAN_RECONCILE_GRACE_MINUTES` | `30` | Blobs modified more recently than this many minutes are skipped by the orphan reconciler, protecting in-flight publish operations that have written the blob but not yet committed the metadata row. |

### Deprecation refresh

| Variable | Default | Description |
|---|---|---|
| `DEPRECATION_REFRESH_SCHEDULE` | `0 5 * * *` | Cron schedule for the upstream deprecation refresh pass (npm, PyPI, NuGet, Maven and Hex; Cargo, Go, RPM and OCI are not refreshed). |
| `DEPRECATION_REFRESH_JITTER_SECONDS` | `3600` | Random offset (0..N seconds) added to each scheduled deprecation refresh to spread load. Set `0` to disable. |
| `DEPRECATION_REFRESH_AGE_HOURS` | `24` | Re-fetch upstream deprecation metadata for versions not checked within this many hours. |
| `DEPRECATION_REFRESH_BATCH_SIZE` | `500` | Maximum number of (organization, package) groups to refresh per pass. Each organization that proxies a cached package is a separate group with its own schedule, so an instance where many organizations proxy the same packages may need a larger value to cover every package within `DEPRECATION_REFRESH_AGE_HOURS`. |
| `DEPRECATION_REFRESH_BATCH_DELAY_MS` | `500` | Delay (ms) between batches within one pass. |

### License backfill

| Variable | Default | Description |
|---|---|---|
| `LICENSE_BACKFILL_SCHEDULE` | `0 6 * * *` | Cron schedule for the license backfill pass. Reads the cached bytes of npm/PyPI/NuGet proxy artifacts that have never had a license-extraction pass (ingested before ingest-time license capture existed), writes any SPDX identifiers to the cache plane, and stamps them so each is scanned exactly once. Cache-only; never fetches upstream. |

### License enforcement — serve vs. publish

License policy is a per-org DB setting (`org_settings`), managed from Settings → License policy
(`PUT /api/v1/license-policy/mode`) rather than an environment variable — there is no seeding
env var because the allow/block lists and mode are meaningless until an operator populates them.
Two independent tri-state (`off` / `warn` / `block`) modes govern it:

- **`license_enforcement_mode`** (the `mode` field) gates the **serve** path: `BlockGateService`
  evaluates it on every download and index render. Under `block`, an artifact with zero recorded
  SPDX entries is treated as an unknown license (`NOASSERTION`) and denied — for the ecosystems
  whose manifests declare a license (npm/pypi/nuget/maven/cargo/rpm); go/apk/oci keep the
  empty-set pass-through because they routinely record no license at all.
- **`license_publish_enforcement_mode`** (the `publishMode` field) gates the **publish** path
  for the same license-less case, independently: `off` (the default) reproduces the original
  behavior — a license-less hosted publish is accepted, occupies storage, and is judged only at
  serve time by `license_enforcement_mode`; `warn` accepts the publish but records a
  `license_publish_warn` activity row noting it will not be servable under the current serve
  policy; `block` rejects the publish outright (`license_publish_blocked`, HTTP 403), before any
  version row is written.

The two modes are deliberately independent, not linked: an operator who turns on the serve-path
gate did not necessarily ask for publishes to start failing too, so `license_publish_enforcement_mode`
defaults `off` and no currently-succeeding publish workflow starts rejecting on upgrade. Mirroring
the same leave-unchanged-on-absent contract the five `verify_*` fields on `PUT /api/v1/proxy-settings`
use, a `PUT /api/v1/license-policy/mode` call that omits `publishMode` leaves the stored
publish-side value untouched rather than resetting it to `off`.

### SAML certificate expiry

Daily background sweep that checks the effective IdP signing certificate expiry for every tenant with SAML configured and emits `audit_log` events at configurable day-to-expiry thresholds.

| Variable | Default | Description |
|---|---|---|
| `SAML_CERT_EXPIRY_SCHEDULE` | `0 6 * * *` | Cron schedule for the SAML certificate expiry sweep (06:00 UTC daily). |
| `SAML_CERT_EXPIRY_JITTER_SECONDS` | `1800` | Random offset (0..N seconds) added to each scheduled sweep to spread load. |
| `SAML_CERT_EXPIRY_WARN_DAYS` | `30,14,7,1` | Comma-separated days-to-expiry thresholds at which an alert event is emitted. Progression is forward-only per certificate — a tenant that received a "30d" alert only gets "14d" once the window shrinks past 14. |

### Cache size alert

Hourly background sweep (`CacheSizeAlertService`) that compares the instance-wide proxy cache tier against a configurable warning threshold, and emits an `audit_log` event (`system.cache_size_threshold_exceeded`) plus an operator-Slack notification the first tick it crosses that threshold. The cache tier is shared and content-addressed across every tenant, so this is an instance-wide alert, not a per-tenant one. The alert fires once per upward crossing — a repeated pass while the cache stays over the threshold stays silent — and re-arms the moment the cache drops back under it; a tick whose measurement fails outright changes nothing and retries on the next schedule.

The cache figure is measured from the database — `CacheArtifactRepository.GetTotalSizeBytesAsync()` plus the proxy-only share of `oci_blobs` (summed once per distinct digest, excluding any digest that is uploaded/hosted for any org, and excluding any digest already catalogued onto `cache_artifact` — a proxied OCI *manifest* pull writes both, so counting the `oci_blobs` row too would double it; a proxied *layer* has no `cache_artifact` row and is only counted here) — the same evictable-cache total `CACHE_MAX_SIZE_BYTES` eviction already compares against. This is deliberately **not** `dependably.blob_store.size_bytes{tier="cache"}`: `BlobStoreSizePoller` only ever populates that gauge's `"cache"` label when the cache and registry tiers are split into two different backing stores, which is not the default. A default, unsplit deployment never gets a `"cache"` gauge value, so the alert reads the database directly instead of a metric that would silently read zero forever on the deployments most likely to run it unconfigured. The count is not exact: a digest first pulled by proxy and later re-tagged and pushed keeps `origin='proxy'` on its `oci_blobs` row forever (neither write path rewrites an existing row's origin), so it is still counted as cache even though a hosted version now also depends on it — acceptable slack for a warning threshold. `/api/v1/system/health` and the operator dashboard read the sweep's last persisted measurement (`cache_size_last_bytes` / `cache_size_last_measured_at`, both instance settings) rather than re-measuring on every health check. The health flag itself is derived live from that persisted figure against the current threshold, not from the sweep's own "already alerted" marker, so raising/zeroing the threshold or disabling the job is reflected immediately rather than only on the sweep's next tick.

| Variable | Default | Description |
|---|---|---|
| `CACHE_SIZE_ALERT_SCHEDULE` | `0 * * * *` | Cron schedule for the cache-size check (hourly, on the hour). |
| `CACHE_SIZE_WARN_BYTES` | `500000000000` (500 GB decimal) | Instance-wide proxy cache size, in bytes, above which the alert fires. `0` disables the alert. Seeded into `instance_settings` at first boot; editable afterward from the system_admin Settings page (Instance tab). |

### SIEM forwarding

Dependably can forward audit events to an external SIEM collector in real time. Configure either the webhook or the syslog forwarder (not both). When neither is configured the SIEM queue is not started and `SIEM_QUEUE_CAPACITY` has no effect.

> **Both SIEM sinks are personal-data egress points, as is the SMTP relay.** A forwarded event carries `actor_id` and the typed `detail` payload; the SMTP relay carries recipient addresses and security-notification content. Configuring any of them sends personal data to a system outside this instance — if that system is in another jurisdiction, that is a Chapter V transfer and needs its own Art. 46 mechanism. Both SIEM transports therefore default to encrypted, and a plaintext one has to be chosen explicitly. (`SiemEvent` deliberately omits `source_ip`, so the address never leaves the instance through this path at all.)

| Variable | Default | Description |
|---|---|---|
| `SIEM_MAX_LOOKBACK_DAYS` | `90` | Maximum look-back window (days) for the `/api/v1/siem` pull endpoint. Requests beyond this window are rejected. Also seeds `instance_settings.siem_max_lookback_days` on first boot. |
| `SIEM_WEBHOOK_URL` | — | HTTPS endpoint to POST audit events to as NDJSON. Activates the webhook forwarder. **Must be `https://`** — a cleartext URL is refused at startup, because the POST carries actor ids, event payloads, and the `SIEM_WEBHOOK_BEARER` credential. Override with `SIEM_WEBHOOK_ALLOW_INSECURE`. |
| `SIEM_WEBHOOK_BEARER` | — | Bearer token added to the `Authorization` header of each webhook POST. |
| `SIEM_WEBHOOK_ALLOW_INSECURE` | `false` | When `true`, permits a plaintext `http://` `SIEM_WEBHOOK_URL` (e.g. a collector on a trusted loopback interface). Off by default: the request carries personal data and the bearer credential. Distinct from `SIEM_WEBHOOK_ALLOW_PRIVATE`, which governs the address *range*, not the transport. |
| `SIEM_WEBHOOK_ALLOW_PRIVATE` | `true` | When `true`, RFC 1918 addresses (10/8, 172.16/12, 192.168/16) are allowed in `SIEM_WEBHOOK_URL` so self-hosted collectors on private networks are reachable. Loopback, link-local (169.254/16), and cloud-metadata addresses remain blocked regardless. Set to `false` to require a public IP or hostname. |
| `SIEM_SYSLOG_HOST` | — | Hostname of the syslog receiver. Required to activate the syslog forwarder. |
| `SIEM_SYSLOG_PORT` | `514` | Port of the syslog receiver. |
| `SIEM_SYSLOG_PROTO` | `tls` | Transport: `udp`, `tcp`, or `tls`. Defaults to `tls` because the stream carries personal data; `udp`/`tcp` stay selectable and log a startup warning naming the exposure. Over UDP the events can also be forged, not merely read. |
| `SIEM_SYSLOG_FORMAT` | `cef` | Message format: `cef` (ArcSight Common Event Format) or `rfc5424`. |
| `SIEM_QUEUE_CAPACITY` | `1024` | In-memory queue depth for outbound SIEM events. Events are dropped (with a metric) when the queue is full. Increase for high-audit-volume deployments or a slow collector. |
| `SIEM_ACTIVITY_DOWNLOAD_EVENTS` | `false` | Adds `download` to the event types `/api/v1/siem/events/activity` will serve. Off by default: a download row per artefact pull is the highest-volume event the registry emits, and an authorized pull is not something a SOC can triage. While it is off, a collector that asks for `event=download` gets a 400 naming this variable — never a silently short response. |
| `SIEM_ACTIVITY_LAG_SECONDS` | `30` | Write-lag cap on `/api/v1/siem/events/activity`: the feed never serves past `now − N`, and reports the window it served. Activity rows are timestamped when they are enqueued and inserted up to a flush interval later, so a collector that read up to "now" and advanced its watermark there would permanently miss every row whose timestamp precedes the watermark but whose INSERT landed after the read. Raise it on an instance whose activity writer runs backlogged (watch `dependably.activity_writer.dropped`); under a saturated queue the true lag is unbounded, so the cap bounds the common case rather than guaranteeing the worst one. |

#### Auth pull feed (`/api/v1/siem/events/auth`)

Serves the audit plane (`audit_log`). Block-gate refusals are not on it — those are the activity
feed below.

- **`action=` matches an exact name or a dotted family.** `action=checksum_failure` selects that
  one action; `action=login.` (or `action=login`) selects the whole `login.*` family; a trailing
  separator is optional and ignored. Repeatable, OR'd, deduplicated, and a row matched by several
  values is returned once. An unrecognized value is not an error — it matches nothing, so a
  collector written against a newer instance keeps working against an older one. An unrecognized
  value does count against `max_family_filters` (the instance cannot know whether the newer release
  writes it as a leaf or a family root, so it is treated as a family), and that is **one shared
  budget** with the dotted families you name deliberately — eleven family prefixes plus fifteen
  names an older instance does not recognize is twenty-six, and is refused.
- **The default set is the security vocabulary.** With no `action=` parameter the feed serves every
  action marked `security_relevant` by the catalogue endpoint below: authentication and MFA, credential
  lifecycle, privilege and membership change, identity-provider trust, refusals (credential,
  capability, rate limit, scope, allowlist), supply-chain integrity failures, tenant lifecycle, and
  bulk personal-data export. Configuration changes — allowlists, licence policy, retention, proxy
  and webhook settings, user preferences — are *not* in it; they are compliance-audit material
  rather than something a SOC alerts on, and they are one `action=` value away.
- **Naming declared actions is free; naming families is what is bounded.** A filter that names a
  declared action becomes one entry in an `IN` list, and — because no declared action sits under
  another — carries no family `LIKE` term at all. A filter that names a dotted family, or an action
  this release does not declare, adds one unindexable `LIKE` evaluated against every candidate row
  of the window. So there are two limits rather than one: `max_action_filters` (every action the
  instance declares *plus* a full complement of families — the two sets are disjoint and a
  collector can legitimately want both) and `max_family_filters` (the number of families the
  vocabulary implies). Exceeding either is a `400` naming which one; in practice the family limit
  is the one that answers, because only declared actions are free and there are only so many of
  those. **Pinning the exact action set your collector understands, instead
  of inheriting `default_actions` and letting it widen under you on an upgrade, is both the safer
  subscription and the cheaper query.**
- **Discovery: `GET /api/v1/siem/actions`.** Returns `actions` (`[{action, security_relevant}]`
  for the whole declared vocabulary), `default_actions` (what the no-filter feed serves),
  `family_prefixes` (the dotted families the vocabulary implies — the values that count against
  the family limit, along with undeclared names), and `max_action_filters` / `max_family_filters`
  (the two limits above). Same auth as the feeds. It is the *declared* vocabulary, not a `SELECT DISTINCT` over the tenant's rows, because
  the question worth answering is "what am I **not** receiving?" — and a distinct-values query can
  only ever report what has already happened. Diff it against your subscription list when you
  upgrade; an action family added in a release is otherwise invisible until the day it fires.
- **Formats.** `application/json` (default), `application/x-ndjson`, `application/x-cef` — the
  `Accept` header negotiates. CEF carries the tenant slug as `cs4Label=OrgSlug`.
- **`orgSlug` is served beside `orgId`.** A platform-admin caller reads every tenant, and a
  read:audit credential has no tenant-lookup route, so an alert carrying only the 32-hex id cannot
  be resolved to a customer at all.
- **`actorEmail` is intentionally always null, for every user actor.** It is not a bug and it will
  not be populated. `audit_log.actor_label` denormalizes a display name for **service** actors
  only: a user's display name *is* their email, and the member-removal and retention scrubs cover a
  fixed column list, so a denormalized copy would be personal data outside the reach of both
  sweeps — an Art. 17 erasure that leaves the address behind in the audit trail. The consequence is
  a real asymmetry: a service-token action is attributable from the feed alone, a human action is
  not. Resolve an `actorId` through the management API (`GET /api/v1/users`, which is
  tenant-scoped and needs a management credential, not a read:audit one) and keep that mapping on
  the collector's side.
- **`sourceIp` is the immediate TCP peer, not necessarily the client.** With `TRUSTED_PROXIES`
  unset (the fail-closed default), forwarded headers are ignored and every row records the
  socket peer — a reverse proxy's or container bridge's address, identical across every request
  it forwards. A live instance behind an unconfigured proxy has shown every auth event over 90
  days carrying the Docker bridge gateway address. Per-source brute-force/password-spray
  correlation, geo-IP/ASN enrichment, IP blocklisting, and `same_source_ip`-style correlation
  rules all silently stop working — a frequency rule still fires on request volume, so the
  detection looks intact. Set `TRUSTED_PROXIES` to the proxy's address(es) to restore client
  attribution.
- **Action names are a declared vocabulary** (`AuditActions`), pinned by
  `AuditActionVocabularyComplianceTests`: a name a writer emits but does not declare fails the
  build, as does a declared name nothing writes and a CEF mapping for a name nothing writes.
  Rows written before this change carry `project.create` for what is now uniformly
  `project.created`; query the old spelling explicitly to read that history.

#### Auth pull feed response envelope

The JSON response from `/api/v1/siem/events/auth` carries three fields beyond `items` and
`next_cursor`. **NDJSON and CEF do not carry them** — those formats are one record per line and
their shape is fixed for existing collectors.

| Field | Meaning |
|---|---|
| `latest_event_at` | Millisecond-precision timestamp of the most recent `audit_log` row visible to this caller **ignoring the action filter**. This is what separates "my filter matched nothing" from "the registry is quiet" from "the audit writer is broken" — all three otherwise look identical: HTTP 200 with an empty `items`. |
| `matched` | Rows matching the filter across the whole `since`/`until` window, independent of page size. |
| `matched_capped` | `true` when `matched` was probed against a cap rather than counted to completion, in which case `matched` is a floor rather than an exact count. The cap exists because the action predicate is unindexable and an unscoped count over a wide window would scan the table. |

A collector should alert when `latest_event_at` keeps advancing while `matched` stays zero: that is
the registry being busy while this collector's filter selects nothing, which is a configuration
fault on the collector's side and is otherwise silent.

#### Activity pull feed (`/api/v1/siem/events/activity`)

`/api/v1/siem/events/auth` serves the audit plane (`audit_log`). Block-gate refusals are not on
that plane: they are `activity` rows, and the two planes are disjoint and never dual-written — so
this second pull endpoint is how a refusal reaches a collector at all.

- **Allowlist, not a filter.** `event=blocked` (the default) selects the whole block-gate family —
  `blocked` plus every `blocked_<gate>` arm, matched as a range so an arm added in a later release
  is carried without a config change. `event=blocked_<gate>` selects one arm. `event=download`
  needs `SIEM_ACTIVITY_DOWNLOAD_EVENTS=true`. Any other value is refused with a 400.
- **Tenant scope.** A token or tenant-session caller is pinned to its own tenant and `?org=` is
  inert for it. A platform admin (`platform:*`) reads any tenant, but must name one: the underlying
  query takes a non-nullable org id, so "every tenant at once" is not expressible on this feed.
- **Paging and the watermark.** Keyset-paged on `(created_at, id)`, newest first, via `cursor`;
  `limit` is 1–500. `until` — the instant a collector advances its watermark to, never its own
  clock — is served **only on the last page** (`next_cursor` null) and is `null` on a truncated
  one. Rows come newest-first, so a truncated page has served only the newest slice of the window
  and every older row is still behind the cursor; advancing there would step over them
  permanently. Page to the end, then advance. NDJSON carries `since`/`until`/`lag_seconds`/
  `next_cursor` in a trailer object on every page; CEF emits `# window_until=` only on the last
  one. Both window bounds are inclusive, so an event on exactly the served `until` millisecond is
  delivered again on the next poll — dedupe on event id.
- **Formats.** `application/json` (default), `application/x-ndjson`, `application/x-cef` — the same
  `Accept` negotiation as the auth feed.
- **Edge posture.** An edge replica writes activity rows to its local store but ships no management
  plane, so this endpoint exists only on the origin; edge-written rows are local forensics until
  edge→origin forwarding lands.
- **Index.** `idx_activity_org_event` serves this feed on Postgres while blocked events are a
  small fraction of `activity` (the normal shape). Above that fraction Postgres prefers
  `idx_activity_org` with a filter, and SQLite's planner takes `idx_activity_org` for this query
  regardless — a SQLite deployment carries the index's write cost without a read benefit. Adding
  it is a non-`CONCURRENTLY` build at boot under the migration lock on the HA Postgres topology.
- **Retention.** The rows behind this feed are *deleted* at the tenant's `activity_retention_days`
  (instance default `ACTIVITY_RETENTION_DAYS`, 90 days) — unlike `audit_log`, there is no
  pseudonymized tail left behind. A collector that stops polling for longer than that window loses
  those events outright.


#### Protocol-plane denial events

All three families below are in the auth feed's default set, so a collector that sends no
`action=` parameter receives them without configuring anything.

| Action | Fires when | `detail` fields |
|---|---|---|
| `auth.token.rejected` | A credential was presented and did not resolve to a usable token for the tenant it was aimed at. `reason=invalid` covers an unknown, revoked, expired or malformed secret and a disabled owner — the token lookup folds all of them into one predicate, so they are genuinely indistinguishable and no `expired` reason is emitted. `reason=tenant_mismatch` is a live credential from another tenant. | `reason`, `partition`, `route`, `ecosystem`, `count`, `window_start`, `window_end`, `replica` |
| `auth.capability.denied` | A resolved credential lacked the capability the route demanded. **Not every plane gates** — see the coverage note below. OCI additionally keeps writing its per-credential `oci.scope_denied` row. | the same fields plus `required` and `granted` |
| `ratelimit.rejected` | A request was refused by the rate limiter (`429`), on any plane. `partition` is the limiter's own subject, and it uses **more namespaces than the `auth.*` events do** (see the coverage note below) — and `policy` names the `[EnableRateLimiting("…")]` policy that refused it. | the same fields plus `policy` |

#### Coverage note: what `auth.capability.denied` does and does not see

Only the planes with an inline capability gate emit it. As of the current tree those are
**npm, PyPI, Maven, Cargo, Hex and OCI**. **NuGet, RPM, Go, APK and Terraform have no inline
capability check**, so a credential lacking the capability is never refused there and no denial is
recorded — the absence of rows for those planes means "not gated", not "nothing was attempted".

Two further limits worth stating rather than leaving to be discovered:

- **The gates are `token is not null && !token.HasCapability(…)`.** An anonymous request is not
  gated at all, by design, so with `AnonymousPull` on a read proceeds without a capability check and
  produces no denial. The event is about credentials that fall short, not about unauthenticated
  access.
- **Proxy and cache-serve branches are largely ungated** even on the six planes that do gate; the
  checks sit on the hosted-artifact branches. A denied *proxied* read is therefore rare to
  non-existent today.

Do not write a detection that treats "no `auth.capability.denied` for plane X" as evidence that
nothing was refused there.

#### Coverage note: `partition` namespaces

`partition` identifies who was refused, and **it is not one namespace — branch on the prefix,
never parse it as an address**:

| Form | Written by |
|---|---|
| `ip:<address-or-/64>` | `auth.*` events with no resolved credential, and limiter partitions that use the IP form |
| `user:<subject>` | limiter partitions for an authenticated caller |
| `token:<reference>` | `auth.*` inline capability gates (a truncated token **id**) and `ratelimit.rejected` (a hash prefix of the **presented secret**) — the same prefix, two different meanings |
| `proto:<address>` | the protocol-plane default limiter |
| `<address>:<policy>` | Redis-backed per-IP limiters |
| `overflow` | an accumulator fold — the denial is counted, but its partition is no longer resolvable |

Where each reason can originate:

| Reason | Protocol planes (`/npm/`, `/simple/`, `/v2/`, `/maven/`, `/cargo/`, `/hex/`, `/nuget/`, …) | Management plane (`/api/v1/…`) |
|---|---|---|
| `invalid` | Yes — every inline credential resolution, read and write. | Yes — this is the only plane whose routes are gated by the `ApiToken` `[Authorize]` scheme, and the record is written on challenge, not on scheme failure (see below). |
| `tenant_mismatch` | Yes — read paths, the hosted-write plane (npm publish and dist-tags, PyPI publish, NuGet push/symbols/unlist), and the whole Hex plane. | No — a management route has one tenant by construction. |
| `insufficient_capability` (`auth.capability.denied`) | Yes. | Yes. |

Five properties an operator writing rules on these needs to know:

- **A rejection is not a 401.** With anonymous pull enabled, an unresolved credential is served
  `200` as an anonymous caller; the event still fires. That is the leaked-token case — a revoked
  credential still being retried by somebody's CI job produces no error status at all.
- **They are coalesced, and the count is the signal.** Each key accumulates over a one-minute
  window and writes one row carrying `count`, so an unauthenticated caller cannot choose the audit
  write rate. Counts are **per replica**: the true total for a key is the SUM of the rows sharing
  `(org, partition, reason, window_start)`, and `replica` names which one wrote each. That SUM is
  computable because the window is **aligned to the wall clock**, not to a replica's uptime:
  `window_start`/`window_end` are the start and end of the UTC minute the counted denials fell in,
  so replicas started at unrelated instants label the same denial identically and the grouping
  joins across them. A burst spanning a minute boundary is therefore two rows per replica, one per
  minute, rather than one row straddling both. An open window is held in memory, so a `SIGKILL`
  loses up to one window; `SIGTERM` drains it.
- **`route` is the endpoint route template, never the request path.** Under sustained key spray
  the partition and route fold to the literal `overflow` while the count is preserved — a row
  reading `partition=overflow` has a real count and no attribution.
- **`partition` carries two namespaces; branch on the prefix, never parse it as an address.**
  `ip:<address>` is the rate-limit form of the source (IPv4 in full, IPv6 collapsed to its `/64`,
  so one routed allocation is one subject) and is what every `auth.token.rejected` row and every
  denial from the `[Authorize]`-gated management routes carries. `token:<8 hex>` is a truncated
  credential id and comes from the inline capability gates, which hold the resolved token. The
  management path cannot emit the `token:` form: its principal carries `sub`, which for a personal
  access token is the token *owner's* user id, so using it would name a person rather than a
  credential and would fold two of one user's tokens into a single key.
- **Tenant scope.** A cross-tenant presentation is recorded under the **target** tenant and is
  actor-less: the presenting tenant's token id and token name never appear in the target tenant's
  audit trail or SIEM feed. A denial with no resolvable tenant is written system-scope. The edge
  runs the same seams and writes the same rows, but ships no pull endpoint, so on an edge node they
  are local forensics only until edge→origin forwarding exists.
- **A failed `ApiToken` scheme is not a rejection.** Management routes accept either a JWT session
  or an API token, and ASP.NET runs both schemes against the same `Authorization: Bearer` header —
  so the token scheme fails on every ordinary dashboard request while the request itself succeeds
  on the JWT. The record is written when the request actually ends unauthorized, never at the
  scheme failure, and a dashboard session therefore produces none of these events.

### Webhook subscriptions (package events)

Per-org outbound webhooks deliver signed JSON payloads to subscriber URLs when package events occur (publish, yank, vulnerability, etc.). Subscriptions are managed in Settings → Webhooks.

| Variable | Default | Description |
|---|---|---|
| `WEBHOOK_ALLOW_PRIVATE` | — | When `true`, RFC 1918 addresses (10/8, 172.16/12, 192.168/16) are allowed as webhook endpoint targets — for example, self-hosted receivers on a private network. Loopback, link-local (169.254/16), and cloud-metadata addresses remain blocked regardless. Unset or `false` requires a public IP or hostname. |
| `WEBHOOK_QUEUE_CAPACITY` | `1024` | In-memory queue depth **per org**. Queuing is partitioned by org, so a backlog sheds only the events of the org that created it (dropped with a log warning); one org filling its queue never costs another org an event. Worst-case in-memory depth is therefore this value times the number of orgs with a simultaneous backlog — lower it on instances with a large tenant count and a small memory budget. |
| `WEBHOOK_DISPATCH_WORKERS` | `4` | How many orgs' events are delivered concurrently. Each org is served by at most one worker at a time and yields after one event, so service rotates across orgs rather than draining one org's backlog first. |
| `WEBHOOK_FANOUT_CONCURRENCY` | `8` | Upper bound on how many subscriptions within one event's fan-out are delivered to concurrently. Bounds one org's own fan-out latency without letting it open an unbounded number of outbound connections. |
| `WEBHOOK_ENVELOPE_BUDGET_SECONDS` | `120` | Hard deadline on one event's whole fan-out, applied on the shutdown drain as well as in normal service. A worker returns to serving other orgs within this bound however the subscriber endpoints behave; a delivery cut off by it is logged as a warning. One subscription's full retry budget is ~96s (4 attempts at the 15s per-attempt HTTP timeout plus 36s of backoff), so the default leaves a legitimately slow subscriber room to finish. Accepted range is 1-3600 seconds; anything else is refused with a startup warning and the default is used. |
| `BLOCK_WEBHOOK_THROTTLE_WINDOW_MINUTES` | `15` | Coalescing window for the `package.blocked` webhook event, keyed on (org, purl, refusing arm). Repeated refusals of the same coordinate inside the window dispatch once; the window resets from the most recent dispatch. Does not affect the underlying audit/activity/quarantine rows, which are written on every refusal regardless. State is process-local and in-memory (see `BlockRefusalWebhookThrottle`). A non-positive or unparseable value falls back to the default of `15` silently — there is no startup warning, unlike `WEBHOOK_ENVELOPE_BUDGET_SECONDS` above. |

Subscriptions are capped at **50 per org** (not configurable): every subscription multiplies the delivery work one event creates, and the per-event budget above bounds how much of it can be attempted. The delivery HTTP client carries a fixed **15-second** per-attempt timeout, also not configurable — it is a safety bound the budget depends on, not a tuning knob.

### Alert Slack delivery

Per-org Slack notifications for freshly-raised alerts (Settings → Integrations). Same partitioned-queue shape as the webhook dispatcher above, for the same reason: the webhook URL is tenant-supplied, so one org's unreachable endpoint must not delay another org's security alerts. The Slack HTTP client carries a fixed **10-second** per-attempt timeout.

| Variable | Default | Description |
|---|---|---|
| `ALERT_SLACK_QUEUE_CAPACITY` | `1024` | In-memory queue depth **per org** for outbound Slack alerts. Overflow drops (with a log warning) only that org's own alerts. Worst-case in-memory depth is this value times the number of orgs with a simultaneous backlog. |
| `ALERT_SLACK_WORKERS` | `4` | How many orgs' alerts are delivered concurrently, served round-robin one alert per org per turn. |
| `ALERT_SLACK_BUDGET_SECONDS` | `90` | Hard deadline on one alert's delivery including retries, applied on the shutdown drain as well as in normal service, so a worker returns to serving other orgs within this bound. Accepted range is 1-3600 seconds; anything else is refused with a startup warning and the default is used. |

### Health probes (`/health`, `/ready`)

`GET /health` is a flat liveness OK — the process is running. `GET /ready` is the readiness probe: it fans out to the metadata store, the blob store, and (when configured) Redis, and short-circuits to `503 {"status":"draining"}` from the moment `SIGTERM` starts graceful shutdown, so it carries the drain signal `/health` does not.

**Required vs reported dependencies.** Every dependency `/ready` probes is shared by the whole replica fleet, so a failure is perfectly correlated across it: an RDS failover, an S3 5xx window, or an ElastiCache failover makes all N replicas answer identically. A load balancer that deregisters on those signals removes the entire fleet for a condition it cannot route around — partial degradation becomes total outage, and it gets worse as the replica count grows. So `/ready` answers 503 only when a **required** dependency is down; the rest are reported in the body as degradation and left to alerting. That makes `/ready` safe to point an ALB/NLB target group or a Kubernetes readiness probe at.

Defaults differ per plane. On a full host the metadata store is the only required dependency — nothing resolves without it, while blob-store and Redis failures leave metadata reads, index generation, and cached-manifest serving working. On an edge node (`DEPLOYMENT_MODE=edge`) the blob store joins the required set: serving artefact bytes out of its own, usually node-local, store is the node's entire purpose, and a node-local failure is exactly the uncorrelated condition a load balancer *can* route around.

| Plane | Required (503 on failure) | Reported only (200, shown in body) |
|---|---|---|
| Full host (`DEPLOYMENT_MODE=single` / `multi`) | `db` | `blob_store`, `redis` |
| Edge node (`DEPLOYMENT_MODE=edge`) | `db`, `blob_store` | `redis` |

**Strict view.** `GET /ready?strict=true` demands every dependency green and answers 503 if any is down, required or not. Point deployment gating and alerting at the strict view; point the load balancer at the plain `/ready`. The outbound healthcheck pinger (below) always uses the strict view, since it is an alerting signal.

The body names both sets so the distinction is legible without knowing the configuration:

```json
{
  "status": "degraded",
  "strict": false,
  "checks": { "db": "ok", "blob_store": "error", "redis": "ok" },
  "required": ["db"],
  "degraded": ["blob_store"]
}
```

`status` is `ready` (all green), `degraded` (something is down but nothing load-bearing), `unready` (a required dependency is down), or `draining` (graceful shutdown). Intersect `degraded` with `required` to see whether a current failure is load-bearing. Per-check values are `ok`/`error` only — raw failure text (file paths, Redis endpoints, driver errors) is logged server-side and never returned to the anonymous caller.

| Variable | Default | Description |
|---|---|---|
| `READINESS_HARD_DEPENDENCIES` | `db` (full host), `db,blob_store` (edge) | Comma-separated readiness check names whose failure makes `/ready` answer 503. Known names: `db`, `blob_store`, `redis`. Overrides the per-plane default wholesale — set `db,blob_store,redis` to restore strict-on-every-probe behaviour, or narrow it further if your deployment genuinely serves without one of them. Unknown names are simply never matched by a check. |
| `READINESS_BLOB_PROBE_TTL_SECONDS` | `15` | How long a blob-store probe result (success *or* failure) is reused before the store is probed again. Readiness is polled by every load-balancer node against every replica; without a TTL that is one object-store metadata request per poll, a permanent unbudgeted load floor. The probe itself is already the cheapest call the backend offers (a path stat locally, a `HEAD`-equivalent metadata request on S3/Azure — never an object read). `0` disables caching and probes on every call; values above 300 are clamped. The metadata-store probe is never cached — it is the required dependency and must reflect live state. |

### Healthcheck pinging

Silent unless `HEALTHCHECK_PING_URL` is set. When configured, the instance sends periodic pings to an external dead-man's-switch monitor (Healthchecks.io, Better Uptime, Cronitor, etc.).

| Variable | Default | Description |
|---|---|---|
| `HEALTHCHECK_PING_URL` | — | URL to GET (or POST) on every interval. Required to enable pinging. |
| `HEALTHCHECK_PING_INTERVAL_SECONDS` | `60` | How often (seconds) to ping. Values below `1` are raised to `1` with a startup warning; omit `HEALTHCHECK_PING_URL` to disable pinging. |
| `HEALTHCHECK_PING_TIMEOUT_SECONDS` | `10` | HTTP request timeout (seconds) for each ping. Values below `1` are raised to `1` with a startup warning. |
| `HEALTHCHECK_PING_METHOD` | `GET` | HTTP method: `GET` or `POST`. |
| `HEALTHCHECK_PING_PAYLOAD` | — | Set `status` to include a JSON readiness payload in POST pings. Has no effect with `GET`. |
| `HEALTHCHECK_PING_INSTANCE_ID` | hostname | Instance identifier included in `status` payloads. Defaults to `Environment.MachineName`. |
| `HEALTHCHECK_PING_FAIL_URL` | — | Optional URL to call when the local readiness check fails. |
| `HEALTHCHECK_PING_SCOPE` | `replica` | `replica` pings on every replica; `leader` restricts pings to the leader node (requires Redis distributed lock). |

### Email delivery (SMTP)

**SMTP is an instance-level transport. Tenants configure how Dependably *uses* that transport, not
how mail is transported.** There is one relay per deployment, owned by the operator; a tenant owns
only whether alert mail is sent and to whom. There is no per-org SMTP configuration.

SMTP is configured entirely in the database — there is no env-var form. Configure the relay (host,
port, security mode, username/password, from address) from **Settings → Instance settings →
Instance email (SMTP)** in single mode, or the operator apex **System Settings → Email (SMTP)** in
multi-tenant mode. A master key (`DEPENDABLY_MASTER_KEY`, see above) must be configured before the
password field can be set.

Every outgoing message uses that one transport:

| Message | Trigger | When the relay is unconfigured |
| --- | --- | --- |
| Org invite | `POST /api/v1/invites` | 200 with the invite link in the response body for manual delivery. A send failure falls back to the same and logs a Warning. |
| Password reset link | `POST /api/v1/auth/forgot-password` | 202, nothing sent. Deliberately no link-in-response — the reset token must never reach the response body. |
| Password-changed notice | password reset, self-service change, operator-forced reset | Nothing sent; the request still succeeds. |
| MFA enabled / disabled notice | MFA setup verify, MFA disable | Nothing sent. |
| Email-change verification link | `PATCH /api/v1/users/{id}/email` | 202, nothing sent; the pending change expires unredeemed. |
| Email-changed notice (to the former address) | `POST /api/v1/auth/confirm-email-change` | Nothing sent. |
| Alert email | quarantine / vulnerability alerts | Queued durably in `email_outbox` and delivered when the relay appears, or retired by a ceiling below. |

**The org invite, password reset, and email-change verification links are live credentials — possessing
one grants what a stolen password or session cookie would (account control, and for an invite,
account creation) — so all three are refused over an unencrypted instance transport
(`security=none`, or any value that is not `starttls`/`ssl`) unless the operator opts in via
`SMTP_ALLOW_INSECURE_CREDENTIAL_MAIL`.** A refusal is treated exactly like "relay unconfigured" in
the table above (202/nothing-sent for reset and email-change; the invite link-in-response fallback
for invites) and logs a Warning naming the security mode. `starttls` counts as encrypted because
Dependably requests MailKit's mandatory-upgrade mode — the connection fails rather than falling
back to cleartext if the server does not complete STARTTLS — never the opportunistic mode that
would downgrade silently. Loopback and other private-range relay hosts are **not** exempted: an
operator relaying to `127.0.0.1` in cleartext still needs the override. Password-changed, MFA
enabled/disabled, email-changed, and alert-email notices carry no bearer secret (a plain "this
happened" notice, not a link) and are unaffected either way.

| Variable | Default | Description |
| --- | --- | --- |
| `SMTP_ALLOW_INSECURE_CREDENTIAL_MAIL` | `false` | When `true`, permits sending the org-invite, password-reset, and email-change-verification links over an unencrypted (`security=none` or unrecognized) instance SMTP transport. Off by default: those messages carry a bearer credential. Mirrors `SIEM_WEBHOOK_ALLOW_INSECURE`'s naming, accepted spellings (`true`/`1`/`yes`), and posture — an instance-level opt-in, not a per-org setting. |
| `EMAIL_TRANSPORT_BREAKER_FAILURE_THRESHOLD` | `3` | Consecutive instance-SMTP delivery failures before the transport breaker opens and stops attempting sends. The breaker guards the shared relay, so it is instance-level: it suspends attempts for every org rather than disabling any org's email channel, which stays tenant-owned configuration. |
| `EMAIL_TRANSPORT_BREAKER_INITIAL_COOLDOWN_SECONDS` | `30` | How long the breaker waits before its first probe after opening. Each further failed probe doubles the wait, up to `EMAIL_TRANSPORT_BREAKER_MAX_COOLDOWN_MINUTES`. |
| `EMAIL_TRANSPORT_BREAKER_MAX_COOLDOWN_MINUTES` | `10` | Ceiling on the breaker's exponential cooldown, so a long relay outage still retries on a bounded interval rather than backing off indefinitely. |

A tenant enables alert email and sets its recipients on **Settings → Integrations → Email**, which
also shows delivery health and a test-send button. Delivery failure records health but never disables
the channel: the relay is operator infrastructure shared by every org, so one outage must not become
a per-tenant configuration failure. (Slack delivery, whose webhook URL *is* tenant-owned, still
auto-disables after sustained failure.)

#### The alert-email outbox

Alert mail is the one message class that is **persisted before any delivery attempt**. It carries no
credential and nobody can re-request it, so losing it to a relay outage loses information outright.
The guarantee is deliberately narrow:

> Alert email is durably persisted until it is delivered, or until an explicit terminal
> retry/retention policy expires it.

That is not "every message is eventually sent". Every other message class in the table above stays on
the in-memory path and keeps its fail-silent semantics — a reset link and a verification link are
live bearer tokens, and persisting a rendered body would put them at rest in the database, where the
recovery (request another one) is already cheaper than the exposure.

A message ends in exactly one of five states. `pending` and `sending` are the only non-terminal ones;
`delivered`, `dead_letter` (the message or the configuration is wrong — a permanent SMTP 5xx, an
invalid recipient, a relay host the SSRF guard refuses) and `expired` (it ran out of attempts, retry
time, or retention) are terminal, and nothing in the delivery path deletes them. Keeping
`dead_letter` and `expired` apart is what makes a backlog readable: the first needs the message
fixed, the second needs the relay fixed sooner.

Failures are classified off MailKit. An SMTP **4xx**, a socket error, a protocol error, or a timeout
is transient and retries on an exponential backoff (30 s doubling to a 30-minute ceiling). An SMTP
**5xx**, an unparseable recipient, a refused credential, or an SSRF-blocked relay host is permanent
and dead-letters without retrying. Anything **unrecognised** is retried like a transient failure but
bounded by the retry ceiling — so a novel failure degrades into "gives up eventually" rather than
"dropped immediately".

An unconfigured or disabled relay is not a failed attempt: the worker claims nothing, so no message
burns retries against a relay nothing dialed. Those rows wait durably until the operator configures
the transport, or until the retention ceiling retires them.

| Variable | Default | Description |
|---|---|---|
| `EMAIL_OUTBOX_MAX_RETRY_HOURS` | `6` | Maximum retry duration. A message that has been retrying this long is retired to `expired` rather than attempted again — an alert delivered three days late can be worse than one never sent. |
| `EMAIL_OUTBOX_RETENTION_HOURS` | `72` | Maximum queue retention: how long a row may sit in a non-terminal state **at all**, independent of the retry budget. This is the bound that retires mail queued while the relay was never configured, which consumes no attempts and so would never hit the retry ceiling. |
| `EMAIL_OUTBOX_MAX_ATTEMPTS` | `12` | Retry ceiling in attempts, the third of the three conditions that retire a message to `expired`. |
| `EMAIL_OUTBOX_MAX_DEPTH` | `10000` | Maximum queue size, counted over non-terminal rows. **Shed policy: refuse the newest.** At the cap an enqueue fails and the refusal is recorded on the alert row's `email_status` and the org's delivery-health columns, so the drop is visible rather than log-only. Evicting the oldest instead is rejected: those rows are nearest their retention ceiling and already survived a restart, so dropping them discards the start of the outage and makes the durability guarantee unstateable. |
| `EMAIL_OUTBOX_BACKLOG_WARN_DEPTH` | `100` | Backlog depth at which the worker logs a warning naming the depth, the oldest queued message, and the dead-letter/expired counts. Edge-triggered — logged on the crossing and on recovery, not on every poll. |
| `EMAIL_OUTBOX_TERMINAL_RETENTION_DAYS` | `30` | How long terminal rows are kept for inspection before the retention GC pass deletes them. The only delete path on the table, and the storage limit on the recipient addresses it holds. |
| `STATS_HISTORY_RETENTION_DAYS` | `365` | Delete `org_stats_history` rows (the dashboard's append-only daily trend history) older than this many days. A non-positive or unparseable value falls back to the 365-day default — there is no value that disables the sweep. Observational only — the sweep is a plain storage limit, and nothing else reads a deleted row. |

### Metrics endpoint access

| Variable | Default | Description |
|---|---|---|
| `METRICS_ENABLED` | `true` | Whether the `/metrics` Prometheus endpoint is enabled. Env var overrides the DB `instance_settings.metrics_enabled` value. Setting this locks out the API from changing the value — the system controller returns `409 Conflict` when this env var is set. Accepted values: `true`/`1`/`yes` or `false`/`0`/`no`. |
| `METRICS_ALLOWED_IPS` | `127.0.0.1,::1` | Comma-separated IPs/CIDRs allowed to scrape `/metrics`. Env var overrides the DB allowlist and locks out the API from changing the value. When empty the endpoint is unreachable from any address. |

### Network limits

| Variable | Default | Description |
|---|---|---|
| `KESTREL_MAX_CONNECTIONS` | `10000` | Maximum number of concurrent open TCP connections Kestrel accepts. Prevents connection-table exhaustion under a slow-client (slowloris) flood. Set `0` to remove the limit (not recommended on constrained hosts). Increase for high-traffic deployments with many simultaneous clients. |

### Background write queues

The activity, download-count and usage-event writers buffer DB inserts off the hot path via bounded in-process channels. Watch `dependably.activity_writer.dropped`, `dependably.download_count_writer.dropped` and `dependably.usage_events.dropped` (OTel counters) to detect sustained writer backpressure; a rising value means the drainer is falling behind the ingest rate and rows are being shed.

| Variable | Default | Description |
|---|---|---|
| `ACTIVITY_WRITER_QUEUE_CAPACITY` | `50000` | Bounded-channel capacity for the async activity-row writer. At 200 RPS the default gives ~250 s of runway before the channel saturates and rows are shed. Raise for sustained high-burst environments; each slot holds ~600 bytes. |
| `DOWNLOAD_COUNT_WRITER_QUEUE_CAPACITY` | `50000` | Bounded-channel capacity for the async download-count increment writer. Same sizing guidance as `ACTIVITY_WRITER_QUEUE_CAPACITY`. |
| `USAGE_WRITER_QUEUE_CAPACITY` | `100000` | Bounded-channel capacity for the async usage-event writer that feeds `usage_events`. Unlike the two writers above this one is not best-effort — a usage event is billing data — so when the channel is full a request waits up to 5 s for room (after its response body has been sent) before the event is shed and counted on `dependably.usage_events.dropped`. Shedding only ever undercounts. A value that is not a positive integer falls back to the default. |

### Usage metering

The usage rollup, snapshot and reconciliation jobs are scheduled with standard 5-field cron expressions evaluated in UTC. An unparseable value stops the instance rather than silently disabling the job; disable a job by name with `DISABLE_BACKGROUND_JOBS` (`usage-rollup-hourly`, `usage-rollup-daily`, `usage-storage-snapshot`, `usage-reconcile-weekly`) instead. Edge nodes never run them.

| Variable | Default | Description |
|---|---|---|
| `USAGE_ROLLUP_HOURLY_SCHEDULE` | `10 * * * *` | Cron schedule for the hourly rollup that recomputes `usage_hourly` from `usage_events` (ten past the hour, so the hour it closes has fully landed) and then recomputes every capped org's usage posture, so an egress cap trips within one pass of the usage that crossed it. Each tick recomputes from the last successful run's watermark, minus a safety margin and looking back at most seven days, so a missed run is caught up on the next one. |
| `USAGE_ROLLUP_DAILY_SCHEDULE` | `40 0 * * *` | Cron schedule for the daily rollup that recomputes `usage_daily`'s egress meters from `usage_hourly` for yesterday and today (00:40 UTC, after the hourly job has closed the prior day's last hour). It re-derives `usage_hourly` for those two days first, so a correct daily bucket does not depend on the hourly job having run. |
| `USAGE_STORAGE_SNAPSHOT_SCHEDULE` | `5 0 * * *` | Cron schedule for the daily capture of every org's storage into `storage_snapshot` (00:05 UTC), which the `storage_bytes` and `artifact_count` caps read. If yesterday was never captured, this pass catches up that one day using today's composition; it never recaptures a day that already has a snapshot. |
| `USAGE_RECONCILE_SCHEDULE` | `0 2 * * 1` | Cron schedule for the weekly integrity check (Monday 02:00 UTC): for each org, meter and complete UTC day in the last seven, `usage_daily` must match a fresh recompute straight from `usage_events` within tolerance, and per storage plane the bytes the blob store holds must match what the metadata records. Either drift fails the pass with one exception naming everything found. |

### Rate limiting

All limiters are per-token (download/push), per-source-IP (login/anonymous/metadata) or, for the optional tenant budget, per-tenant. Defaults are sized for a single developer's worst burst; increase for larger fleets or stricter abuse budgets.

| Variable | Default | Description |
|---|---|---|
| `DOWNLOAD_RATE_LIMIT_PERMITS` | `1000` | Sliding-window permits per second per token/IP for package downloads. |
| `DOWNLOAD_RATE_LIMIT_QUEUE` | `500` | Queue depth for the download limiter. Requests that exceed the window are queued up to this depth before returning `429`. |
| `PUSH_RATE_LIMIT_PERMITS` | `20` | Sliding-window permits per second per token for package publish. |
| `PUSH_RATE_LIMIT_QUEUE` | `100` | Queue depth for the push limiter. Requests that exceed the window are queued up to this depth before returning `429`. A publish client bursts structurally — an OCI push spends three requests per layer and runs several layers concurrently — and OCI clients do not honour `Retry-After` on a write, so a rejected request aborts the whole push. Set to `0` only to restore hard rejection. |
| `LOGIN_RATE_LIMIT_PERMITS` | `10` | Fixed-window permits per minute per IP for the login endpoint. Honoured by both the in-process limiter (standalone) and the Redis-backed limiter (`DEPENDABLY_DEPLOYMENT_MODE=ha`); the window itself (one minute) is not configurable in either mode. |
| `TOKEN_CREATE_RATE_LIMIT_PERMITS` | `60` | Fixed-window permits per hour per IP for token-creation endpoints. Honoured by both the in-process limiter (standalone) and the Redis-backed limiter (`DEPENDABLY_DEPLOYMENT_MODE=ha`); the window itself (one hour) is not configurable in either mode. |
| `INVITE_RATE_LIMIT_PERMITS` | `20` | Fixed-window permits per hour per IP for invite and sensitive-config write endpoints (member invites, instance email/Slack config, alert settings). Honoured by both the in-process limiter (standalone) and the Redis-backed limiter (`DEPENDABLY_DEPLOYMENT_MODE=ha`); the window itself (one hour) is not configurable in either mode. |
| `ANON_RATE_LIMIT_PERMITS` | `120` | Fixed-window permits per minute per IP for unauthenticated probe endpoints (`/health`, `/ready`, `/version`, `/api/v1/bootstrap`, `/api/v1/auth/methods`, `/api/v1/licenses`). |
| `SECRETS_VERIFY_RATE_LIMIT_PERMITS` | `6` | Sliding-window permits per minute per caller for the stored-secret verification endpoints (`/api/v1/system/secrets/verify`, `/api/v1/instance/secrets/verify`). Queue depth is `0`. Non-positive or non-numeric values fall back to the default. |
| `IMPORT_RATE_LIMIT_PERMITS` | `5` | Sliding-window permits per minute per token for bulk import requests. Queue depth is `0` (burst is rejected immediately). |
| `SBOM_UPLOAD_RATE_LIMIT_PERMITS` | `30` | Sliding-window permits per minute per token for the SBOM/VEX/SARIF upload endpoints. Deliberately above `IMPORT_RATE_LIMIT_PERMITS`: a CI run for a mono-repo pushes one document per module per kind and would `429` partway through at the import budget. Queue depth is `0` (burst is rejected immediately, with `Retry-After`). |
| `RESCAN_RATE_LIMIT_PERMITS` | `20` | Sliding-window permits per minute per caller (token hash → user sub → IP, same precedence as the management default) for the on-demand vulnerability rescan endpoint. The endpoint's own cooldown is per-package, so this bounds a caller fanning out across many distinct packages instead. Queue depth is `0` (burst is rejected immediately). |
| `USAGE_REPORT_RATE_LIMIT_PERMITS` | `30` | Sliding-window permits per minute per caller (token hash → user sub → IP, same precedence as the management default) for the apex fleet-usage report endpoints (`GET /api/v1/system/usage`, `/usage.csv`, `/tenants/{slug}/usage`). The CSV export materializes up to 50,000 rows per request, so this bounds how often a caller can trigger it. Queue depth is `0` (burst is rejected immediately). |
| `MANAGEMENT_RATE_LIMIT_PERMITS` | `300` | Sliding-window permits per minute per principal for authenticated management endpoints (`/api/v1/*`) not covered by a more specific policy. `/api/v1/docs/` is exempt. |
| `METADATA_RATE_LIMIT_PERMITS` | `500` | Sliding-window permits per second per source IP for metadata GET endpoints (npm packument, PyPI simple index, NuGet registration). |
| `METADATA_RATE_LIMIT_QUEUE` | `100` | Queue depth for the metadata rate limiter. Short bursts are absorbed; sustained floods return `429` once the queue fills. |
| `PROTOCOL_DEFAULT_RATE_LIMIT_PERMITS` | `300` | Sliding-window permits per minute per source IP for the default-deny backstop applied by the global limiter to any protocol route that declares no explicit rate-limit policy. A route needing more throughput carries an explicit `download`/`metadata` policy; this only bounds otherwise-unmetered routes so a forgotten policy is never entirely unlimited. |
| `TENANT_RATE_LIMIT_PERMITS` | — (off) | Sliding-window permits per second per tenant for protocol-plane requests, shared by every token and source address in the org. Only requests the tenant serves as its own traffic are counted: any request while Settings → Anonymous pull is on, otherwise only requests carrying a credential of that tenant. A request the tenant refuses for lack of its own credential (none, an invalid one, or another tenant's) counts against the per-IP limits only, so anonymous traffic cannot exhaust the tenant's budget. Chained after the per-caller limits, so a request must pass both. Bounds one org's aggregate rate however it spreads the load. Unset, `0` or an unparseable value switches it off. Per replica, like `download` and `push`. The management plane (`/api/v1/*`) and the health, readiness, metrics and version probes are never counted. |
| `TENANT_RATE_LIMIT_QUEUE` | `100` | Queue depth for the per-tenant budget. Requests over the budget wait up to this depth before returning `429`. |
| `TENANT_THROTTLED_RATE_LIMIT_PERMITS` | `10` | Sliding-window permits per second for a tenant whose usage posture is `downloads_throttled` (see [Usage caps](#usage-caps)). Replaces `TENANT_RATE_LIMIT_PERMITS` for that tenant and applies whether or not the budget is on. Counts the same requests: those the tenant serves as its own traffic, never a request it refuses for lack of its own credential. Always on: a value that is not a positive number falls back to the default. |
| `TENANT_THROTTLED_RATE_LIMIT_QUEUE` | `20` | Queue depth for the throttled tenant budget. A short burst waits for a permit instead of failing at once, which is what makes the posture a throttle rather than a refusal. |
| `RATE_LIMIT_REDIS_FAILURE_MODE` | `open` | What the Redis-backed abuse-prevention limiters (`login`, `invite`, `token-create`) do when Redis cannot be reached, or replies with something the limiter cannot parse, and there is no counter to decide with. `open` grants the request — a Redis outage does not lock every user out, at the cost of running with no login rate limiting for its duration. `closed` denies with `429` instead (`Retry-After` = the policy's window length), keeping the abuse budget enforced through the outage at the cost of refusing legitimate logins. Either way every such decision is logged at `Warning` and counted on `dependably.rate_limit.backend_unavailable` (attributes `policy`, `decision`, and `cause` — `connection` when Redis could not be reached, `malformed_reply` when it replied but not in the shape the limiter's script expects) — alert on that counter: under `open` it is the only signal that login rate limiting is currently switched off. Applies only to the Redis-backed limiters; the in-process limiters have no such failure mode. Any value other than `open` or `closed` fails startup rather than silently resolving to the permissive default. |
| `RATE_LIMIT_IPV6_PREFIX` | `64` | IPv6 network prefix (bits, `1`–`128`) that per-IP rate-limit partition keys collapse to. A routed `/64` is the smallest per-subscriber allocation, so keying below it lets one attacker mint a fresh budget per source address. IPv4 always partitions at the full `/32`; audit `source_ip` fields always record the full address regardless of this setting. |
| `ACCOUNT_SEND_MAX_PER_WINDOW` | `5` | Account-targeted transactional emails (today: the self-serve password-reset link) permitted per **target account** per window, independent of source IP. Every per-IP limiter is blind to who the mail is addressed to, so a distributed attacker can mail-bomb one mailbox from many prefixes without ever tripping one; this budget is what stops that. Raising it weakens the mail-bomb defense; lowering it lets an attacker deny a specific user their reset link for longer. |
| `ACCOUNT_SEND_WINDOW_MINUTES` | `60` | Window length for `ACCOUNT_SEND_MAX_PER_WINDOW`. The budget restarts once a window elapses, so an account can be held down for at most one window past the attacker's last request. |
| `METADATA_REBUILD_CONCURRENCY` | `8` | Maximum number of simultaneous cache-MISS metadata rebuilds (upstream fetches that buffer a full response). Limits peak in-flight memory allocation. Cache HITs are unaffected. |

---

## Blob storage backends

**Local (default)**

```bash
STORAGE_BACKEND=local
LOCAL_STORAGE_PATH=/data/blobs
```

**S3**

```bash
STORAGE_BACKEND=s3
S3_BUCKET=my-dependably-bucket
S3_REGION=us-east-1
# S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com   # S3-compatible services only
# S3_FORCE_PATH_STYLE=true                                   # required by R2 and MinIO
# AWS credentials via standard SDK chain (env vars, instance role, etc.)
```

The credential needs `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on the bucket's objects,
`s3:ListBucket` on the bucket, and `s3:AbortMultipartUpload` on its objects. A body whose length is
not known in advance, such as an OCI blob fetched through the proxy, is uploaded in 8 MiB parts
(multipart upload), and a failed upload is aborted so its parts are not left behind. A process that
dies mid-upload cannot abort it, so also give the bucket an `AbortIncompleteMultipartUpload`
lifecycle rule (seven days is plenty).

**Azure Blob Storage**

```bash
STORAGE_BACKEND=azure
AZURE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=..."
AZURE_CONTAINER=dependably-blobs
```

## Presigned reads

With `STORAGE_PRESIGNED_READS=true`, an artefact download can be answered with a `307 Temporary Redirect` (a `302 Found` for apk) to a short-lived signed URL instead of being streamed through Dependably. The client fetches the bytes straight from the object store, which takes the transfer off the application tier. It is a throughput option, not a different access decision: every check the streaming path runs — authentication, capability, tenancy, claim state, the block gate — has already passed before a URL is signed, and a request that any of them refuses gets the same refusal it always did, with no URL. Those checks run once, at the moment the URL is minted, and nothing revokes a URL afterwards: a URL minted before an operator block, a new advisory or a claim change keeps working until it expires, so `STORAGE_PRESIGNED_READ_TTL_SECONDS` (default `60`, at most `900`) bounds how long a block takes to fully apply to redirected downloads. A request made after the block gets the refusal, with no URL.

**Which downloads redirect.** Only immutable artefacts, and only in the ecosystems listed in `STORAGE_PRESIGNED_READ_ECOSYSTEMS` (default `oci`):

| Ecosystem | Redirected | Always streamed |
|---|---|---|
| `oci` | Blob `GET` by digest (layers, configs) | Manifests, tag lists, ranged blob reads |
| `npm` | Tarballs, on both the `/npm/tarballs/…` and conventional `/{pkg}/-/{file}` paths | Packuments, dist-tags, search |
| `pypi` | Distribution files (wheels, sdists), including the CDN-shaped `/packages/{h1}/{h2}/{sha256}/{file}` path | Simple index, JSON API |
| `nuget` | `.nupkg` (and other files) from the flat container | Service index, registration, search, version lists, symbol downloads |
| `maven` | Release jars, POMs, and other release files | `maven-metadata.xml`, checksum sidecars (rendered from stored digests), every SNAPSHOT file — the `-SNAPSHOT` name is an alias that moves |
| `rpm` | `.rpm` packages | `repodata/` and the signing key |
| `go` | Module `.zip` | `@v/list`, `@latest`, `.info`, `.mod`, the checksum-database passthrough |
| `cargo` | `.crate` downloads | Sparse index, `config.json`, API responses |
| `apk` | `.apk` packages | `APKINDEX.tar.gz` and other index files |
| `terraform` | Provider archives (`.zip`) | Version index and version documents |
| `hex` | Package tarballs | Signed registry resources, documentation tarballs, the `/hex/api/` plane |

Within a listed ecosystem a download still streams when: the request is a `HEAD` or carries a `Range` header; the artefact is a cache miss (the first fetch streams through while it is verified and cached); the metadata row records no size for the object (a redirect is metered by that size, so an unknown size would be unmetered); the backend cannot sign; or the object is missing from the store, in which case the request falls through exactly as a streamed read would.

**What the redirect carries.** `Cache-Control: private, no-store` — the response body is a bearer credential, so no proxy or CDN may cache it, even though the object it points at is immutable. The URL lives for `STORAGE_PRESIGNED_READ_TTL_SECONDS`.

**Tracking and metering.** Download counts, activity rows, and cache-access tracking are recorded exactly as they are for a streamed read. Each redirect emits one usage event on the `egress_bytes` meter with `delivery = redirect` and the object's full recorded size. What a redirect cannot observe is whether the client then completed the transfer, or replayed the URL within its lifetime; the short TTL bounds that, and it is why the feature is off by default.

**Client compatibility.** A registry redirect is standard HTTP, but each client follows it with its own HTTP stack. A client that keeps the `Authorization` header it sent to Dependably and sends it on to the signed URL breaks the download: the URL already carries its own signature, and AWS S3 refuses a request that carries both with `400`. Only enable an ecosystem once its clients have been checked against your deployment.

Except for containerd and Podman, which carry over an earlier check that was not repeated against the dual-authentication store, these results come from a clean install run twice per client, the second time against a warm cache so that the download redirected. They used the default `store` signer on an S3-compatible store set up to refuse dual authentication the way AWS S3 does. One version of each client was tested unless more are listed; other versions may behave differently.

| Client | Version tested | Auth to Dependably | Result |
|---|---|---|---|
| Docker (`docker pull`) | dockerd 28.5.2 | Registry login | Verified |
| containerd (`ctr`, `nerdctl`, Kubernetes) | Not recorded | Registry login | Verified |
| Podman | Not recorded | Registry login | Verified |
| npm | 12.0.1, 10.9.9 | Bearer | Verified |
| pnpm | 9.15.0 | Bearer | Verified |
| Yarn (Berry) | 4.5.0 | Bearer | Verified |
| Yarn classic | 1.22.22 | Bearer (`always-auth=true`) | **Fails.** Re-sends `Authorization` to the redirect target, which refuses it with `400` |
| pip | 26.1.2, 25.0.1 | Basic | Verified for uploaded files (see the note below) |
| uv | 0.7.15, 0.9.30 | Basic | Verified for uploaded files |
| Poetry | 2.1.3 | Basic | Verified for uploaded files |
| `dotnet` / NuGet | .NET SDK 10.0.401 (NuGet 7.9.0) | Basic | Verified. `nuget.exe` was not tested |
| Maven | 3.9.16 | Basic | Verified |
| Gradle | 8.14.5 | Basic (preemptive) | Verified |
| dnf | dnf 4.22.0, dnf5 5.2.18 | Basic | Verified. EL7 `yum` was not tested; on Fedora and EL8+, `yum` is dnf |
| `go` | 1.23.12 | Basic (`.netrc`) | Verified |
| Cargo | 1.98.1 | Registry token | Follows the redirect when `config.json` carries `"auth-required": true`, verified with that field injected by a test proxy; not yet re-tested against a Dependably build that sends it. Dependably now sends it whenever anonymous pull is off; without it, Cargo sends no token with the download and gets `401` before any redirect |
| apk | apk-tools 2.14.4, 2.14.10, 3.0.7 | Basic (URL userinfo) | apk-tools does not follow a `307` at all. Dependably answers apk downloads with a `302` instead, which apk-tools follows without sending the credential on, according to a minimal-server test. Not yet re-tested against Dependably |
| Terraform | 1.14.9 | Basic (URL userinfo in `network_mirror`) | Verified |
| OpenTofu | 1.10.10 | Basic (URL userinfo) | Verified |
| Mix (Hex) | Hex 2.5.1, Elixir 1.18.4 | API key | **Fails.** Re-sends `authorization` to the redirect target, which refuses it with `400` |
| rebar3 | 3.27.0 (OTP 27) | API key | Verified |

- **Yarn classic and Mix.** The `npm` entry in `STORAGE_PRESIGNED_READ_ECOSYSTEMS` covers every npm client, and `hex` covers both Mix and rebar3. With the `store` signer, leave `npm` off the list if your users run Yarn 1.x, and leave `hex` off if they run Mix. With the `cloudfront` signer these clients are expected to work, as long as the distribution's cache policy does not forward the viewer's `Authorization` header: the header then never reaches the bucket, and origin access control signs the request to the bucket itself. This has not been verified.
- **Proxied PyPI files.** On an object-store backend, proxied PyPI files fetched before this release have no recorded size, so they keep streaming until they are evicted and fetched again. Files fetched from this release on record their size and redirect like uploaded ones.
- **apk status code.** apk is the only ecosystem answered with `302 Found` rather than `307 Temporary Redirect`. Only `GET` requests redirect, and a `GET` stays a `GET` under either status, so the two mean the same thing here.
- **Testing in a lab.** MinIO on its own is not a faithful stand-in for AWS S3 here. It refuses a signed URL that arrives with `Authorization: Bearer`, but it accepts one that arrives with `Basic` credentials or a bare token (the style Hex and Cargo use), where AWS S3 answers `400`. A lab test against plain MinIO misses those clients. Put a proxy in front of MinIO that refuses any request carrying both a query signature and an `Authorization` header, or test against AWS S3.

### Signing with CloudFront

**Storage requirement.** The CloudFront signer needs both storage tiers to be one S3 store: `STORAGE_BACKEND=s3` and no `_CACHE` / `_REGISTRY` storage overrides. A signed URL names one distribution whose origin is one bucket, but the serve paths read proxied bytes from the cache tier and published bytes from the registry tier, so with split tiers a URL could point at a bucket the distribution does not serve — and with a `local` or `azure` backend there is no S3 object behind it at all. Startup refuses either layout rather than hand clients URLs that fail at the edge.

With `STORAGE_PRESIGNED_READ_SIGNER=cloudfront`, redirects point at a CloudFront distribution instead of the bucket, using CloudFront signed URLs with a canned policy (the URL carries `Expires`, `Signature`, and `Key-Pair-Id`; the policy restricts it to that one object until `STORAGE_PRESIGNED_READ_TTL_SECONDS` from the moment it is signed). Before any URL is signed — by CloudFront or by the store — the object's existence is checked once, so a missing object falls through instead of producing a URL that fails at the edge, and a redirected read costs one existence check against the bucket, not two.

Which path an object is signed under depends on whether it is **public** or **private**. Only the cached prefix can be held at a CloudFront edge, and only public objects are signed under it. An object is public only when both of these hold:

1. Its metadata row records it as proxied from an upstream, not uploaded. The row decides, never the storage tier or key prefix, because an uploaded OCI layer and a proxied layer with the same digest share one key.
2. The org that requested it has at least one upstream configured for that ecosystem (Settings → Proxy), and every one of them is credential-free. A credential-free upstream has auth type `anonymous`, or `dockerhub_token_exchange` with no username (Docker Hub's anonymous pull token). It stores no username or secret, and its URL has no `user:pass@` part and no query string.
3. The org has no recorded credentialed upstream for that ecosystem. From this release on, adding one records the org and ecosystem permanently, so deleting the upstream, or replacing it with an anonymous one, does not make the objects it fetched edge-cacheable. Once recorded, that org's proxied objects for that ecosystem stay private: they are signed under the uncached prefix, or by the object store. There is deliberately no setting or API to clear the record; it goes only when the org is deleted.

   For upstreams added before this release, the record is built at startup from two sources: the credentialed upstreams that still exist, and the `upstream_registry_added` audit events still in `audit_log`. The audit events cover upstreams that have since been deleted. The audit log only reaches back so far. A credentialed upstream that was deleted before this release is not known if its audit event is older than `AUDIT_LOG_RETENTION_DAYS`, or if the event's detail was cleared (after `AUDIT_LOG_PII_DAYS`, or by removing the member who added it). If an org ever pulled through a credentialed upstream that has since been deleted, delete that org's cached proxied objects for the ecosystem before you enable the CloudFront signer, or leave the signer off.

Everything else is private and is never signed under the cached prefix. That covers uploaded objects. It also covers proxied objects when the org has any `basic`, `bearer`, or `aws_ecr` upstream for the ecosystem, when an auth type is not recognized, when the org has ever had a credentialed upstream for the ecosystem, and when no upstream is left for the ecosystem. The rule applies to the whole ecosystem, not the upstream that served the object, because nothing records which upstream supplied an org's copy. One private OCI registry with Basic auth therefore makes every proxied image layer for that org private, Docker Hub layers included. A proxied object is also private when the check cannot be completed: no tenant on the request, a database error, or an edge node, whose upstream is its master. The check reads the upstream table on every redirect and caches nothing, so a credentialed upstream takes effect on every instance as soon as it is saved.

| Object | Signed as |
|---|---|
| Public: proxied, and every upstream for the ecosystem is credential-free | `{CLOUDFRONT_URL_BASE}/{CLOUDFRONT_CACHED_PATH_PREFIX}/{key}` |
| Private, `CLOUDFRONT_UNCACHED_PATH_PREFIX` set | `{CLOUDFRONT_URL_BASE}/{CLOUDFRONT_UNCACHED_PATH_PREFIX}/{key}` |
| Private, `CLOUDFRONT_UNCACHED_PATH_PREFIX` unset (default) | Not through CloudFront: signed by the object store, or streamed if the store cannot sign |

The rule sees only the upstream configuration. An upstream that asks for no credentials but admits only your network, for example by an IP allowlist, looks public to it, and so does one whose credential is written into the URL path. Configure such an upstream with its real auth type, or keep the CloudFront signer off.

The distribution needs one behaviour per prefix, each restricted to the trusted key group that holds `CLOUDFRONT_KEY_PAIR_ID`, with an origin that serves the object at `{key}` (for example an S3 origin with origin access control, and a CloudFront Function that strips the prefix). The uncached prefix's behaviour must use a caching-disabled policy, so a private artefact is never held at the edge. The cached prefix's behaviour may cache: a URL is only signed after the block gate passes and stops working when it expires, so edge caching does not widen who can read an object. Keep its edge TTL finite, though — Go, Cargo, apk, Terraform, and Hex store proxied bytes under a coordinate key rather than a content hash, so an evicted and re-fetched artefact can land under the same key.

---

## Tokens

Two token types are available per org:

- **User tokens** — tied to a user account, appear in audit logs with the user's identity
- **Service tokens** — named machine tokens with no user association, ideal for pipelines

Both carry an explicit **capability** subset chosen at creation — fine-grained permission strings like `read:artifact`, `publish:npm`, or the family wildcard `publish:*` — rather than a coarse scope. A token can only be minted with capabilities the caller's own role already grants (no privilege escalation); a mint request asking for more returns 400. At request time, a token used against a route requiring a capability it wasn't minted with returns 403, not 401. Capabilities are the single source of truth for permission checks. Tokens are stored as SHA-256 hashes; the raw value is shown only once on creation.

Which capabilities a role can grant to a token it mints follows the role→capability mapping below (see [Multitenancy](#multitenancy) for the full role list): `member` gets read-only capabilities, `admin` adds publish/import/yank and tenant:configure, `owner` adds tenant:admin, and `auditor` is limited to audit-read.

---

## System API tokens

**Multi mode only.** A tenant token (above) cannot reach `/api/v1/system/*` — the apex operator plane exists only in `DEPLOYMENT_MODE=multi`, so a system API token is unusable in `single`, `header`, or `bound` mode by design. Where it applies, a system admin logs in at the apex and mints a token (System console → Tokens, or `POST /api/v1/system/tokens`) so CI, Terraform, or a provisioning script can create and manage tenants without an interactive session.

Reach is fixed, not chosen at mint time — a system token authenticates exactly eight actions:

- `GET /api/v1/system/tenants`
- `POST /api/v1/system/tenants`
- `DELETE /api/v1/system/tenants/{slug}`
- `PATCH /api/v1/system/tenants/{slug}/storage-quota`
- `PATCH /api/v1/system/tenants/{slug}/status`
- `PATCH /api/v1/system/tenants/{slug}/restore`
- `GET /api/v1/system/tenants/{slug}/usage-limits`
- `PATCH /api/v1/system/tenants/{slug}/usage-limits`

Every other `/api/v1/system/*` action — admin management, instance settings, audit, and minting a token itself — stays on the interactive JWT session; a system token presented there gets 401. A system token also cannot mint another token: `POST /api/v1/system/tokens` requires a session.

Each token is owned by the admin who minted it and carries a required expiry, at most 365 days out. Ownership drives three cascades:

- Deleting the owning admin deletes their tokens (FK cascade).
- Disabling or locking the owning admin's account stops their tokens from resolving on the very next request — there is no cache to wait out.
- An operator-initiated password reset on the owner (`POST /api/v1/system/admins/{id}/password-reset`) revokes their tokens too, the same compromise-response posture as the owner's own outstanding sessions. The owner's own self-service password change (`POST /api/v1/system/me/password`) does not — that is a routine rotation, not a compromise response.

Any system admin can list or revoke any token, not just their own.

```bash
# Mint a token as a logged-in system admin (session cookie in $COOKIE):
curl -s -b "$COOKIE" -H "Content-Type: application/json" \
  -X POST "https://<apex>/api/v1/system/tokens" \
  -d '{"name":"terraform-provisioning","expiresAt":"2027-01-01T00:00:00Z"}'
# => { "token": "dpsys_...", "record": { "id": "...", "name": "terraform-provisioning", ... } }

# Use the returned token to provision a tenant:
curl -s -H "Authorization: Bearer dpsys_..." -H "Content-Type: application/json" \
  -X POST "https://<apex>/api/v1/system/tenants" \
  -d '{"slug":"acme","ownerEmail":"owner@acme.example"}'
```

---

## Recovering when no system admin is active

**Multi and header modes.** The API refuses to lock or disable the last active system admin
(`409`, reason `last_active_admin`), even when two admins act at the same moment, and only an
admin who is already disabled can be deleted. An instance can still end up with no admin who can
sign in: a status written straight into the database, a restore from an old backup, or every
remaining admin losing their password or authenticator.

Nothing in Dependably recreates an admin on an existing instance. The `FIRST_BOOT_SYSTEM_ADMIN_*`
variables are read only when the database holds no users, system admins or organizations, so
setting them later does nothing, and there is no command-line tool or environment variable for
this. Recovery is a direct database edit, which you can make while the server is running.

1. **Back up the database first.**
2. **Connect to it.** For SQLite, open the file named by `DB_PATH` (default `/data/dependably.db`)
   with the `sqlite3` command-line tool. The image does not include it, so run it on the host
   against the mounted volume, or in a throwaway container that mounts the same volume. For
   Postgres, connect with `psql` as the role in `DB_CONNECTION_STRING`. That role owns the tables
   and is not subject to row-level security; `DB_ROW_LEVEL_SECURITY_ROLE` is.
3. **Pick the admin to bring back:**

   ```sql
   SELECT id, email, account_status, mfa_enabled FROM system_admins ORDER BY created_at;
   ```

4. **Re-activate them.** This is what the API does on re-activation: it raises `token_version` and
   replaces `security_stamp`, so no session issued before the change works, and it forgets the
   admin's remembered devices, so their next sign-in asks for the second factor. Replace the email
   address in both statements.

   SQLite:

   ```sql
   BEGIN;
   UPDATE system_admins
   SET account_status = 'active',
       token_version  = token_version + 1,
       security_stamp = lower(hex(randomblob(16)))
   WHERE lower(email) = lower('ops@example.com');
   DELETE FROM mfa_trusted_devices
   WHERE realm = 'system'
     AND user_id = (SELECT id FROM system_admins WHERE lower(email) = lower('ops@example.com'));
   COMMIT;
   ```

   Postgres:

   ```sql
   BEGIN;
   UPDATE system_admins
   SET account_status = 'active',
       token_version  = token_version + 1,
       security_stamp = gen_random_uuid()::text
   WHERE lower(email) = lower('ops@example.com');
   DELETE FROM mfa_trusted_devices
   WHERE realm = 'system'
     AND user_id = (SELECT id FROM system_admins WHERE lower(email) = lower('ops@example.com'));
   COMMIT;
   ```

   The `UPDATE` must report one row. The change takes effect on the next sign-in; no restart is
   needed, because the server does not cache anything for an admin who is not active.

5. **If nobody knows that admin's password**, set a temporary one in the same session. Generate a
   bcrypt hash on any machine, for example `htpasswd -nbBC 12 "" 'a-long-temporary-password' | tr -d ':\n'`
   (from `apache2-utils` or `httpd-tools`), then store it and force a change at the next sign-in.
   The statement is the same on both engines:

   ```sql
   UPDATE system_admins
   SET password_hash = '<bcrypt hash>', must_change_password = 1
   WHERE lower(email) = lower('ops@example.com');
   ```

6. **If that admin has also lost their authenticator and recovery codes**, clear their MFA so they
   can enrol again after signing in. This is the same last resort described for
   `system_admin_totp_key` under [Verifying stored secrets](#verifying-stored-secrets):

   ```sql
   UPDATE system_admins
   SET mfa_enabled = 0, mfa_authenticator_key = NULL, mfa_recovery_codes = NULL
   WHERE lower(email) = lower('ops@example.com');
   ```

If sign-in is still refused after this, the email address may be locked out by failed sign-in
attempts; the lockout lifts after 15 minutes. Once the admin is back in, review the other admins
from the System console, and check the system audit log for how the instance lost its last active
admin.

---

## Usage caps

**Multi mode only**, like the rest of the operator plane. A system admin, or a control plane holding a [system API token](#system-api-tokens), can cap a tenant's usage per meter. Caps are plain quantities in each meter's own unit. Community stores the numbers and enforces them; it does not price anything or decide which meters are billed.

| Meter | Unit | Measured as |
|---|---|---|
| `egress_bytes` | bytes | Artefact downloads since the start of the current UTC month, including redirected downloads |
| `egress_metadata_bytes` | bytes | Metadata responses (packuments, indexes, tag lists) since the start of the current UTC month |
| `storage_bytes` | bytes | Billable uploaded storage in the latest daily storage snapshot. This is not the proxy-cache-inclusive figure `storage_quota_bytes` checks |
| `artifact_count` | artefacts | Uploaded package versions plus uploaded OCI manifests in the latest daily storage snapshot |

Set or clear caps with `PATCH /api/v1/system/tenants/{slug}/usage-limits`. The body is a meter-to-cap map. A positive number sets that meter's cap, `null` clears it, and a meter you leave out keeps its current cap. Zero, a negative number or an unknown meter returns `422`, and nothing in that request is applied. `GET` on the same path returns the current caps and posture. Each change writes a `tenant.usage_limits_changed` audit row with the old and new caps.

Proxy-cache storage is measured and billed (`cache_storage_bytes` in `usage_daily`) but is not a cap meter: it has no row in `org_usage_caps`, and `PATCH .../usage-limits` returns `422` for it, the same as any other unknown meter. `storage_quota_bytes` — the 413 noisy-neighbour guard — remains the only limit on proxy-cache growth.

```bash
curl -s -H "Authorization: Bearer dpsys_..." -H "Content-Type: application/json" \
  -X PATCH "https://<apex>/api/v1/system/tenants/acme/usage-limits" \
  -d '{"caps":{"egress_bytes":500000000000,"artifact_count":null}}'
# => { "slug": "acme", "caps": { "egress_bytes": 500000000000 }, "defaultCaps": {},
#      "effectiveCaps": { "egress_bytes": 500000000000 }, "usagePosture": "normal" }
```

The [hourly usage rollup](#usage-metering) compares each capped tenant's usage with its caps and records one of three postures:

| Posture | When | Effect |
|---|---|---|
| `normal` | Every capped meter is under its cap, or the tenant has no caps (explicit or default) | None |
| `uploads_refused` | Any capped meter is at or over 100 % of its cap | Protocol-plane `POST`, `PUT` and `PATCH` get `402` (`403 DENIED` on `/v2/`). Downloads, `DELETE`, the management plane, npm's advisory lookup (the `POST` that `npm install` and `npm audit` send) and npm's unpublish prune (the `PUT …/-rev/{rev}` that `npm unpublish pkg@version` sends before its tarball `DELETE`) keep working |
| `downloads_throttled` | A capped egress meter is at or over 110 % of its cap | Uploads are refused as above, and the tenant's protocol-plane requests draw on the small [`TENANT_THROTTLED_RATE_LIMIT_PERMITS`](#rate-limiting) budget. Downloads slow down; they are not refused |

Nothing is deleted at any posture. `DELETE` stays open so a tenant at its storage or artefact cap can get back under it.

The tenant budgets are aggregate over the traffic the tenant serves as its own: every protocol request on the tenant's host while anonymous pull is on, otherwise only requests carrying one of that tenant's credentials, in any form its clients send (Bearer, Basic, the bare token Cargo and Hex send, or a NuGet API key). A request the tenant refuses for lack of its own credential never draws on them. Where a tenant allows anonymous pull, an anonymous client can use up a throttled tenant's budget and slow that tenant's own users.

A tenant with no caps is metered but never enforced, which is how a pilot runs. Clearing every cap returns the tenant to `normal` unless a default cap still applies.

Set `DEFAULT_USAGE_CAPS` to cap every tenant without a `PATCH` per tenant, for example `DEFAULT_USAGE_CAPS=egress_bytes=500000000000,artifact_count=10000`. A tenant inherits the default on each meter where it has no explicit cap, so a new tenant is capped from the moment it exists. An explicit cap always wins over the default, whether it is lower or higher. To exempt one tenant from a default, give it an explicit cap above anything it will reach, such as `9223372036854775807`. Clearing an explicit cap with `null` returns that meter to the default, not to uncapped.

The `GET` and `PATCH` responses show where each cap comes from. `caps` holds only the tenant's explicit caps, `defaultCaps` the instance defaults, and `effectiveCaps` the caps the posture is computed from: the explicit caps plus the default on every meter without one. A meter in `effectiveCaps` but not in `caps` is inherited.

With `DEFAULT_USAGE_CAPS` unset, nothing is inherited and a tenant with no explicit caps is not enforced. A malformed value stops startup instead of running uncapped. The value is read at startup, so a changed default applies to every tenant after a restart and the next hourly rollup, or at once for a tenant whose caps you `PATCH`.

The `PATCH` recomputes that tenant's posture before it responds and clears the replica's tenant cache, so raising or lifting a cap restores service on the next request to that replica. Other replicas pick it up within five seconds. Without a `PATCH`, the egress caps can trip up to an hour late, because they read the hourly rollup. The storage and artefact caps can trip up to a day late, because they read the daily snapshot. A tenant with no snapshot yet counts as zero on both.

Point `USAGE_CAP_INFO_URL` at the page that explains the cap to your tenants; see [Tenant limits](#tenant-limits).

---

## Multitenancy

Each org has independent package namespaces, its own member list with roles (`owner`, `admin`, `member`, `auditor`), per-ecosystem upload size limits, optional anonymous pull, and an optional PURL allowlist to restrict proxied packages. `owner` is the only role that holds `tenant:admin`, which gates owner-role assignment — inviting an owner, and changing or removing another member's role. `auditor` is a read-only role limited to audit-log access.

In **single mode** the org is the deployment, so instance-wide configuration (`/api/v1/instance/*` — settings, the SMTP transport, `/metrics` access, background-job status) is gated on `tenant:configure` and is therefore available to `admin` as well as `owner`. Those routes do not exist in multi-tenant mode, where instance configuration is a control-plane concern reached through the `system_admin` realm at `/api/v1/system/*`.

Registry URLs are ecosystem-path-only: `/simple/`, `/npm/`, `/nuget/v3/index.json`, `/maven/`, `/rpm/`. Tenancy is host-resolved — in `DEPLOYMENT_MODE=single` (default) the bare host serves the one org; in `DEPLOYMENT_MODE=multi` each org is a subdomain of the tenant domain, which is the apex host unless `TENANT_DOMAIN` is set (`my-org.tenantdomain/simple/` etc.). OCI is at `/v2/` per the Distribution Spec. A registry request on the apex host itself, or on a subdomain that names no organization, gets `404` (the OCI error envelope with `NAME_UNKNOWN` under `/v2/`); it is never served from another organization, even when it carries a valid token.

### Containing an incident in a tenant

**Multi mode only**, through the system API (or the System console). Suspending a tenant is the
containment step: it cuts off everyone who can act as the tenant, and the cut-off holds after the
tenant is restored.

1. **Suspend** the tenant: `PATCH /api/v1/system/tenants/{slug}/status` with
   `{ "status": "suspended" }`. Deleting it (`DELETE /api/v1/system/tenants/{slug}`) has the same
   effect on credentials.
2. **Investigate.** The operator audit log (`GET /api/v1/system/audit`) holds the
   `tenant.status_changed` (or `tenant.deleted`) entry, whose `revoked` field counts each kind of
   credential the suspension revoked.
3. **Restore** the tenant: set the status back to `active` (or `read_only`), or
   `PATCH /api/v1/system/tenants/{slug}/restore` after a delete.
4. **Re-issue credentials.** Members sign in again. Tenant admins issue new tokens for CI
   pipelines, package-manager configuration and edge nodes, and re-send any invites still needed.

What suspending (or deleting) a tenant does, in the same transaction as the status change:

| Credential | What happens | After the restore |
|---|---|---|
| Sessions (browser and API JWTs) | Ended | Members sign in again |
| Remembered devices | Forgotten | The next sign-in asks for the second factor |
| Personal access tokens and service tokens | Deleted | Gone for good; issue new ones |
| Unused password-reset and email-change links | Deleted | Request a new link |
| Pending invites | Deleted | Re-send the invite |
| Every request to the tenant, sign-in included | Refused with `423` while it is suspended (a deleted tenant answers `404`) | Accepted again |
| Webhook deliveries | Not delivered while it is suspended | Delivered for new events |

**Edge nodes stop syncing.** An edge's `EDGE_MASTER_TOKEN` is a service token in the tenant it
pulls from, so the suspension deletes it. After the restore, the edge serves only what it has
already cached until you mint a new reader service token in that tenant, set it as
`EDGE_MASTER_TOKEN` on the edge, and restart the edge.

Restoring the tenant runs the same cleanup again, so a tenant locked out some other way (an
`archived` or `deleting` status, or a direct database edit) does not get its old credentials back
either. Nothing can be issued while the tenant is suspended, so the restore only ever removes
credentials from before the suspension. Moving a tenant to or from `read_only` is not a lockout
and revokes nothing: its members keep signing in and its tokens keep pulling.

What suspension does not cover:

- **Passwords.** A member's password still works after the restore. If one may be compromised,
  reset it.
- **Presigned download URLs** already handed out stay valid until they expire, at most
  `STORAGE_PRESIGNED_READ_TTL_SECONDS` (default `60`, at most `900`). See
  [Presigned reads](#presigned-reads).
- **Content already cached on an edge node** stays servable from that edge.
- **Secrets the tenant holds for other systems**: upstream registry credentials, webhook signing
  secrets and SAML settings. These are not credentials to Dependably; rotate them at their source
  if they may have been exposed.
- **System API tokens** belong to system admins, not to the tenant, and are not affected.
- **Other replicas** of a multi-replica deployment keep serving the tenant's earlier status from
  their own caches for up to 5 seconds, and a service token's cached resolution for up to 1
  second.

---

## Proxy cache

On a cache miss, Dependably fetches from the configured upstream, verifies the SHA-256 checksum, stores the blob, and records the package as a proxy entry. Subsequent requests are served from the local blob store. Packages with a checksum mismatch are rejected and never stored.

Upstreams are per-org and DB-backed (the `upstream_registry` table) — the resolver is deliberately DB-only, with no `IConfiguration` fallback. They are managed per org from Settings → Proxy. The `<Eco>__Upstream` environment variables (below) only **seed the initial row** for newly created orgs; changing one on an existing install has no effect on that org's already-seeded upstream — update the row from Settings → Proxy instead.

### Large OCI layers behind a reverse proxy

The OCI blob proxy streams through: on a cache miss it mirrors upstream bytes to the pulling
client by the same pass that hashes and caches them, so the client starts receiving data at the
upstream's own time-to-first-byte rather than after the whole layer has landed. A reverse proxy in
front of Dependably therefore needs a read timeout that covers the **gap between bytes**, not the
duration of the whole transfer — `proxy_read_timeout`'s 60 s default is fine for a multi-gigabyte
layer that takes twenty minutes, because bytes keep arriving throughout.

Two bounds still apply to the transfer as a whole. `Oci__UpstreamHttpTimeout` (default 30 min)
caps the upstream fetch end to end — raise it if your link cannot pull your largest layer inside
it. And the cache tier needs transient room for roughly **twice** the layer, because the verified
staging entry is copied to its content-addressed key before being deleted.

A client that hangs up mid-layer does not cancel the fetch; the caching pass finishes, so its
retry is a cache hit. Such a request is logged at `Information` and answered `504`, not `500` —
if you see `500`s on `/v2/…/blobs/…`, they are not disconnects.

### NuGet symbol servers

A NuGet upstream can carry a **symbol-server base URL** (`upstream_registry.symbol_server_url`), which is what an SSQP miss falls through to. It is a separate field because a symbol server is a different host from the v3 index and cannot be derived from it: nuget.org's index is `https://api.nuget.org/v3/index.json`, its symbol server `https://symbols.nuget.org/download/symbols`.

- A nuget.org upstream is **seeded with that endpoint automatically**, both at creation and via a one-shot migration for pre-existing rows. Only the canonical nuget.org API hosts match — a private feed that mirrors nuget.org is not nuget.org, and guessing its symbol host would send debug-id lookups, which carry the PDB names of private code, to a third party.
- Every other upstream starts **empty, which disables symbol proxying for it**. Set it with `PUT /api/v1/upstream-registries/{id}/symbol-server` (requires `tenant:configure`); sending an empty value clears it again. The URL is validated exactly like an upstream base URL, including the plaintext-`http` opt-in.
- nuget.org publishes **no `.snupkg` download endpoint** — its service index carries `SymbolPackagePublish`, which is push-only. Symbol resolution against it is therefore SSQP-by-debug-id only, which is what the fall-through implements.
- The fall-through follows the org's proxy settings like every package route. With proxy passthrough off, the org air-gapped, or the PDB's name (less its `.pdb` extension) matching a reserved NuGet namespace, an SSQP miss answers `404` without asking any symbol server.

### Package lookup without an upstream

`GET /api/v1/lookup` with no `version` resolves the latest version from the org's upstream. When a standing setting rules that out, it answers `422` on `version` with a machine-readable `reason`; retrying does not help, so give a version instead. An upstream that was asked and failed to answer is an outage, not a setting, and answers `503`.

| `reason` | Cause |
|---|---|
| `name_reserved` | The name matches one of the org's reserved namespaces, so it is never looked up upstream. |
| `upstream_not_configured` | The org has no upstream registry for the ecosystem. |
| `passthrough_off` | The org turned proxy passthrough off, so its upstreams are not consulted. |

An air-gapped org or instance gets the same `422` without a `reason`. With a version given, a lookup in any of these states still answers from the advisory and licence checks, and lists the checks that needed upstream metadata in `unavailableChecks`.

---

## High-availability deployment

Multi-replica deployments require Redis (`DEPENDABLY_DEPLOYMENT_MODE=ha`, `REDIS_CONNECTION_STRING`). Redis backs distributed locking, rate-limit state (login / invite / token-create limiters), ASP.NET Core Data Protection key sharing, and the cross-replica rendered-metadata invalidation channel.

The sections below call out constraints that are silent data-loss or security risks when violated. Read these before running more than one instance.

### Load-balancer health checks — use `/ready`, gate on `/ready?strict=true`

Point the target group / readiness probe at `GET /ready`. It fails only on a **required** dependency (the metadata store by default) and reports shared-dependency failures as degradation instead, so an object-store or cache incident cannot deregister every replica at once — see [Health probes](#health-probes-health-ready) for the classification and how to override it with `READINESS_HARD_DEPENDENCIES`. `/ready` is also shutdown-aware: it turns 503 the moment `SIGTERM` lands, which is what lets `SHUTDOWN_PRESTOP_DELAY` drain a replica out of rotation before it stops accepting connections. `/health` carries no drain signal and should not be used for rotation.

Point deployment gating and alerting at `GET /ready?strict=true`, which still demands every dependency green.

### SQLite metadata store — do not share over NFS

`SqliteMetadataStore` opens a single SQLite file (configured via `DB_PATH`). SQLite uses file-system locking for its write-serialization guarantee. **Network file systems (NFS, CIFS/SMB, most distributed POSIX mounts) do not implement POSIX advisory locks correctly**, and SQLite's documentation explicitly states that its locking is unsupported over NFS. Running two or more Dependably instances pointed at the same SQLite file over NFS risks write-lock corruption, WAL file divergence, and silent data loss.

A startup guard enforces single-writer semantics on file-backed SQLite: each process claims a heartbeat lock (the `instance_lock` table), and a second process started against the same file **refuses to start** while the first is alive, naming the holder.

A fresh heartbeat on the row does not by itself prove the holder is alive — a predecessor that died ungracefully (SIGKILL, OOM, power loss) leaves the same evidence behind. So a fresh foreign holder is *watched* rather than rejected outright: startup polls the heartbeat and fails the moment it advances (a live peer), or takes the lock over once it has stayed frozen long enough to go stale (an orphaned row). The cost of an ungraceful predecessor is therefore a bounded startup delay — at most `INSTANCE_LOCK_STALE_SECONDS` — instead of a crash loop. The lock is released on graceful shutdown, so a clean restart waits for nothing. `DELETE FROM instance_lock` still short-circuits the wait when the holder is definitively gone. The guard does not run on Postgres (legitimately multi-writer).

**Do not:**
- Point multiple instances at a shared `DB_PATH` on an NFS/CIFS mount.
- Use SQLite (`DB_PROVIDER=sqlite`) in any multi-instance deployment.

**Do:**
- Use `DB_PROVIDER=postgres` with a shared Postgres connection string (`DB_CONNECTION_STRING`) for multi-instance deployments. Each instance connects to the same Postgres database; Postgres handles concurrent writers correctly.

An **existing standalone install already on SQLite** moves to Postgres in place with the `migrate-to-postgres` / `verify-postgres-migration` subcommands of the product image. The full procedure — quiescing writes via the instance lock, the per-type conversion rules, the verification pass to run before cutting over, and the rollback — is the SQLite-to-Postgres migration runbook in `dependably-enterprise`. The migration moves metadata only; the blob store is untouched, so point the new deployment at the same one.

### Local blob store — do not share LOCAL_STORAGE_PATH over NFS

`LocalBlobStore` reads and writes files under `LOCAL_STORAGE_PATH`. Atomic publish operations rely on `File.Move` for the final rename (which is atomic on a local POSIX filesystem). NFS does not guarantee atomic cross-directory renames, and cross-instance visibility of partial writes is undefined.

**Do not:**
- Mount the same `LOCAL_STORAGE_PATH` on an NFS volume and run more than one instance against it.

**Do:**
- Use `STORAGE_BACKEND=s3` (S3-compatible object store) or `STORAGE_BACKEND=azure` (Azure Blob Storage) for multi-instance deployments. Both backends are designed for concurrent multi-writer access. Refer to the [Blob storage backends](#blob-storage-backends) section for configuration.

### OCI chunked uploads — session affinity required

OCI clients push image layers via a two-step chunked upload: a `POST /v2/{name}/blobs/uploads/` creates a session UUID, then one or more `PATCH` requests append data to a local staging file on the replica that owns the session. The session row itself lives in the shared database, so a mis-routed `PATCH` still *resolves* the session — it is the staging file that is replica-local. **A `PATCH` routed to a replica that does not own the session is refused with `416 Requested Range Not Satisfiable`**, carrying a `Range` header with the offset the session is actually at. The upload is not destroyed: it stays resumable from that offset on the replica that owns it.

Configure your load balancer to pin `/v2/*/blobs/uploads/*` requests to the replica that issued the session UUID:

- **nginx**: use the `sticky` module with `hash $uri consistent;` or sticky-route on the UUID path segment.
- **Traefik**: use a sticky session with `rule: PathPrefix(`/v2/`) && PathRegexp(`/blobs/uploads/`)` and `sticky.cookie`.
- **HAProxy**: `balance uri depth 6` or `stick on path_sub(/blobs/uploads/) table …`

The affinity key is the upload UUID, which is the last path segment of the `Location` header returned by the initial `POST`. Manifest pushes (`PUT /v2/{name}/manifests/{tag}`) and blob pulls (`GET /v2/{name}/blobs/{digest}`) are stateless and need no affinity.

Set `REPLICA_HINT=true` (or `INSTANCE_ROLE=replica`) on each replica instance; Dependably logs a startup warning reminding operators that session affinity is required.

### In-process rate limiters — per-tenant limits are per-replica without Redis

The download, push, import, management-API, per-tenant (`TENANT_RATE_LIMIT_PERMITS`, `TENANT_THROTTLED_RATE_LIMIT_PERMITS`), and anonymous-probe rate limiters maintain their sliding-window counters in process memory on each replica. Without a shared backing store, each replica enforces the configured limit independently. A client that distributes requests across N replicas can exceed the nominal per-tenant limit by up to a factor of N before any single replica returns `429`.

The login, invite, and token-create limiters are Redis-backed when `REDIS_CONNECTION_STRING` is set (`DEPENDABLY_DEPLOYMENT_MODE=ha`), so those abuse-prevention limits hold across replicas in HA mode. When Redis cannot be reached these limiters have no counter to decide with; the request is resolved by [`RATE_LIMIT_REDIS_FAILURE_MODE`](#rate-limiting) (`open` by default — the request is granted, so login rate limiting is off for the duration of the outage) and the decision is logged at `Warning` and counted on `dependably.rate_limit.backend_unavailable`. Alert on that counter.

### Account lockout state in HA is Redis-resident

In standalone deployments the failed-login counters and lockout expiries live in the SQLite `login_attempts` table. In HA mode they live in Redis under TTL keys (`lockout:attempts:*`, `lockout:locked:*`) with no database mirror, so **anything that loses recent Redis writes — a flush, an eviction under `maxmemory`, or a failover to a replica behind on replication — resets the failed-attempt counters for every account and releases any active lockout.** Two operational consequences:

- Treat Redis availability and persistence as a security-relevant signal, not just an availability one. Run Redis with `maxmemory-policy noeviction` (or a policy that cannot evict these keys) so lockout state is never dropped to make room, and alert on failover and on `dependably.rate_limit.backend_unavailable`.
- A Redis outage does *not* silently bypass lockout. The lockout store lets its errors propagate and the login path does not catch them, so an attempt that cannot read or write lockout state aborts with a `500` before any session is issued — login fails closed even though the rate limiter defaults to failing open.

**The download and push limiters remain in-process even when Redis is configured.** These are per-second sliding-window limiters on the very hot path; adding Redis round-trips to every artefact download and every package push would increase latency on the path most sensitive to it. The practical risk in a typical multi-instance deployment is proportional to the number of replicas and the configured permit ceiling — two replicas at the default 1000 permits/sec per token gives an effective ceiling of ~2000 before both replicas 429 simultaneously.

Remediation options, in order of preference:

1. **Redis + sticky sessions (recommended for HA):** Set `REDIS_CONNECTION_STRING` and configure your load balancer to route each token/IP to a consistent replica (hash on the `Authorization` header or source IP). Sticky routing keeps the per-second sliding window accurate on the hot path without Redis round-trips; Redis covers the slower abuse paths (login, token-create, invite).
2. **Sticky sessions only:** If Redis is unavailable, sticky-route all traffic for a given token to a single replica. The in-process limiter on that replica then enforces the full configured limit.
3. **Reduce the per-replica permit ceiling:** If sticky routing is not possible, set `DOWNLOAD_RATE_LIMIT_PERMITS` and `PUSH_RATE_LIMIT_PERMITS` to `ceiling / N` (where N is your replica count) so the aggregate effective limit across replicas matches the intended value. This is a coarse approximation — uneven load distribution means individual replicas may still diverge — but it bounds the worst case.

See [`DOWNLOAD_RATE_LIMIT_PERMITS`](#rate-limiting), [`PUSH_RATE_LIMIT_PERMITS`](#rate-limiting), and [`REDIS_CONNECTION_STRING`](#core) for the relevant environment variables.

### Metadata caches are per-instance, invalidated across replicas over Redis

Ecosystem metadata responses (the npm packument, PyPI simple index, NuGet registration, Maven `maven-metadata.xml`, and RPM repodata documents) are cached in an in-process `MemoryCache` on each instance. The cache itself is not shared across replicas — but the *invalidation* is. The npm packument and NuGet registration documents embed absolute download URLs built from the request's scheme and `Host`, so each is cached once per scheme and host it was requested through (the apex, a `HOST_ROUTING` host, `localhost` from a health check), and a client is always sent its own host's URLs. Invalidating a package clears every host's copy.

When `REDIS_CONNECTION_STRING` is set, a mutation that changes a package's rendered metadata (publish, unpublish, dist-tag change, deprecate, unlist, admin upload, admin delete) publishes the package coordinates — org, ecosystem, and package identity — to the `<REDIS_KEY_PREFIX>metadata-invalidation` pub/sub channel. Every replica subscribes and evicts the matching entries locally, expanding the coordinates into that ecosystem's full cache-key variant set (npm local + proxy; PyPI HTML + JSON; NuGet SemVer1/2 × local/proxy; Maven artifact-level + SNAPSHOT version-level; every RPM repodata document plus the merged tuple). Both the publish path and the receive path run the same expansion, so an invalidation can never be complete on the pushing replica and partial on its peers.

Org-wide changes travel on the same channel. Adding or removing a reserved namespace, saving proxy settings, changing the licence mode, or adding, editing or removing a licence allowlist or blocklist entry publishes an org-wide message that carries only the org id. Each replica that receives it clears, for that org, its cached reserved-namespace list and settings record, then expires every rendered metadata document and every package-lookup outcome it holds. A peer's next request is therefore decided and rendered from the new reservations and policy without waiting out the 60-second reservation, 2-minute lookup, or metadata TTLs. On the two counters below, every measurement carries a `scope` attribute: `scope="org"` for an org-wide message, which has no `ecosystem` attribute, and `scope="ecosystem"` for a message about one ecosystem's metadata, which also carries `ecosystem` (`npm`, `pypi`, `nuget`, `maven` or `rpm`). During a rolling deploy, replicas still on a build without org-wide messages discard them as an unknown kind and converge on those TTLs.

**Because this is a freshness optimisation, it degrades rather than fails.** If Redis is unreachable the broadcast is dropped, logged at warning, and counted on `dependably.metadata.invalidations_published{outcome="server_error"}`; the push still succeeds and peer replicas converge on TTL expiry exactly as they did before the channel existed. `dependably.metadata.invalidations_received` counts messages applied from peers, so a working channel is visible in metrics. A replica that cannot subscribe at startup logs a warning and keeps serving.

**Standalone deployments need no Redis.** With `REDIS_CONNECTION_STRING` unset the in-process eviction on the single replica is the whole invalidation, and no broker dependency is introduced.

The TTLs ([`METADATA_LOCAL_CACHE_TTL_SECONDS`](#core), default `600`, and [`METADATA_PROXY_CACHE_TTL_SECONDS`](#core), default `300`) are therefore a backstop for a dropped broadcast, not the primary convergence mechanism — **leave them at their defaults**, including in multi-instance deployments. Shortening them does not reduce upstream network fetches (that is the separate `Proxy__MetadataCache*` family); it only multiplies re-render and re-merge work on every replica.

### Scheduled background jobs — leader-coordinated per job

Scheduled background jobs that mutate shared state (the database or the shared cache tier) acquire a per-job distributed lock before each tick, so a multi-replica deployment runs each of these exactly once per scheduled occurrence rather than once per replica: `CacheEvictionService`, `RetentionService`, `DeprecationRefreshService`, `ThreatFeedRefreshService`, `VulnerabilityScanService`, `OrphanBlobReconcilerService`, `OciBlobSweepService`, `OciReferenceGraphBackfillService`, `LicenseBackfillService`, `SamlCertExpiryCheckService`, `TenantHardDeleteService`, `StatsRefreshService`, `UsageRollupHourlyService`, `UsageRollupDailyService`, `UsageStorageSnapshotService`, `UsageReconciliationService`, and `CacheSizeAlertService`. In standalone mode the in-process lock always grants, so a single instance still runs every job on every tick.

`OciStagingJanitorService` is deliberately **not** leader-coordinated — it sweeps this replica's own local staging directory, and its shared-row cleanup is an idempotent no-op on a losing race, so every replica must run its own pass.

The lock is held for the whole pass through a renewal lease, not just for a fixed TTL: a running job heartbeats its lock three times per TTL window, so a pass that takes longer than the TTL (a large orphan-blob reconcile, a big tenant hard-delete sweep, a wide retention pass) keeps the lock instead of letting it lapse under itself and handing a second replica a concurrent run. The TTL therefore bounds how long a lock survives a *crashed* leader, not how long a pass may take.

If renewal stops being confirmable — the backend answers that this instance no longer holds the lock, or a whole TTL window passes with the lock backend unreachable — the lease is treated as lost and the in-flight pass is **cancelled**: an instance that has lost its lease is no longer the leader and stops rather than finishing unleased. The aborted pass is logged at warning level and the next scheduled tick on any instance retries. A single transient renewal failure inside the window does not abort the pass; the lease retries within the time it has left.

A distributed-lock backend failure (a Redis connection blip or failover, not a clean "lock held by another instance" response) on the *acquire* path is treated as a skipped tick rather than a fatal error, so a transient Redis hiccup does not stop a replica.

---

## Supported upgrade path

The oldest release supported as an upgrade source is **v0.13.3**. A database created by an earlier release is not exercised against the current schema, and an upgrade straight from one can fail at startup. From anything older, upgrade to v0.13.3 first and let it start and complete its migrations, then upgrade to the release you want. From v0.13.3 or later, upgrade directly. Startup checks this: a database older than v0.13.3 is refused before anything is changed, unless `UPGRADE_FLOOR_OVERRIDE=true` is set.

One exception: a Postgres database created by 0.2.2 to 0.4.4 upgrades **directly** to 0.14.0 or later. Every release from 0.4.5 to v0.13.3 fails to start on such a database (`42703: column "cache_artifact_id" does not exist`), so it cannot stop at v0.13.3. This also applies if a release from 0.4.5 to v0.13.3 has already failed to start on it, and startup recognizes such a database and lets it through the upgrade-floor check. If a 0.14.0 or later boot has already failed partway on it, startup can no longer tell it from an older database and refuses it: set `UPGRADE_FLOOR_OVERRIDE=true` for that one boot, then remove it. Back up the database first.

The release notes under "Action required" in [CHANGELOG.md](CHANGELOG.md) name the floor whenever it moves. During a blue-green cutover the old and new slots share one database, so each release's schema stays readable by the release before it.

## Verifying stored secrets

Dependably encrypts the secrets it stores (Slack webhook URLs, webhook signing secrets, upstream
registry credentials, TOTP keys, signing keys and the instance secrets) with AES-256-GCM. Up to
the release that fixed it, the encryption code shared one AES-GCM object between threads without
a lock. On Linux that object is not thread-safe, so a secret saved while another request was
encrypting or decrypting at the same moment could be written with a nonce, tag and ciphertext that
do not belong together. In a stress test about 0.6% of overlapping saves came out this way. Such a
value can never be decrypted, and nothing reports it until the feature that needs it runs. The
fault is in the Linux (OpenSSL) implementation of AES-GCM; it does not reproduce on macOS.

**Who should check:** anyone who ran a Linux build (including the container images) of v0.2.2 or
any later release that predates the fix, and saved or rotated a secret while the server was
handling traffic. Proxy fetches decrypt upstream credentials on every request, so a busy instance
was exposed whenever an operator edited a secret. Checking a clean instance costs nothing, so when
in doubt, check.

### How to check

Every boot runs the check in the background once the server is listening (turn this off with
`SECRETS_VERIFY_ON_STARTUP=false`). It never delays or stops startup. For each kind of secret that
fails it logs one warning that starts `Stored secret check:` and names the table and up to 20 row
ids with their organization; a clean run logs one information line instead. The log never contains
a secret or its ciphertext.

A feature that needs a broken secret also says so when it runs: the warning or error names the
same kind, table, row id and organization as the check, so it leads to the same repair below.

To run it on demand and get the full list:

- **Multi-tenant (`DEPLOYMENT_MODE=multi`):** a system admin calls
  `POST /api/v1/system/secrets/verify` on the apex host.
- **Single-tenant (default):** an organization admin or owner calls
  `POST /api/v1/instance/secrets/verify`.
- **Edge nodes** have no management API; read the startup log. The only secret an edge node stores
  is its master enrolment token, which `EDGE_MASTER_TOKEN` rewrites on every start.

```bash
curl -s -X POST -H "Authorization: Bearer $SESSION_JWT" https://registry.example.com/api/v1/system/secrets/verify
```

Both endpoints write an audit event (`system_admin.protected_secrets_verified` or
`instance_protected_secrets_verified`) carrying counts only, and allow each caller six calls a
minute by default (`SECRETS_VERIFY_RATE_LIMIT_PERMITS`). The response lists each kind with how many values were
`checked`, how many decrypt (`ok`), how many are stored unencrypted (`legacyPlaintext`, which still
work and are not failures; TOTP keys never count here, see `unexpected_plaintext` below), and how
many `failed`, followed by `failures`: one entry per broken
value with its `kind`, `table`, `rowId`, `orgId` (null for instance-level secrets) and `reason`.
At most 500 failures are listed; `failuresTruncated` says when there are more, and the counts are
always complete. Run it again after repairing to confirm the list is empty.

| `reason` | Meaning |
|---|---|
| `authentication_failed` | The value is encrypted but does not decrypt with this instance's key. Re-enter it as below. |
| `master_key_missing` | The value is encrypted but `DEPENDABLY_MASTER_KEY` is not set on this instance. Set the key it was encrypted with; nothing needs re-entering. |
| `malformed` | A DataProtection key ring element is not valid XML or has lost its ciphertext. Treat it like `authentication_failed`. |
| `unexpected_plaintext` | A TOTP key (`user_totp_key` or `system_admin_totp_key`) is stored as a bare authenticator key instead of ciphertext. Dependably has only ever stored TOTP keys encrypted, so this value was written to the database from outside the application, and sign-in rejects it rather than trusting it. Repair it like `authentication_failed`, and also find out how it was written: whoever wrote it knows the key. |

A kind with `skippedReason` was not checked: `mfa_encryption_key_unavailable` means the key that
encrypts TOTP keys is missing or broken itself (its own failure is listed), and
`key_ring_in_redis` means the DataProtection key ring lives in Redis (`REDIS_CONNECTION_STRING` is
set), where this check does not read.

### What breaks, and how to repair each kind

A broken secret cannot be recovered; the repair is always to store a new one. The broken value
belongs to the organization in `orgId`, and the steps below are carried out by that
organization's admins unless noted.

| `kind` (table) | What breaks | Repair |
|---|---|---|
| `alert_slack_webhook_url` (`alert_settings`, row id is the org id) | That organization's Slack alerts are not delivered. | Paste the webhook URL again in the organization's Slack alert settings and save (`PUT /api/v1/alert-settings/slack`), then send a test message (`POST /api/v1/alert-settings/slack/test`). |
| `webhook_secret` (`webhook_subscription`) | That subscription is skipped for every event, and each skip logs a warning naming the subscription and its organization. It is never delivered unsigned. The organization's other webhooks are delivered as usual. | Edit the subscription and set a new signing secret (`PUT /api/v1/webhooks/{id}` with `secret`), then give the receiver the new secret. |
| `upstream_credential` (`upstream_registry`) | Proxy fetches for that organization and ecosystem fail, for every upstream of the ecosystem, and the error names the upstream row. This is deliberate: the upstreams are tried in priority order, and leaving out a private upstream would let the next one, often a public registry, answer for the names the private one serves. Other ecosystems are not affected. | Upstream credentials cannot be edited in place: in Settings → Proxy → Upstream registries, remove the row and add it again with the credential (`DELETE` then `POST /api/v1/upstream-registries`). Restore its position in the order if it was not last. |
| `user_totp_key` (`users`, row id is the user id) | Every authenticator code the user enters is rejected as an invalid code, so they cannot finish signing in with TOTP, and each attempt logs a warning naming the user and the reason. This includes a key stored as plaintext (`unexpected_plaintext`), which never verifies. Recovery codes still work. | The user signs in with a recovery code, turns MFA off in their security settings (password plus a recovery code) and enrols again. A user with no recovery codes left needs an operator to set `mfa_enabled` to `0` and clear `mfa_authenticator_key` and `mfa_recovery_codes` on their `users` row, after which they enrol again. |
| `system_admin_totp_key` (`system_admins`) | The same, for a system admin signing in on the apex host. | The same, through the system admin's own security settings, or on the `system_admins` row as a last resort. |
| `sbom_signing_key` (`sbom_signing_key`) | SBOM signing fails for that organization. Only the active key is checked; a retired key's private half is never used again. | Rotate the key in Settings (`POST /api/v1/sbom-signing-key/rotate`). Documents signed earlier stay verifiable because the old public key stays published. |
| `hex_signing_key` (`hex_signing_key`, row id is the org id) | That organization's Hex read plane cannot sign what it serves, so Hex fetches from it fail. | Rotate the key (`POST /api/v1/hex/signing-key/rotate`). Every Hex client must register the repository again with the new public key. |
| `data_protection_key` (`data_protection_keys`) | Data protected with that key ring element can no longer be read. Only the SAML flow uses the key ring, for short-lived state, so the effect is a SAML sign-in or test that has to be started again. | Delete the row by its `friendly_name` (the row id) and restart. A new key is generated on start. |
| `smtp_password` (`instance_settings`) | Mail through the instance relay fails to authenticate: alert mail, invitations and password resets. | Enter the relay password again in the instance email settings (`PUT /api/v1/system/email-config`, or `PUT /api/v1/instance/email-config` in single-tenant mode). |
| `system_slack_webhook_url` (`instance_settings`) | Operator Slack notifications are not delivered. | Enter the URL again in the system Slack settings (`PUT /api/v1/system/slack-config`). |
| `vuln_tracker_token` (`instance_settings`) | Lookups against the vulnerability tracker fail authentication. | Enter the token again in the vulnerability tracker settings (`PUT /api/v1/system/vuln-tracker-config`, or `/api/v1/instance/vuln-tracker-config` in single-tenant mode). |
| `jwt_secret` (`instance_settings`) | The next start fails, because the session signing key cannot be loaded. Only a rotation (`POST /api/v1/system/jwt-secret/rotate`) writes this value at runtime, so a running multi-tenant server can be in this state without knowing it. | While the server is still running, rotate again; everyone is signed out. If it no longer starts, stop it, set the row's `value` to a new random string (for example the output of `openssl rand -base64 32`) and start it: startup encrypts the new value, and every session ends. Do not delete the row, which also stops the server from starting. |
| `mfa_encryption_key` (`instance_settings`) | No TOTP key on the instance can be read, so every user and system admin with MFA is rejected at the second step. | The TOTP keys it protected cannot be recovered. First boot writes it before any traffic, so this is not expected from the race; check for a restore from another instance or a changed master key first. If it is truly lost, delete the row and restart (a new key is generated), then clear the MFA columns of every user and system admin as described for `user_totp_key` so they can enrol again. Recovery codes are keyed on the same value, so they stop working too. |

---

## Security model

- **OWASP API Security Top 10** alignment: BOLA/IDOR protection, SSRF protection with DNS rebinding re-validation, path traversal rejection, CRLF injection prevention
- **Egress**: outbound HTTP clients bypass any ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (`UseProxy = false`), because a proxy would make the SSRF connect gate vet the proxy's address rather than the target's — see [Egress proxies](#egress-proxies)
- **Authentication**: JWT HS256 sessions (8h, HttpOnly SameSite=Strict cookie); BCrypt-12 passwords; CSPRNG token generation; constant-time comparison. Each JWT is bound to its purpose by a fixed `iss` and a per-purpose `aud` (session vs MFA challenge), and each validator pins the audience it accepts — so a token minted for one purpose is refused for another during token validation, not by a downstream claim check. Both values are fixed constants, not configuration.
- **Capability enforcement**: tokens carry an explicit capability subset (e.g. `read:artifact`, `publish:npm`), checked at the HTTP handler level; capability mismatch returns 403, not 401 — see [Tokens](#tokens)
- **Account lockout**: 10 failed login attempts → 15-minute lockout with `Retry-After` header
- **Security headers**: `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy` (management API), `Strict-Transport-Security` (when behind HTTPS proxy)
- **Trusted proxy / host hardening**: Forwarded-header processing is fail-closed — when `TRUSTED_PROXIES` is unset, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` are ignored entirely so caller-supplied values cannot spoof `RemoteIpAddress`, scheme, or host. When `TRUSTED_PROXIES` is set, those headers are processed only from the listed IPs/CIDRs. Host-header filtering is derived at startup from the apex (`APEX_HOST`, or the host portion of `BASE_URL`): when that host is non-localhost, only that host (plus `*.tenantdomain` in multi mode, where the tenant domain is `TENANT_DOMAIN` when set and the apex otherwise) and localhost are accepted; unknown `Host` headers are rejected before tenant resolution, preventing Host injection into SAML SP URLs, absolute links, and CSRF Origin comparisons. When `BASE_URL` is unset or localhost (dev/local), filtering fails closed to loopback hosts (plus `*.localhost` and a set `*.TENANT_DOMAIN` in multi mode) and a startup warning is logged. **A co-located reverse proxy defeats the `/metrics`, `/version`, and management docs/OpenAPI IP allowlists when `TRUSTED_PROXIES` is unset**: those allowlists default to loopback (`127.0.0.1`, `::1`), and any proxy forwarding to Kestrel over loopback makes every caller it forwards appear as an allowlisted operator — the allowlist fails open, not closed, in that specific topology. A startup warning names this exposure when it applies; the fix is `TRUSTED_PROXIES` set to the proxy's address(es), not a code change to the allowlist itself.
- **Schema**: idempotent `CREATE TABLE IF NOT EXISTS` applied on startup; one-shot data migrations are recorded in the `_applied_migrations` ledger (see [src/Dependably.Core/Infrastructure/schema/schema-migrations.md](src/Dependably.Core/Infrastructure/schema/schema-migrations.md))

---

## Internationalization

The UI and API error messages are localized. English (`en`) is the source language; French (`fr`) ships out of the box.

| File | Purpose |
|------|---------|
| `web/src/locales/en.json` | Frontend strings — English source |
| `web/src/locales/fr.json` | Frontend strings — French translation |
| `src/Dependably.Core/Resources/SharedResource.resx` | Backend error strings — English source |
| `src/Dependably.Core/Resources/SharedResource.fr.resx` | Backend error strings — French translation |

Adding a string: add the key to `en.json` / `SharedResource.resx` (backend entries include a translator `<comment>`), add the translation to each locale file, run `bash i18n/scripts/i18n-export.sh` to refresh the translator handoff package (`i18n/handoff/*.xlf`), then `node i18n/scripts/i18n-validate.js` — it fails on missing keys **and** on a handoff that was not regenerated.

Adding a locale: see [i18n/adding-a-locale.md](i18n/adding-a-locale.md).

Full i18n architecture: see [i18n/README.md](i18n/README.md).

---

## Architecture notes

See [CLAUDE.md](CLAUDE.md) for a full breakdown of the project structure, key architectural rules, and tech stack decisions.

Architecture decision records and the standing architecture specs live in a separate spec
repository, which is private. Design intent is kept out of this repo because it changes on a
different clock from the code and is indexed for retrieval as one corpus. The decisions most often
referred to:

- ADR-auth-identity-hybrid — why the auth layer uses Identity Core for MFA/credential primitives but keeps bespoke first-factor login, lockout, JWT sessions, and per-request session invalidation.
- ADR-envelope-encryption-db-secrets — envelope-encrypting DB-resident secrets under an operator-held master key.
- ADR-terraform-provider-network-mirror — why Terraform providers are served as a network mirror, not a provider registry.
- ARCH-personal-data-inventory — what an instance holds about identifiable people, the retention horizons that bound it, and the gates that keep the inventory from rotting.
- ADR-sqlite-to-postgres-migration — why the migrator derives its plan from the database rather than a list in code, and aborts rather than coercing.
