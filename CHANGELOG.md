# Changelog

## 2.1.0 — .NET 10, blocks that really apply & safe upgrades

### Upgrading from 2.0.0
- **Your settings move to `/etc/piproxyguard/appsettings.local.json`.** The package and
  `install.sh` replace `/opt/piproxyguard/*/appsettings.json` on every upgrade, which used
  to drop your changes, including `Api:ApiKey`, and left the API open. Values you had
  changed are now moved to the new file automatically; the old files stay in
  `/etc/piproxyguard/pre-upgrade/`.
- **Replace your Telegram bot token if you use one.** Up to 2.0.0 it was written to the
  service log as part of the request address.
- **URLhaus lookups need a free Auth-Key** from [auth.abuse.ch](https://auth.abuse.ch/),
  entered on the **Settings** page. Without one URLhaus is not asked.
- **The sample `ClientProfiles` are gone from the shipped settings.** They changed the
  thresholds of real devices at `192.168.1.50` and `192.168.9.0/24`. The README shows how
  to define your own.
- Services now refuse to start with an impossible interval or batch size and name the
  setting, instead of running in an endless loop.
- Database migrations `AddUrlhausAuthKey` and `AddJobStates` are applied on startup.

### Added
- **URLhaus Auth-Key** in the dashboard and `GET`/`PUT /api/security/settings`
  (write-only, like the other keys).
- **Honest threat-intel results.** `GET /api/threat-intel/check` returns a `status` of
  `Clean`, `Malicious` or `Unknown`. A provider that refuses or fails no longer counts as
  "clean", and the details name it.
- **Tunneled domains in backups.** `GET /api/backup/export` contains them, and `import`
  reports `tunneledImported`. Backups of older versions can still be imported.
- **`Api:DataProtectionKeysPath`** keeps the keys that protect dashboard forms, so open
  pages survive a restart.
- **Package test.** `scripts/e2e-deb.sh` installs, upgrades and removes the `.deb` in an
  arm64 Debian container with systemd and a real Squid.

### Changed
- **.NET 10** (LTS), with all packages updated. This also removes the vulnerable SQLite
  library of 2.0.0 (GHSA-2m69-gcr7-jv3q).
- The URLhaus download feed was retired by abuse.ch and is replaced by the key-less
  `malware-filter` mirror.
- **`502` when Squid was not updated.** Changes to the blocklist, allowlist and tunnel
  answer `502`, and the dashboard shows a warning, when a rule was saved but Squid did not
  accept it. The Worker retries.
- Every failed `/api` request is answered with `{ "error": "..." }`, and all times are UTC with a `Z`.
- Package: program files belong to root, the data directory is private to the service, and
  `bash`, `ca-certificates` and `openssl` are now dependencies.
- The solution file is now `PiProxyGuard.slnx`.

### Fixed
- **Blocklist:** a feed that could not be downloaded removed all of its domains from the
  blocklist. Entries are now removed only when every feed answered.
- **Automatic blocks** (DGA and threat intel) reached Squid only with the next feed update,
  up to 12 hours later, and were lost when the alert was a repeat. They now apply at once.
- **Temporary blocks:** `expiresInHours` was ignored for manual entries. Expired blocks are
  now released within 5 minutes.
- Adding or removing a domain no longer downloads all feeds again.
- **Alerts** for contacts with blocked domains include subdomains and skip allowlisted
  domains.
- **Squid reload:** the command has a 30-second limit, so a hanging `squid -k reconfigure`
  can no longer block the services.
- **Log ingestion** counts bytes, stores entries and position together, and reads a rotated
  file to its end: no lost or duplicated requests, and large logs are read in parts.
- **Upstream tunnel** in the `.deb`: adding a domain failed with an error, because the
  service could neither write the list nor reload Squid.
- **Transparent mode:** `piproxyguard-transparent disable` always ended with an error, and
  left the intercept block in `squid.conf` when the firewall rules were already gone. An
  upgrade keeps the chosen network interfaces, and on Debian 12 enabling it during
  installation works.
- **`squid.conf`:** two lines that current Squid versions report as errors are removed,
  also from an existing file (a backup is saved next to it).
- **Docker:** the API health check called `wget`, which the image does not have; Squid now
  notices changed lists by itself; the tunnel works; Squid's logs and the container output
  no longer grow without limit; image labels name the right repository.
- **Daily digest** is not sent twice after a restart, is retried when delivery fails, and
  counts all open alerts.
- **Notifications:** a silent mail server cannot block the Worker, and long Telegram
  messages are shortened to the allowed length.
- **GeoIP:** a damaged database file is ignored instead of causing errors.
- **Backup import** skips duplicate and unusable entries instead of failing with `500`.
- **Dashboard:** the "Expires" column shows the remaining time, the version is the real
  one, and background refreshes run only while a page is open. Tables are no longer cut
  off in narrow windows, where the **Remove** button was out of reach.

### Security
- The Telegram token and keys inside feed addresses are no longer logged, short secrets
  are masked completely, and the API key is compared in constant time.
- Unexpected errors are answered without internal details.

## 2.0.0 — GeoIP, multi-provider threat intel & scheduled automation

### Added
- **MaxMind GeoLite2 GeoIP resolver.** `MaxMindGeoIpResolver` implements the
  previously stub-only `IGeoIpResolver` using the `MaxMind.GeoIP2` package. It is
  always registered and reads its `.mmdb` paths from the runtime settings store,
  reopening the databases automatically when the paths change — no restart. When
  no database is configured (or a file is missing) it transparently degrades to a
  no-op, so the system behaves identically with or without a database. IPs not in
  the database (e.g. private LAN ranges) resolve to empty.
- **Country statistics.** `TopClientDto` now carries the resolved `CountryCode`,
  and a new `GET /api/stats/countries` endpoint groups client traffic by GeoIP
  country (requests, bytes, denied, distinct clients). The dashboard now surfaces
  this as a **By country** card on the Traffic page and a **Country** column on the
  home page's Top devices table.
- **VirusTotal and AbuseIPDB threat-intel providers.** `VirusTotalThreatIntelClient`
  (v3 domain report) and `AbuseIpDbThreatIntelClient` (DNS-resolves the host then
  scores the IP, threshold via `ThreatIntel:AbuseIpDbScoreThreshold`) join the
  free URLhaus client behind `IThreatIntelClient`. A new `CompositeThreatIntelClient`
  fans a lookup out across every enabled provider and is what the API and the
  scanner now consume. Each provider self-disables until its API key is set.
- **Scheduled daily digest.** `ScheduledReportService` (Worker) builds the existing
  `DigestReportBuilder` report once a day at `Reports:DailyReportHour` (local) and
  delivers it through the configured notification channels. Off by default
  (`Reports:DailyDigestEnabled`).
- **Background threat-intel scanning.** `ThreatIntelScanService` (Worker) periodically
  runs the busiest recently-seen hosts through the threat-intel providers, skips
  already-blocked/allowlisted hosts, respects a per-lookup delay, notifies on
  findings and (optionally) auto-blocks malicious hosts. Off by default
  (`ThreatIntelScan:Enabled`).
- **Runtime-editable security settings.** The GeoIP database paths, the URLhaus
  toggle, the VirusTotal / AbuseIPDB API keys and score threshold, the daily-digest
  schedule and all background-scan parameters are now stored in the database and
  editable live from the dashboard **Settings** page (and via
  `GET`/`PUT /api/security/settings`), exactly like the notification settings. A
  `SecuritySettingsStore` (8s cache) and a `SecuritySettingsRefresher` hosted service
  propagate every change to the API and the Worker within seconds — no `appsettings`
  edit, no restart. The API keys are write-only (masked on read; leave the field
  blank to keep the stored value).

### Changed
- Version bumped to **v2.0.0** (dashboard nav included). The configuration keys in
  `appsettings.json` (`ThreatIntel:AbuseIpDbScoreThreshold`, `Reports`,
  `ThreatIntelScan`, and `GeoIp`) now act as the **seed / fallback** — the live
  values are read from the database and edited from the Settings page or
  `api/security`. `TopClientDto` gained a `CountryCode` field (additive). New EF
  migration `AddSecuritySettings`, applied automatically on startup by both the API
  and the Worker.

## 1.8.0 — Upstream tunnel for selected domains

### Added
- **Upstream tunnel — route only the domains you choose through a parent proxy.**
  New **Upstream tunnel** page in the dashboard (and `GET/POST/DELETE /api/tunnel`)
  manages a DB-backed domain list that PiProxyGuard renders into a Squid
  `dstdomain` ACL (`/etc/squid/tunnel_domains.acl`, leading-dot / suffix match) and
  reloads Squid on every change — no restart. Listed domains are forced out through
  an upstream/parent proxy (VPN-side proxy, Tor, another Squid, ...) via
  `cache_peer` + `cache_peer_access` + `never_direct`; everything else stays direct.
  It is the runtime-editable mirror of the blocklist/allowlist.
- New `deploy/upstream-tunnel/` guide + `setup-upstream.sh`
  (`enable <host> <port> [name]` / `disable` / `status`) that wires the `cache_peer`
  block into `squid.conf` once (idempotent, reversible, with a backup and
  `squid -k parse` safety check). The Worker seeds an empty ACL on startup and keeps
  it in sync; the ACL writer rolls back and reloads if a bad list fails to apply.
- New entity/table `TunneledDomains` (EF Core migration `AddUpstreamTunnel`),
  repository, `TunnelOptions`, `TunnelAclWriter`, `TunnelAclUpdater`,
  `TunnelController` and dashboard service methods. `squid.conf.sample` gained a
  commented `cache_peer` example. README gained a matching section.

### Changed
- Dashboard logo: the sidebar now shows the PiProxyGuard `Logo.png` (red shield)
  instead of the 🛡️ emoji; version bumped to **v1.8.0**.

## 1.7.0 — Whole-network (transparent) blocking

### Added
- **Whole-network (transparent / intercept) blocking — automated by the package.**
  Enable with `sudo PIPROXYGUARD_TRANSPARENT=1 apt install ./piproxyguard_*_arm64.deb`
  or `sudo piproxyguard-transparent enable` at any time. The package then configures
  the whole Pi side itself — IP forwarding, a self-signed cert for `https_port`, the
  managed Squid intercept block (ports 80→3129 / 443→3130), tagged `iptables`
  REDIRECT/MASQUERADE rules and their persistence — and re-applies the choice on every
  upgrade. So the blocklist applies to **every device** routed through the Pi with no
  manual config edits. HTTPS is blocked by **SNI** (`ssl_bump peek` + `terminate`/`splice`)
  **without decrypting** traffic, reusing the existing `blocked_domains.acl`.
- New `piproxyguard-transparent` command (`enable`/`disable`/`status`) and the
  `deploy/transparent/` guide + engine. `apt remove` reverts transparent mode; `apt purge`
  also removes `/etc/piproxyguard`. README gained a matching section.

### Changed
- Package now `Recommends: iptables, netfilter-persistent, openssl` (used only by
  transparent mode; the plain `:3128` forward-proxy install is unchanged).

## 1.6.0 — Notifications from the dashboard

### Added
- **Configure notifications from the UI.** New **Settings** page in the dashboard
  lets any user turn **Telegram** and **Email (SMTP)** alerts on/off, enter the bot
  token / chat id and SMTP host, credentials and recipients, pick the minimum
  severity, and fire a **Send test** for each channel — no `appsettings`/env edit
  and no restart. Works on every install, including the `arm64.deb` and
  `arm64.tar.gz` packages.
- **Settings stored in the database.** A new single-row `NotificationSettings`
  table (EF Core migration `AddNotificationSettings`) is the shared source of
  truth, so the **Worker** (which sends the alerts) and the **API/dashboard**
  (which edits them) — two separate processes over one SQLite file — stay in sync.
  A background refresher picks up changes within ~10s without a restart.
- **REST parity.** `GET`/`PUT /api/notifications/settings` and
  `POST /api/notifications/test` mirror the Settings page. Secrets (bot token, SMTP
  password) are never returned — only a masked preview and a "has value" flag, and
  a blank secret on save keeps the stored one.

### Changed
- The Telegram and e-mail channels and the dispatcher now read their configuration
  from the runtime settings store instead of start-up `IOptions`. The
  `Notifications` section of `appsettings`/environment is still honoured as a
  fallback when no settings have been saved yet, so existing installs keep working.

## 1.5.0 — Blocklist & diagnostics fixes

### Fixed
- **Squid no longer aborts with `FATAL: Bungled ... subdomain of`.** When a
  parent domain and one of its own subdomains both ended up in the generated
  ACL, Squid refused to start. The ACL writer now collapses entries to the
  broadest domain (a blocked parent already covers every subdomain), so the
  generated `blocked_domains.acl` is always valid.
- **No more startup race on `blocked_domains.acl`.** If the Worker started
  before the ACL file existed, Squid logged `Can not open ... blocked_domains.acl`.
  The Worker now ensures a placeholder ACL file exists before Squid reads it.
- **`log-ingestion` diagnostic stops flapping to *Error* on an idle proxy.** The
  ingestion bookmark is now touched on every poll (not only when new lines
  arrive), so a quiet network no longer looks like a stalled ingester.
- **Removing a feed/auto domain now sticks.** Deleting a domain that came from a
  downloaded feed used to be re-added on the next feed sync. Removing a
  feed/auto entry now also adds it to the allowlist (which overrides the
  blocklist) and the feed sync skips allowlisted domains. Manual entries are
  still simply deleted.

### Changed
- **`deploy/squid.conf.sample` cleanup** — removed a duplicate `logformat squid`
  redefinition and the obsolete `dns_v4_first` directive so Squid starts without
  warnings.

## 1.4.0 — Resilience & API hardening

### Added
- **Resilient outgoing HTTP.** Added `Microsoft.Extensions.Http.Resilience`; the blocklist, notification and threat-intel clients now use `AddStandardResilienceHandler` (retry with exponential backoff + jitter, per-attempt and total timeouts, circuit breaker), so a flaky feed mirror or notification endpoint can't hang or crash the Worker. Each client now sends a dynamic `User-Agent: PiProxyGuard/<version>` derived from the assembly version.
- **Optional rate limiting for `/api`.** `Api:RateLimitPerMinute` (> 0) applies a fixed-window limiter per client IP and returns `429` over the limit. The dashboard, SignalR hub, `/health`, `/metrics` and `/swagger` are never limited.
- **Optional TLS/HSTS.** `Api:UseHttpsRedirection` enables HSTS and HTTP→HTTPS redirection (requires an HTTPS Kestrel endpoint/certificate).
- **Debian package (`.deb`)** — `sudo apt install ./piproxyguard_X.Y.Z_arm64.deb` installs Squid automatically (via `Depends`) and runs a `postinst` that provisions the service user, Squid config, sudoers and systemd services, then starts them. Built by `deploy/build-deb.sh` and attached to every GitHub Release via `release.yml`.
- **One-command installer** `deploy/install.sh` for the prebuilt `linux-arm64` release: installs Squid, writes `squid.conf`, creates the `piproxyguard` user + data dir, copies the binaries to `/opt/piproxyguard`, adds the sudoers reload rule, installs the systemd units and starts everything (idempotent). Plus `deploy/uninstall.sh` to reverse it.

## 1.3.0 — Dashboard

A UI release. Everything the REST API exposes is now available in a built-in
**Blazor Server** web dashboard, served from the API process — no separate
frontend, no Node build. The same release adds a Docker Hub publish pipeline.

### Web dashboard (new)
- **Separate `PiProxyGuard.Web` project** — the dashboard is a Razor Class
  Library (components, view models, realtime) hosted in-process by the API
  through `AddPiProxyGuardWeb()` / `MapPiProxyGuardWeb()`. One process/port, but
  UI and REST API are separate assemblies.
- **Blazor Server UI** at `http://<pi>:5080/`, dark and responsive, with six
  pages: Dashboard, Traffic, Blocklist, Allowlist, Alerts and Diagnostics.
- **Dashboard** — live summary cards (requests, denied, devices, hosts), top
  destinations & devices, open alerts and a system-health panel, with a
  1h/24h/7d/30d range picker.
- **Traffic** — traffic by category and by HTTP status code (as bars) plus the
  full top-destinations table.
- **Blocklist / Allowlist** — browse, search and filter; block/allow a domain
  (optional TTL on blocks), remove entries and refresh feeds — all inline, with
  the Squid ACL rewritten on every change.
- **Alerts** — acknowledge alerts in one click; new alerts appear live as
  toast notifications.
- **Diagnostics** — the self-check report rendered as a status list.

### Real-time
- **SignalR hub** at `/hubs/dashboard` plus a single `LiveMonitorBackgroundService`
  heartbeat (5 s) that detects new alerts written by the Worker, pushes them to
  every open page and SignalR client, and triggers a data refresh — no
  per-page polling.
- **`DashboardService`** — a scope-per-call facade over the Unit of Work so a
  Blazor circuit never shares a DbContext across overlapping renders.

### Operability
- **Docker Hub pipeline** — `.github/workflows/dockerhub-publish.yml` builds and
  pushes the multi-arch (`amd64`+`arm64`) API and Worker images to Docker Hub on
  every `v*.*.*` tag (secrets: `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`). The
  existing GHCR pipeline is unchanged.

### Security
- The optional API key now guards **only `/api/*`**; the dashboard, its SignalR
  hub and `/health` · `/swagger` · `/metrics` stay open on the trusted LAN.

### Tests
- New `DashboardServiceTests` (read paths over a real SQLite + DI container) and
  `FormatTests`. **81 tests**, 0 warnings (analyzers as errors).

## 1.2.0 — Protect & Reliability

A protection- and reliability-focused release. The detector gets smarter, the
ACL writer gets safer, and a set of new endpoints make the box easier to
operate, back up and monitor.

### Protection
- **Allowlist** — domains that must never be blocked. The allowlist always
  overrides the blocklist and feeds, and rewrites the Squid ACL on every change.
  `GET/POST/DELETE /api/allowlist`.
- **Auto-block with TTL** — suspicious hosts (and manual blocks) can carry an
  expiry; the updater sweeps and releases expired auto-blocks every cycle so
  temporary blocks self-heal. `expiresInHours` on `POST /api/blocklist`.
- **Per-client profiles** — tighten or loosen detection thresholds per device or
  subnet (exact IP or CIDR), by explicit override or a strictness multiplier.
- **Traffic-spike detection** — flags a client whose request rate jumps well
  above its own recent baseline (configurable multiplier / minimum).
- **DGA / suspicious-domain detection** — Shannon-entropy analysis of the
  significant domain label flags algorithmically-generated hostnames, with
  optional auto-blocking.
- **Notifications** — Telegram and SMTP e-mail channels behind a dispatcher;
  new alerts are pushed to every configured channel (respecting a minimum
  severity). Each channel self-disables until configured.
- **Threat-intel lookup** — pluggable interface with a free URLhaus client
  (VirusTotal / AbuseIPDB reserved behind the same interface).
  `GET /api/threat-intel/check?domain=`.

### Reliability
- **ACL backup + rollback** — the previous ACL is backed up before every
  rewrite; if `squid -k reconfigure` fails the file is restored automatically,
  so a malformed blocklist can never take the proxy down.
- **Self-diagnostics** — database, log-ingestion freshness, blocklist and ACL
  checks. `GET /api/diagnostics` (503 when unhealthy) and a `/health/ready`
  readiness probe.

### Operability
- **Backup / restore** — export manual + auto blocklist entries and the full
  allowlist as portable JSON, and re-import them. `GET /api/backup/export`,
  `POST /api/backup/import`.
- **Digest reports** — a human-readable traffic-and-security summary for a
  period. `GET /api/reports/digest?period=day|week|month`.
- **Domain categorization** — offline rule-based classification (ads, tracking,
  social, streaming, CDN, malware). `GET /api/stats/categories`.
- **Prometheus metrics** — per-request HTTP metrics at `GET /metrics`
  (excluded from API-key auth so it is scrapeable).
- **Docker (multi-arch)** — `Dockerfile.api`, `Dockerfile.worker` and a
  `docker-compose.yml` that brings up Squid + Worker + API with shared volumes.
  Images are cross-built for `linux/amd64` + `linux/arm64` (Raspberry Pi) via a
  `docker-bake.hcl`, a `scripts/build-multiarch.sh` helper and a
  `docker-publish.yml` GitHub Actions workflow that pushes to GHCR on each tag.

### New API endpoints
- `GET/POST/DELETE /api/allowlist`
- `GET /api/stats/categories`
- `GET /api/diagnostics`, `GET /health/ready`
- `GET /api/reports/digest`
- `GET /api/backup/export`, `POST /api/backup/import`
- `GET /api/threat-intel/check`
- `GET /metrics` (Prometheus)
- `POST /api/blocklist` now accepts `expiresInHours`

### Data
- Migration `AddAllowlistAndAutoBlockTtl`: new `AllowedDomains` table and a
  nullable `ExpiresAtUtc` column on `BlockedDomains` (plus supporting indexes).
  Applied automatically on startup.

### Tests
- 64 tests pass (was 40). New coverage: DGA entropy, domain categorizer,
  client-profile resolver, notification dispatcher fan-out, ACL backup/rollback,
  allowlist repository, auto-block expiry sweep and DGA auto-blocking.

## 1.1.0

Refactor to the **Repository** and **Unit of Work** patterns, and full use of the
previously under-utilized models in `StatsDtos.cs` / `ProxyLogEntry`.

### Highlights
- Data access no longer injects `AppDbContext` directly. Controllers, the
  suspicious-activity detector, the blocklist updater and the worker now depend
  on `IUnitOfWork` and aggregate repositories. A single `SaveChangesAsync`
  commits all staged changes in one transaction.
- Aggregations run as SQL `GROUP BY` inside the repositories and return compact
  read models (`PiProxyGuard.Domain.Statistics`), keeping EF Core / `IQueryable`
  out of the API and worker layers.
- The fields the parser already captured but nothing exposed — `Method`,
  `ContentType`, `ResultCode`, `ElapsedMs` and the `LogIngestionState`
  bookmark — now power five new API endpoints.

### New API endpoints
- `GET /api/stats/methods` — HTTP method distribution (`Method`)
- `GET /api/stats/content-types` — response content-type distribution (`ContentType`)
- `GET /api/stats/result-codes` — Squid result-code distribution (`ResultCode`)
- `GET /api/stats/performance` — slowest hosts by average latency (`ElapsedMs`)
- `GET /api/stats/ingestion` — log ingestion bookmarks (`LogIngestionState`)

### New files
- `src/PiProxyGuard.Domain/Statistics/StatisticsReadModels.cs`
- `src/PiProxyGuard.Domain/Abstractions/IUnitOfWork.cs`
- `src/PiProxyGuard.Domain/Abstractions/Repositories/IRepository.cs`
- `src/PiProxyGuard.Domain/Abstractions/Repositories/IProxyLogRepository.cs`
- `src/PiProxyGuard.Domain/Abstractions/Repositories/IBlockedDomainRepository.cs`
- `src/PiProxyGuard.Domain/Abstractions/Repositories/IAlertRepository.cs`
- `src/PiProxyGuard.Domain/Abstractions/Repositories/ILogIngestionStateRepository.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/UnitOfWork.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/Repositories/Repository.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/Repositories/ProxyLogRepository.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/Repositories/BlockedDomainRepository.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/Repositories/AlertRepository.cs`
- `src/PiProxyGuard.Infrastructure/Persistence/Repositories/LogIngestionStateRepository.cs`
- `tests/PiProxyGuard.Tests/ProxyLogRepositoryTests.cs`
- `CHANGELOG.md`

### Updated files
- `Directory.Build.props` — version bumped to `1.1.0`
- `src/PiProxyGuard.Api/Contracts/StatsDtos.cs` — new DTOs for the five endpoints
- `src/PiProxyGuard.Api/Controllers/StatsController.cs` — uses `IUnitOfWork`; five new actions
- `src/PiProxyGuard.Api/Controllers/AlertsController.cs` — uses `IUnitOfWork`
- `src/PiProxyGuard.Api/Controllers/BlocklistController.cs` — uses `IUnitOfWork`
- `src/PiProxyGuard.Infrastructure/DependencyInjection.cs` — registers repositories + UoW
- `src/PiProxyGuard.Infrastructure/Detection/SuspiciousActivityDetector.cs` — uses `IUnitOfWork`
- `src/PiProxyGuard.Infrastructure/Blocklists/BlocklistUpdater.cs` — uses `IUnitOfWork`
- `src/PiProxyGuard.Worker/Services/LogIngestionService.cs` — uses `IUnitOfWork`
- `tests/PiProxyGuard.Tests/SuspiciousActivityDetectorTests.cs` — constructs the detector via `UnitOfWork`
- `README.md` — documents the pattern and new endpoints

### Compatibility
- No database schema change — existing migrations and SQLite files keep working.
- All existing endpoints keep their routes and response shapes.
- Build is clean with `TreatWarningsAsErrors`; **40** unit tests pass (36 existing + 4 new).

## 1.0.0
- Initial release.
