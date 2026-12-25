<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" alt="Blocklist — Manage IP blocks, exceptions and feeds in one place." width="100%">
  </picture>
</div>

<p align="center">
  <a href="https://github.com/arumes31/blocklist/actions/workflows/docker-ci.yml?query=branch%3Amain"><img src="https://img.shields.io/github/check-runs/arumes31/blocklist/main?nameFilter=Required%20quality%20gates%20%2F%20build&label=main%20build" alt="Go build and tests on main" /></a>
  <a href="https://github.com/arumes31/blocklist/actions/workflows/codeql.yml"><img src="https://github.com/arumes31/blocklist/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL status" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27" /></a>
  <a href="docker-compose.go.yml"><img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 16" /></a>
  <a href="docker-compose.go.yml"><img src="https://img.shields.io/badge/Redis-required-DC382D?logo=redis&logoColor=white" alt="Redis required" /></a>
  <a href="Dockerfile"><img src="https://img.shields.io/badge/Docker-non--root-2496ED?logo=docker&logoColor=white" alt="Non-root Docker image" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT" /></a>
</p>

<h1 align="center">Blocklist App (Go Edition)</h1>

<p align="center">
  <b>One place to block, whitelist and exclude IPs, and one feed every firewall can fetch.</b><br />
  A self-hosted Go API and web workspace with GeoIP enrichment and live activity updates.
</p>

<p align="center">
  <a href="#getting-started">Getting started</a> ·
  <a href="docs/readme-operations.md#api-endpoints">API</a> ·
  <a href="docs/readme-operations.md#configuration">Configuration</a> ·
  <a href="ENTRA_SETUP.md">Entra setup</a> ·
  <a href="TESTING.md">Testing</a>
</p>

<p align="center">
  <img src="assets/readme/threat-map.png" width="100%" alt="Threat map showing active blocked IP origins on a globe, with origin list, signal inspection and a 24-hour block trend" />
</p>

## Why Blocklist

- **Feeds for any firewall:** firewalls and WAFs pull a plain newline-separated
  blocklist from `/api/v1/raw` and an authenticated whitelist from
  `/api/v1/whitelists-raw`; sources push block/unblock actions to
  `POST /api/v1/webhook`.
- **Guard rails against self-inflicted outages:** the excluded list protects IPs,
  CIDRs and domains from accidental blocking, and CIDR prefix limits stop any
  single entry from switching off blocking for the whole address space.
- **Live, enriched view:** blocks are enriched with GeoIP country, city and ASN data
  (when MaxMind databases are configured),
  and the dashboard and threat map update over WebSockets.
- **Role-based access:** local accounts with TOTP, Microsoft Entra sign-in,
  custom roles and scoped API tokens, with separate event and system-audit logs.

## Quick start

Create a private, ignored `.env` with random `SECRET_KEY` (32+ characters), `GUI_PASSWORD`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. For a plain-HTTP test, also set `COOKIE_SECURE=false`. The base Compose file publishes port 5000 on all interfaces; apply the [loopback port override](#docker) before starting on a shared network.

```sh
docker compose -f docker-compose.go.yml config --quiet
docker compose -f docker-compose.go.yml up --build -d
docker compose -f docker-compose.go.yml logs --tail=100 app
```

When using a private override, add `-f <override-file>` after the base file in all three commands. Open `http://localhost:5000` and sign in as `admin` with your initial GUI password. Before using existing data or exposing the service, read [Getting started](#getting-started) and [Upgrading](docs/readme-operations.md#upgrading).

| Guide | Contents |
| --- | --- |
| [Getting started](#getting-started) | Docker, local development and initial sign-in |
| [Workspace and redesign](docs/readme-operations.md#workspace-and-redesign) | Navigation, dashboard, map and account UI |
| [Microsoft Entra login](docs/readme-operations.md#microsoft-entra-login) | App roles, group assignment, provisioning and verification |
| [Entra setup guide](ENTRA_SETUP.md) | Full registration, secret mounting and troubleshooting instructions |
| [Configuration](docs/readme-operations.md#configuration) | Environment variables and log-retention limits |
| [Regression tests](TESTING.md) | Unit, integration, browser, accessibility and visual checks |
| [Release instructions](.github/RELEASING.md) | Protected production approval, image publication and rollback |
| [Security checks](.github/SECURITY_CHECKS.md) | CI scanners and repository protection setup |

> [!NOTE]
> This README describes the current source tree. A running `latest` image only
> contains changes that have been published and pulled; editing or merging source
> does not by itself update an existing deployment.

## Architecture

```mermaid
graph LR
    Sources[Firewall/WAF/App] -->|Webhook| API[Blocklist API]
    API -->|Live state, sessions, queues| Redis[(Redis)]
    API -->|Persist| PG[(Postgres DB)]
    Redis -->|Pub/Sub| WS((WebSockets))
    WS -->|Update| UI[Dashboard UI]
    Firewall[Edge Firewall] -->|Fetch| API
```

PostgreSQL stores durable records, accounts, roles, tokens and logs. Redis supports
active state, sessions, rate limiting, task queues and cross-instance live updates.
The server embeds templates, JavaScript, styles and database migrations; Node.js
is a build/test dependency, not a production runtime dependency.

## Getting started

### Docker

Use Docker with Linux containers and Compose v2. The supplied
[Compose file](docker-compose.go.yml) builds the app and starts PostgreSQL and Redis
with persistent bind mounts.

1. Review its configuration before starting. It is an example with placeholder
   credentials, development database settings and port `5000` published on the
   host; it is not a production-ready secret configuration.
2. Set a strong, random `SECRET_KEY` of at least 32 characters, an initial
   `GUIPassword`, and unique PostgreSQL/Redis credentials. The Compose file
   requires `SECRET_KEY`, `GUI_PASSWORD`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`
   from the environment or an untracked `.env` file and refuses to start without
   them. Cookies are `Secure` by default, so serve the app over HTTPS or set
   `COOKIE_SECURE=false` for plain-HTTP local testing. Keep credentials aligned
   between the app and its dependencies, including the Redis health check. Store
   real values in a private, ignored Compose override or your deployment's secret
   manager, never in tracked files. A `.env` file alone does not replace hardcoded
   Compose values: explicitly reference or pass each variable. The Compose file
   hands these four values to the containers as files under `/run/secrets`, not
   as environment variables. The Redis password must not contain `"`, `\` or a
   line break. Compose does not notice a changed secret value on its own: after
   changing one, run `docker compose -f docker-compose.go.yml up -d --force-recreate`
   so every container gets the new value (changing `POSTGRES_PASSWORD` this way
   does not change the password inside an existing database).
   PostgreSQL and Redis are unencrypted on the private Compose network: set
   `POSTGRES_SSLMODE=require` (or stricter) for a remote database, and do not
   expose Redis beyond the host without a TLS tunnel; the app has no Redis TLS option.
3. For GeoIP downloads, set `GEOIPUPDATE_ACCOUNT_ID` and `GEOIPUPDATE_LICENSE_KEY` and
   make `./geoip_data` writable for the container's non-root user (on Linux:
   `mkdir -p geoip_data && sudo chown 100:101 geoip_data`). Country/city/ASN information
   depends on the available databases.
4. Start the configured stack:

   ```sh
   docker compose -f docker-compose.go.yml up --build -d
   docker compose -f docker-compose.go.yml logs --tail=100 app
   ```

   If using a private override, add `-f <override-file>` after the base file in
   both commands. For local-only use, **replace**, rather than append to, the base
   `5000:5000` port mapping. With **Docker Compose v2.24.4 or later**, use this in
   that private override:

   ```yaml
   services:
     app:
       ports: !override
         - "127.0.0.1:5000:5000"
   ```

   An ordinary `ports` list can retain the base all-interface binding alongside
   the loopback entry. `!override` replaces the list completely; see
   [Docker's merge rules](https://docs.docker.com/reference/compose-file/merge/#replace-value).
   Before running `up`, inspect the resolved configuration with the same files:

   ```sh
   docker compose -f docker-compose.go.yml -f <override-file> config
   ```

   Confirm `services.app.ports` contains **only one binding**: `host_ip: 127.0.0.1`,
   published port `5000`, target port `5000`. There must be no additional wildcard,
   `0.0.0.0` or `::` binding. Upgrade older Compose versions before using this
   example. The resolved configuration may include credentials; do not share it.
5. Open `http://localhost:5000`, sign in with `GUIAdmin` (default `admin`) and the
   configured initial password, then enroll an authenticator. Database migrations
   run on server startup. Changing `GUIPassword` later does not reset an existing
   account's password.

For production, configure HTTPS, secure cookies and narrowly scoped trusted
proxies; protect and back up both data stores. Read the [upgrade notes](docs/readme-operations.md#upgrading)
before starting a new image against existing data. Do not reuse disposable test
credentials or remove production data directories to resolve a startup problem.

### Docker run with existing data services

Use Compose for a fresh stack. The GHCR image runs the application alone, not PostgreSQL or Redis. To use it with existing data services, prepare a private `blocklist.env` from the [configuration reference](docs/readme-operations.md#configuration) and set `POSTGRES_URL` (with TLS for a remote database), `REDIS_HOST` and `REDIS_PORT`. Store the four secret values in `./secrets`, make them readable by the image's non-root user and keep them untracked.

```sh
docker run -d --name blocklist --restart unless-stopped \
  --network blocklist-private -p 127.0.0.1:5000:5000 \
  --env-file ./blocklist.env \
  --mount "type=bind,src=$PWD/secrets,dst=/run/secrets,readonly" \
  -e SECRET_KEY_FILE=/run/secrets/secret_key \
  -e GUIPassword_FILE=/run/secrets/gui_password \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
  -e REDIS_PASSWORD_FILE=/run/secrets/redis_password \
  ghcr.io/arumes31/blocklist:latest
```

Replace `blocklist-private` with your trusted data-service network. The public `latest` and `main` aliases were verified for Linux AMD64; use an immutable, verified digest for production. The image does not provision your database, Redis or persistent GeoIP files.

### Run from source

Use the Go version declared in [go.mod](go.mod), with PostgreSQL and Redis running.
Export the [configuration variables](docs/readme-operations.md#configuration) into the server process;
the Go binary does not automatically load `.env`.

```sh
go build -o blocklist-server ./cmd/server
./blocklist-server
```

On Windows, build `blocklist-server.exe` and run `./blocklist-server.exe`.
Background jobs run inside the server by default. To use the separate worker,
set `RUN_WORKER_IN_PROCESS=false` on the server and run `go run ./cmd/worker` with
the same storage, retention, `ENABLE_OUTBOUND_WEBHOOKS` and `GEOIPUPDATE_*`
configuration; a worker without the webhook switch discards queued deliveries.
Do not disable the in-process worker without replacing it if you need scheduled
cleanup and queued delivery. The standalone worker processes GeoIP jobs, but does
not queue the server's initial and periodic GeoIP downloads; plan them separately
for a split-worker deployment.

## Blocklist operations reference

<a name="workspace-and-redesign"></a><a name="dashboard-and-filtering"></a><a name="threat-map"></a><a name="accounts-roles-and-api-tokens"></a><a name="default-roles-and-recovery-administrator"></a><a name="account-search-and-access-status"></a><a name="api-token-compatibility"></a><a name="microsoft-entra-login"></a><a name="blocks-whitelists-and-exclusions"></a><a name="api-endpoints"></a><a name="configuration"></a><a name="event-and-system-audit-retention"></a><a name="testing"></a><a name="performance-and-observability"></a><a name="security-and-image-releases"></a><a name="security-notes-for-operators"></a><a name="upgrading"></a>

See the [operations reference](docs/readme-operations.md) for [configuration](docs/readme-operations.md#configuration), [security](docs/readme-operations.md#security-and-image-releases), and [upgrades](docs/readme-operations.md#upgrading).

## Project structure

- `cmd/server`: server entry point, embedded migrations, templates and static assets.
- `cmd/worker`: standalone background worker.
- `internal/api`: HTTP handlers, authentication/authorization, UI routes and WebSockets.
- `internal/app`, `internal/security`: startup shared by server and worker; HTTPS/proxy detection and outbound URL checks.
- `internal/config`, `internal/models`: configuration, permission catalog and data models.
- `internal/repository`: Redis/PostgreSQL access and migration compatibility tests.
- `internal/service`, `internal/tasks`: IP management, identity, DNS/GeoIP, maintenance and queued jobs.
- `internal/metrics`: Prometheus metrics.
- `scripts`, `tests`: asset/release helpers, JavaScript tests and isolated browser tests.
- `.github`: CI/security/release workflows and operating instructions.

## Contributing

Keep behavior changes covered by focused tests and run the relevant
[regression suites](TESTING.md). Keep shared UI changes consistent with
[DESIGN.md](DESIGN.md), review screenshot changes instead of blindly replacing
baselines, and update setup/upgrade documentation for configuration or migration
changes. Report security issues using [SECURITY.md](SECURITY.md), not public
reports containing credentials.

## License

[MIT](LICENSE).
