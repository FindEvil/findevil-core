# Find Evil Core

**Find Evil Core** is the open-source, self-hosted edition of Find Evil for digital forensics and incident response.

Upload forensic artifacts, run fast Rust and Python parsers (EVTX, MFT, Registry, Prefetch, Shellbags, Amcache, SRUM, UAL, Defender, PowerShell, IIS, and more), search timelines, run Sigma detections, and connect EDR and cloud data sources.

Looking for a fully managed multi-client SaaS? See **Find Evil Forensics** at [findevil.com](https://findevil.com).

## Quick Start

<!-- ONE-COMMAND-INSTALLER:START -->

**One-command install** (Docker + Compose v2 on macOS or Linux):

```bash
curl -fsSL https://raw.githubusercontent.com/FindEvil/findevil-core/main/install.sh | sh
```

The installer checks Docker, downloads `docker-compose.core.yml` (and `VERSION` if needed), creates a `.env` with generated secrets when none exists (never overwrites an existing `.env`), pulls release images, and starts the stack. Open **http://127.0.0.1/setup** for first-time account setup; after that, use **http://127.0.0.1/**.

Optional environment variables:

- `FINDEVIL_DIR` — install directory (default: `./findevil-core`, or `.` when `docker-compose.core.yml` is already present)
- `FINDEVIL_VERSION` — image tag (default: `v` + `VERSION`, e.g. `v0.1.0`)

<!-- ONE-COMMAND-INSTALLER:END -->

## Requirements

- Docker Desktop, or Docker Engine with the Compose plugin
- **16 GB RAM minimum** (no demo mode). Elasticsearch uses a single small node with a 2 GB Java heap alongside the API, Celery workers, PostgreSQL, Redis, and the Speakeasy sandbox.
- More than 10 GB of free disk space
- On Linux with Docker Engine, raise `vm.max_map_count=262144` for Elasticsearch before starting
- On Apple Silicon, set `TARGETARCH=arm64` when building locally
- On Windows, use Docker Desktop with the WSL2 backend and run commands inside a WSL2 Linux directory

## Manual & Source Install

### Manual Docker Compose

Once container images are published for a release (starting at `v0.1.0`), deploy with the pinned Core Compose file:

```bash
cp .env.example .env
# Edit .env to set POSTGRES_PASSWORD, DJANGO_SECRET_KEY, and INTEGRATION_CREDENTIALS_KEY
FINDEVIL_VERSION=v0.1.0 docker compose -f docker-compose.core.yml --env-file .env up -d
```

### From source

Run from the repository root:

```bash
cp .env.example .env
```

On Linux with Docker Engine, raise Elasticsearch's map count:

```bash
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf
sudo sysctl --system
```

Start the stack:

```bash
COMPOSE_PROFILES=dev docker compose -f docker-compose.yml -f docker-compose.dev-host-ports.yml up --build
```

Create an admin user on a fresh database (or use `/setup` on first run):

```bash
docker compose exec backend-dev python manage.py createsuperuser
```

Then open the Web UI at <http://localhost:3000> (API at <http://localhost:8000>). See [docs/docker.md](docs/docker.md) and [docs/README.md](docs/README.md) for operator details.

## Community & Contributing

- **Questions & ideas:** [GitHub Discussions](https://github.com/FindEvil/findevil-core/discussions)
- **Contributing guide & CLA:** [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md)

## Security

Report suspected vulnerabilities privately via GitHub Private Vulnerability Reporting or email [support@findevil.com](mailto:support@findevil.com). Never open a public issue or upload client evidence. See [SECURITY.md](SECURITY.md).

## License

Find Evil Core is free software under the GNU Affero General Public License, version 3 or any later version ([LICENSE](LICENSE)). See [LICENSING.md](LICENSING.md), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.