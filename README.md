# Find Evil Core

**Find Evil Core** is the open-source, self-hosted edition of Find Evil for AI-assisted digital forensics and incident response.

Upload forensic artifacts, run fast Rust and Python parsers (EVTX, MFT, Registry, Prefetch, Shellbags, Amcache, SRUM, UAL, Defender, PowerShell, IIS, and more), search timelines in Elasticsearch, run Sigma detections, and triage leads with an optional local [Ollama](https://ollama.com) or cloud LLM.

Looking for a fully managed multi-client SaaS? See **Find Evil Forensics** at [findevil.com](https://findevil.com).

## Find Evil Core vs. Find Evil Forensics

| Capability | Find Evil Core (Self-Hosted) | Find Evil Forensics (Hosted SaaS) |
| --- | --- | --- |
| Deployment | Self-hosted Docker Compose (`docker-compose.core.yml`) | Hosted by Find Evil at [findevil.com](https://findevil.com) |
| License | AGPL-3.0-or-later ([LICENSE](LICENSE)) | Commercial SaaS |
| Organizations | Single organization | Multi-client / multi-organization |
| Teammates | Up to 3 active teammates | Unlimited / per-plan |
| Parsers, AI & Sigma | Included | Included |
| EDR & cloud connectors | CrowdStrike, SentinelOne, Velociraptor, cloud storage | Included + managed integrations |
| Search & HA | Single small Elasticsearch node | Clustered / high-availability search |
| Enterprise governance | — | SSO, cross-org RBAC, compliance audit logs, per-client quotas |
| Memory analysis | Planned for **Core v1.1** | Hosted |

## Requirements

- Docker Desktop, or Docker Engine with the Compose plugin
- **16 GB RAM minimum** (no demo mode). Elasticsearch uses a single small node with a 2 GB Java heap alongside the API, Celery workers, PostgreSQL, Redis, and the Speakeasy sandbox.
- More than 10 GB of free disk space
- On Linux with Docker Engine, raise `vm.max_map_count=262144` for Elasticsearch before starting
- On Apple Silicon, set `TARGETARCH=arm64` when building locally
- On Windows, use Docker Desktop with the WSL2 backend and run commands inside a WSL2 Linux directory

## Release Quick Start (`docker-compose.core.yml`)

Once container images are published for a release (starting at `v0.1.0`), deploy with the pinned Core Compose file:

```bash
cp .env.example .env
# Edit .env to set POSTGRES_PASSWORD, DJANGO_SECRET_KEY, and INTEGRATION_CREDENTIALS_KEY
FINDEVIL_VERSION=v0.1.0 docker compose -f docker-compose.core.yml --env-file .env up -d
```

<!-- ONE-COMMAND-INSTALLER:START -->

**One-command installer:** not published yet. Until the first `v0.1.0` image release, use the source quick start below.

<!-- ONE-COMMAND-INSTALLER:END -->

## Source Quick Start (Local Development)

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

**Find Evil Forensics on AWS prod** (hosted Enterprise): start with [docs/aws-prod/RUNBOOK.md](docs/aws-prod/RUNBOOK.md) and the owner-only [docs/aws-prod/owner-checklist.md](docs/aws-prod/owner-checklist.md).

## Screenshots

Public screenshots will be added ahead of the `v0.1.0` release:

1. **Cases and evidence upload** — coming before `v0.1.0`
2. **Search and timeline** — coming before `v0.1.0`
3. **Sigma detections & AI triage** — coming before `v0.1.0`

## Community & Contributing

- **Questions & ideas:** [GitHub Discussions](https://github.com/FindEvil/findevil-core/discussions)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Contributing guide & CLA:** [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md)

## Security

Report suspected vulnerabilities privately via GitHub Private Vulnerability Reporting or email [support@findevil.com](mailto:support@findevil.com). Never open a public issue or upload client evidence. See [SECURITY.md](SECURITY.md).

## License

Find Evil Core is free software under the GNU Affero General Public License, version 3 or any later version ([LICENSE](LICENSE)). See [LICENSING.md](LICENSING.md), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.
