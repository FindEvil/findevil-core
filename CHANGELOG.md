# Changelog

All notable changes to **Find Evil Core** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Added
- Initial self-hosted **Find Evil Core** release under AGPL-3.0-or-later (`LICENSE`).
- Forensic artifact parsers (EVTX, MFT, Registry, Prefetch, Shellbags, Amcache, SRUM, UAL, Defender, PowerShell, IIS, and more).
- AI investigation assistant, detection engine with Sigma support, and isolated Speakeasy malware-emulation sidecar.
- EDR connectors (CrowdStrike Falcon, SentinelOne, Velociraptor) and cloud-storage connectors for case intake.
- Single-node Elasticsearch search, single-organization workspace, and up to 3 active teammates.
- Pinned multi-arch container deployment via `docker-compose.core.yml` targeting 16 GB RAM hosts (no demo mode).
