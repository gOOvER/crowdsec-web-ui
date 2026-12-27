# Changelog

All notable changes to the **gOOvER/crowdsec-web-ui** fork will be documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- **Official CrowdSec Hub Catalog & Automated Server Audit (`agent/main.go`, `shared/agent.ts`, `server/agent/*`, `client/src/pages/Nodes.tsx`)** — Added `GET /api/v1/hub?all=true` (`cscli hub list -a -o json`) and `GET /api/v1/audit` (scanning running systemd services, Docker containers, and listening TCP ports against installed collections). Upgraded the Hub Manager UI to separate **Installed** vs. **Official Catalog — Not Installed** (showing curated popular packages by default and full catalog search on input) and added a dedicated **Server-Audit & Vorschläge** tab with 1-click collection installs.
- **Go CrowdSec Node Agent Daemon (`agent/main.go`, `agent/main_test.go`, `agent/install.sh`, `.github/workflows/agent-release.yml`)** — Added a zero-dependency static Go binary (`crowdsec-node-agent`, ~6.75 MB for Linux `amd64`/`arm64`) with Bearer token auth (`subtle.ConstantTimeCompare`), optional source IP allowlist, allowlisted `cscli` hub management (`list`, `update`, `upgrade`, `install`, `remove`), custom YAML rule deployment with automatic `crowdsec -t` validation and rollback on failure, config snapshots + 1-click restore, and a 1-click Linux systemd installer.
- **Fleet Nodes & Rules Management Backend & UI (`shared/agent.ts`, `server/agent/*`, `client/src/pages/Nodes.tsx`, `client/src/components/Sidebar.tsx`)** — Added AES-256-GCM encrypted per-instance agent storage, ADMIN-only `/api/agents/*` API routes with audit logging, and a new **Nodes & Rules** page featuring Fleet status overview, Hub Manager (`cscli`), Custom YAML Rule editor with dry-run & 1-click multi-node Fleet Rollout, and Snapshot Rollback.
- **Fork Auto-Publish CI Workflow (`.github/workflows/fork-publish.yml`, `.gitattributes`)** — Added automated GHCR image builds (`ghcr.io/goover/crowdsec-web-ui:latest`) on pushes to `main` and LF line-ending enforcement for shell scripts and Dockerfiles.
