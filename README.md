<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/latchkey-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/latchkey-light.svg">
  <img alt="Latchkey: plug-and-play authorization for ConnectRPC services" src=".github/assets/latchkey-light.svg" width="520">
</picture>

[![Release](https://img.shields.io/github/v/release/galaxy-io/latchkey?filter=v*)](https://github.com/galaxy-io/latchkey/releases)
[![Tests](https://github.com/galaxy-io/latchkey/actions/workflows/test.yaml/badge.svg)](https://github.com/galaxy-io/latchkey/actions/workflows/test.yaml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust: 2024 Edition](https://img.shields.io/badge/rust-2024_edition-orange.svg)](Cargo.toml)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-Ask-7B3FE4)](https://deepwiki.com/galaxy-io/latchkey)
[![Slack](https://img.shields.io/badge/slack-join-4A154B?logo=slack&logoColor=white)](https://join.slack.com/t/galaxy-io-community/shared_invite/zt-45qln0zg5-9CTvKVXugvh3sEhpD6KzJQ)

</div>

# Latchkey (`latchkey-rs`)

`latchkey-rs` is a complete, production-grade Rust (`2024 edition`) port of [galaxy-io/latchkey](https://github.com/galaxy-io/latchkey): plug-and-play authorization for ConnectRPC and gRPC services.

Before any product RPC reaches its handler, Latchkey answers one question: *May this subject perform this action on this kind of resource, and on this specific resource?* Products describe their domain in proto annotations, and Latchkey evaluates a fixed model of roles, groups and bindings and returns allow or deny.

Run Latchkey as a service that several products share (`latchkey-server`), or embed it in a single Rust product (`latchkey_server::embedded::Latchkey`) with nothing extra to deploy.

> [!WARNING]
> Latchkey is in early development. APIs, the Helm chart and the database schema may change between releases before v1.0.0, so pin a version and read the release notes before you upgrade.

## Architecture

For a deep dive into the crate layout, Go-to-Rust design mappings, and core traits, see [ARCHITECTURE.md](./ARCHITECTURE.md).

## Install

### Build from Source (Rust Workspace)

```sh
cargo build --release --bins
```

This builds the two binaries in `target/release/`:
- `latchkey` — Operator & administrator CLI (`crates/latchkey-cli`)
- `latchkey-server` — Standalone ConnectRPC/HTTP authorization server (`crates/latchkey-server`)

### Helm & Homebrew

Install the Helm chart from GitHub Container Registry:

```sh
helm upgrade --install latchkey oci://ghcr.io/galaxy-io/charts/latchkey \
  --set existingSecret=latchkey-db \
  --set identity.serviceIssuer=https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE \
  --set identity.oidc.audience=latchkey
```

See [Deploying Latchkey](https://latchkey.getgalaxy.io/pages/guides/deployment/overview) for the image, the database setup and the other ways to run it.

Install the `latchkey` CLI on macOS via Homebrew:

```sh
brew install --cask galaxy-io/tap/latchkey
```

Prebuilt binaries for Linux and macOS are on the [releases page](https://github.com/galaxy-io/latchkey/releases).

## Getting started

Run `latchkey-server` locally backed by SQLite or PostgreSQL:

```sh
# Run migrations and start the server
cargo run --bin latchkey-server -- -migrate
cargo run --bin latchkey-server
```

Register a domain or query permissions using ConnectRPC HTTP/JSON or the `latchkey` CLI:

```sh
cargo run --bin latchkey -- check --kind filament.pipeline --action read --resource pipe-1
cargo run --bin latchkey -- explain --kind filament.pipeline --action update --resource pipe-1
cargo run --bin latchkey -- roles list
cargo run --bin latchkey -- bindings list
```

Or call the ConnectRPC endpoint directly:

```sh
curl -X POST http://localhost:8080/latchkey.v1.DomainService/RegisterDomain \
  -H "Content-Type: application/json" \
  -d '{"domain": "filament", "version": "0.1.0", "kinds": [{"name": "filament.pipeline", "actions": ["ACTION_READ", "ACTION_UPDATE"], "resource_scoped": true}]}'
```

## Integrating a product

A product annotates its protos with the kinds it owns and the permission each RPC needs (`50001..=50005`), then installs the Latchkey Connect/HTTP interceptor:

```proto
rpc GetPipeline(GetPipelineRequest) returns (GetPipelineResponse) {
  option (latchkey.v1.requires) = {action: ACTION_READ};
}
```

The annotations drive both what the product registers (`latchkey_engine::compile::Compiler`) and what the interceptor enforces (`latchkey_engine::sdk::Interceptor`), so the two cannot drift. See [Integrating a product](https://latchkey.getgalaxy.io/pages/guides/usage/integrating).

## Deploying Latchkey

In service mode `latchkey-server` is a single static Rust binary over PostgreSQL 15+ (or SQLite for single-node/embedded deployments), with two replicas per tenant in Galaxy Cloud. In embedded mode (`latchkey_server::embedded::Latchkey`) it runs inside the host Rust service. Its tables always live in their own schema behind their own database roles (`latchkey_owner`, `latchkey_service`). See [Deploying Latchkey](https://latchkey.getgalaxy.io/pages/guides/deployment/overview).

## How it works

Each replica answers every check from a lock-free in-memory snapshot (`latchkey_engine::snapshot::Holder`) of the tenant's kinds, roles, bindings, subjects and groups, and Postgres holds the truth. Every write that can change a decision bumps the tenant's access revision in the same transaction and reaches every replica through a Postgres `LISTEN/NOTIFY` channel (`LISTEN latchkey`). Callers that need to read their own writes pass `min_revision` back (`Holder::at_least`). Errors, timeouts and an unreachable service all deny. See [Concepts](https://latchkey.getgalaxy.io/pages/guides/concepts/overview) and [Architecture](https://latchkey.getgalaxy.io/pages/guides/concepts/architecture).

## Workspace Architecture (`latchkey-rs`)

| Crate | Responsibility |
|---|---|
| `crates/latchkey-proto` | Protobuf / ConnectRPC request & response messages, custom options (`50001..=50005`), and unified/split procedure routing |
| `crates/latchkey-engine` | Core RBAC/ABAC evaluation (`check`, `explain`), lock-free `snapshot::Holder`, proto option `Compiler`, `FieldPath` extractor, `DecisionCache`, and product SDK |
| `crates/latchkey-datastore` | `Store` trait, `policy::Builder`, transactional write & audit engine, `SqliteStore` (WAL), `PostgresStore` (`PgListener` `LISTEN/NOTIFY`), and `export::copy` |
| `crates/latchkey-server` | ConnectRPC Axum server (all 28 RPCs across 9 services), `embedded::Latchkey`, `modules-identity` & OIDC authenticators, health probes, and SPA UI with CSP hash verification (`latchkey-server`) |
| `crates/latchkey-cli` | Operator & admin CLI with `boxed`/`plain` table formatting, PKCE/client-credentials auth, and `0600` atomic lockfile stores (`latchkey`) |
| `crates/latchkeytest` | In-memory SQLite test harness (`Engine`, `grant`, `revoke`, `purged`, `assert_mux_covered`) |

## Developing `latchkey-rs`

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
```

## Community

- Read the [Latchkey documentation](https://latchkey.getgalaxy.io).
- Ask questions and meet other users in the [Galaxy Slack community](https://join.slack.com/t/galaxy-io-community/shared_invite/zt-45qln0zg5-9CTvKVXugvh3sEhpD6KzJQ).
- Report bugs or propose features through [GitHub Issues](https://github.com/galaxy-io/latchkey/issues).
