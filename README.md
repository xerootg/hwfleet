# hwfleet

Hardware fleet management and out-of-band control for heterogeneous machines, built in Rust.

## Current scope: `hwfleet-oob` (DMTF DASH)

This workspace currently ships the out-of-band DASH management slice:

- **`hwfleet-oob-core`**: Pure OOB domain types (`TargetName`, redacted `Secret`, DMTF CIM `PowerState`, `PowerAction`, hardware inventory, sensor readings) and the `SafetyGuard` policy enforcing double opt-in for power actions. Zero `kube`, zero async, zero I/O, `#![forbid(unsafe_code)]`.
- **`hwfleet-oob-dash`**: Standard DMTF DASH client over WS-Management (HTTP 623 / HTTPS 664) with RFC 2617 / 7616 HTTP Digest authentication over `reqwest`. Handles multi-challenge `WWW-Authenticate` headers, single-item `Pull` pagination to `EndOfSequence`, and self-signed controller certificates (explicit per-target opt-in). Zero `kube`, publishable on its own.
- **`hwfleet-oob`**: Thin off-cluster / standalone binary serving:
  - **MCP server** (`POST /mcp`, streamable HTTP JSON-RPC 2.0, Bearer-token authenticated when configured) with tools to list targets, identify controllers, read power state and hardware inventory, and perform gated power actions (`on`, `off`, `cycle`, `reset`).
  - **Prometheus exporter** (`GET /metrics`) with per-target reachability, power state, controller/DASH firmware versions, scrape errors, request latency, and power action audit counters.
  - **Break-glass CLI** (`check`, `identify`, `power-state`, `inventory`) so the same binary works directly from a workstation when the cluster is unavailable.

## Safety model

Every power-changing action requires **both**:
1. `allow_power_control: true` set explicitly for that target in configuration (defaults to `false`).
2. `confirm: true` passed explicitly in the tool call.

Every power action attempt (allowed, denied, or failed) is emitted as a structured audit log event with caller, target, action, and outcome.

## Quick start

```sh
cargo build --release -p hwfleet-oob
export NODE_A_DASH_USER=operator
export NODE_A_DASH_PASS=secret
export HWFLEET_OOB_AUTH_TOKEN=replace-with-strong-token

# Validate configuration and credentials
./target/release/hwfleet-oob check --config examples/oob-config.yaml

# Run MCP + Prometheus server
./target/release/hwfleet-oob serve --config examples/oob-config.yaml

# Break-glass read-only CLI checks
./target/release/hwfleet-oob identify --config examples/oob-config.yaml node-a
./target/release/hwfleet-oob power-state --config examples/oob-config.yaml node-a
```

See [`examples/oob-config.yaml`](examples/oob-config.yaml) for the full configuration format.

## Development

Run all verification gates:

```sh
./scripts/check.sh
```

## License

[AGPL-3.0-only](LICENSE).
