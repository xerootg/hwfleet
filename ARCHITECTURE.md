# Architecture

`hwfleet` is organized as a Cargo workspace with strict crate firewalls enforcing dependency direction and safety invariants.

## Crate graph

```
hwfleet-oob (binary: MCP HTTP server, Prometheus /metrics, break-glass CLI)
  ├── hwfleet-oob-dash (standard DMTF DASH WS-Management client over reqwest)
  │     └── hwfleet-oob-core (pure OOB domain types, redacted Secret, SafetyGuard)
  └── hwfleet-oob-core
```

### `crates/hwfleet-oob-core`
- Pure domain types with parse-don't-validate constructors: `TargetName`, `Secret` (redacts to `<redacted>` in `Debug`/`Display`), `PowerState` (DMTF CIM `CIM_AssociatedPowerManagementService.PowerState`), `PowerAction` (DMTF DSP1027 `RequestPowerStateChange`), `IdentifyInfo`, `PowerStatus`, `HardwareInventory`, `SensorReading`, `FanInfo`, `PowerChangeReceipt`.
- `SafetyGuard` enforces the double opt-in power control invariant: a power action executes only if both target policy (`allow_power_control == true`) and caller confirmation (`confirm == true`) are satisfied.
- Zero `kube`, zero `serde`, zero async, zero I/O, `#![forbid(unsafe_code)]`.

### `crates/hwfleet-oob-dash`
- Standard DMTF DASH over WS-Management (DSP0226 / DSP0227 / DSP1027) on HTTP (623) and HTTPS (664).
- Pure `digest` module parses multiple `WWW-Authenticate` challenges (selecting `Digest` when servers also advertise `Negotiate`) and computes RFC 2617 / 7616 MD5 and SHA-256 Digest authorization headers.
- Pure `xml` module builds SOAP 1.2 WS-Man envelopes (`Identify`, `Enumerate`, `Pull`, `Release`, `RequestPowerStateChange`) and parses responses with `quick-xml`.
- Async `DashClient` over `reqwest` (HTTP/1.1, rustls TLS with explicit per-target `tls_insecure` opt-in for self-signed controller certificates). Handles controllers that close TLS without `close_notify` on HTTP 401 and controllers that return a single item per `Pull` regardless of `MaxElements` by looping until `EndOfSequence` (with a hard pull cap).
- Feature-gated `testkit` provides an in-process fake WS-Man server for deterministic integration testing of pagination, auth, faults, and power-state transitions without real hardware.
- Zero `kube`, publishable independently.

### `crates/hwfleet-oob`
- Off-cluster / standalone service binary with two listeners or one configurable listener serving:
  - `POST /mcp` — Streamable HTTP MCP endpoint (JSON-RPC 2.0) protected by constant-time Bearer token verification when an auth token is configured.
  - `GET /metrics` — Prometheus text exposition format (reachability, power state, firmware/DASH version info, scrape errors, request latency, power action audit counters).
  - `GET /healthz` and `GET /readyz` — liveness and readiness probes.
- Background poller refreshes per-target reachability and power state on a bounded schedule so Prometheus scrapes stay fast and never stall on unresponsive controllers.
- CLI subcommands (`check`, `identify`, `power-state`, `inventory`, `serve`) reuse the same config parser and `OobService` for break-glass workstation access.
