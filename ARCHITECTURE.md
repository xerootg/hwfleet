# Architecture

`hwfleet` is organized as a Cargo workspace with strict crate firewalls enforcing dependency direction and safety invariants.

## Crate graph

```
hwfleet-oob (binary: MCP HTTP server, Prometheus /metrics, break-glass CLI)
  ├── hwfleet-oob-dash (standard DMTF DASH WS-Management client)
  │     └── hwfleet-oob-core (pure OOB domain types, redacted Secret, SafetyGuard)
  └── hwfleet-oob-core

host fleet side (read-only v1):
hwfleet-agent (binary, later PR)   hwfleet-controller (binary, later PR)
  └── collectors/backends ── hwfleet-drift ── hwfleet-desired
        │                                        │
        ├──── hwfleet-efivar ────────────────────┤
        └──── hwfleet-biosmap ───────────────────┤
                     └──── hwfleet-model ────────┘
                                  │
                    hwfleet-formats (only text-format parser)
                    hwfleet-testkit (synthetic host trees, dev-only)
```

### `crates/hwfleet-oob-core`
- Pure domain types with parse-don't-validate constructors: `TargetName`, `Secret` (redacts to `<redacted>` in `Debug`/`Display`), `PowerState` (DMTF CIM `CIM_AssociatedPowerManagementService.PowerState`), `PowerAction` (DMTF DSP1027 `RequestPowerStateChange`), `IdentifyInfo`, `PowerStatus`, `HardwareInventory`, `SensorReading`, `FanInfo`, `PowerChangeReceipt`.
- `SafetyGuard` enforces the double opt-in power control invariant: a power action executes only if both target policy (`allow_power_control == true`) and caller confirmation (`confirm == true`) are satisfied.
- Zero `kube`, zero `serde`, zero async, zero I/O, `#![forbid(unsafe_code)]`.

### `crates/hwfleet-oob-dash`
- Standard DMTF DASH over WS-Management (DSP0226 / DSP0227 / DSP1027) on HTTP (623) and HTTPS (664).
- Pure `digest` module parses multiple `WWW-Authenticate` challenges (selecting `Digest` when servers also advertise `Negotiate`) and computes RFC 2617 / 7616 MD5 and SHA-256 Digest authorization headers.
- Pure `xml` module builds SOAP 1.2 WS-Man envelopes (`Identify`, `Enumerate`, `Pull`, `RequestPowerStateChange`) and parses responses with `quick-xml`.
- Async `DashClient` over a minimal blocking HTTP/1.1 transport with explicit per-request deadlines (HTTP/1.1, TLS with explicit per-target `tls_insecure` opt-in for self-signed controller certificates). Handles controllers that close TLS without `close_notify` on HTTP 401 and controllers that return a single item per `Pull` regardless of `MaxElements` by looping until `EndOfSequence` (with a hard pull cap).
- Feature-gated `testkit` provides an in-process fake WS-Man server for deterministic integration testing of pagination, auth, faults, and power-state transitions without real hardware.
- Zero `kube`, publishable independently.

### `crates/hwfleet-oob`
- Off-cluster / standalone service binary with two listeners or one configurable listener serving:
  - `POST /mcp` — Streamable HTTP MCP endpoint (JSON-RPC 2.0) protected by constant-time Bearer token verification when an auth token is configured.
  - `GET /metrics` — Prometheus text exposition format (reachability, power state, firmware/DASH version info, scrape errors, request latency, power action audit counters).
  - `GET /healthz` and `GET /readyz` — liveness and readiness probes.
- Background poller refreshes per-target reachability and power state on a bounded schedule so Prometheus scrapes stay fast and never stall on unresponsive controllers.
- CLI subcommands (`check`, `identify`, `power-state`, `inventory`, `serve`) reuse the same config parser and `OobService` for break-glass workstation access.

## Host fleet side (read-only v1)

### `crates/hwfleet-model`
- Pure fleet domain model: `MachineIdentity` (DMI vendor/product, machine-id, MAC set; never serials), typed versions (`BiosVersion` with family prefix, `KernelRelease`, `FirmwareVersion`), `Tristate` for unreadable-never-clean facts, capability `Level`/`Provider`/`Reliability` (probing may only lower a level), profile `Guard`s, and the `FactSet` vocabulary (Secure Boot chain, kernel/lockdown/taint, pending reboot, DKMS matrix, out-of-tree module signers, watchdog and lockup policy, bonds/links, ESRT/fwupd inventory, BIOS store payloads, file expectations and leftovers).
- Zero kube, zero serde, zero async, zero I/O.

### `crates/hwfleet-efivar`
- efivarfs access with an injectable root: whole-file reads only, 4-byte attribute header stripped and checked, payload size bounded, GUID parse/format round-trip for `Name-GUID` file names.

### `crates/hwfleet-biosmap`
- BIOS setup varstore maps keyed by DMI product, BIOS version, and store GUID. Per-setting `verified_on` semantics: unverified settings decode as unmapped bytes, never named values; missing or size-mismatched stores are unreadable; ignore rules carry a reason and can never overlap a named setting. Pure byte-level diff helpers expose unmapped differences for drift.

### `crates/hwfleet-testkit`
- Synthetic host trees on tempdirs (`sys/`, `proc/`, `etc/`, efivarfs with correct attribute headers, module trees), built from placeholder identifiers only. No live hardware and no captured site data.
