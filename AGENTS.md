# AGENTS.md — `hwfleet` Workspace Rules

## Engineering Invariants

1. **Zero legacy:** Never add backwards-compatibility shims, schema converters, transitional adapters, or dead-code fallbacks. Replace wrong models or interfaces cleanly and update all callers, tests, and examples together.
2. **Git is for history — code describes the present:** Never name files, types, tests, fixtures, comments, or strings after prior audits, waves, tracks, sprints, phases, milestones (`Wave*`, `Phase*`, `M1`/`M2`, `v2`/`v3`), `"smell"`/`"followup"`/`"regression"` grab-bags, or `"fix for X"` lore. Describe current domain behavior and invariants directly.
3. **Compile-time encapsulation, SPOT & DRY:** Enforce subsystem boundaries through parse-don't-validate types, private fields, cohesive traits, exhaustive matches, and Cargo crate firewalls:
   - `hwfleet-model` owns the pure fleet domain types and fact vocabulary (identity, versions, capability levels, guards, facts): zero `kube`, zero `serde`, zero async, zero I/O, `#![forbid(unsafe_code)]`.
   - `hwfleet-formats` is the only crate that parses text formats (Baseline YAML, BIOS map data, fwupd JSON) into model types; it does no I/O.
   - Only `hwfleet-api` and `hwfleet-kube` see Kubernetes. Hardware backends never see kube or each other; OOB crates never see host crates.
   - v1 is read-only: no crate writes host configuration, firmware, or NVRAM.
   - `hwfleet-oob-core` owns pure OOB domain types, redacted `Secret`, and `SafetyGuard` with zero `kube`, zero `serde`, zero async, zero I/O, and `#![forbid(unsafe_code)]`.
   - `hwfleet-oob-dash` owns standard DMTF DASH over WS-Management (HTTP 623 / HTTPS 664, RFC 2617/7616 Digest auth) over a minimal blocking HTTP/1.1 transport with zero `kube` and `#![forbid(unsafe_code)]`. Vendor-specific in-band provisioning tools and proprietary key material never enter this repo.
   - `hwfleet-oob` owns off-cluster configuration parsing, the authenticated MCP server, Prometheus exposition, audit logging, and the CLI binary.
4. **Public-repo hygiene:** Never commit real IP addresses, hostnames, MAC addresses, serial numbers, usernames, passwords, certificates, or site topology. Use synthetic names (`node-a`, `node-b`) and RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in tests, docs, and examples.
5. **No ad-hoc source scanners as tests or CI checks:** Never write tests or scripts that grep, tokenize, or parse source files to police architecture or duplication. Enforce invariants at their owning crate and test observable behavior through real interfaces.
6. **Self-contained tests:** Build synthetic fixtures (`tempfile::tempdir()`) and in-process fake WS-Man servers (`hwfleet-oob-dash::testkit`); never depend on live hardware or local unversioned files in tests. Power-changing actions are tested only against in-process fakes.
7. **Safety lints:** Workspace lints enforce `unsafe_code = "forbid"`, `missing_debug_implementations = "warn"`, and Clippy denials on `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, and `dbg_macro`.

## Mandatory Verification Gates

Run `./scripts/check.sh` before committing or reporting completion:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo clippy --workspace --no-default-features --all-targets -- -D warnings`
4. `cargo test --workspace`
5. `cargo test --workspace --release`
6. `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
