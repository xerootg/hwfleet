# hwfleet-oob-dash

Standard DMTF DASH over WS-Management (HTTP 623 / HTTPS 664, RFC 2617 / 7616 Digest authentication) built on `reqwest`.

- Supports `Identify`, `Enumerate`/`Pull` pagination (including single-item-per-`Pull` firmware), `CIM_AssociatedPowerManagementService` power state reads, hardware inventory (`CIM_ComputerSystem`, `CIM_Chassis`, `CIM_BIOSElement`, `CIM_Processor`, `CIM_PhysicalMemory`, `CIM_NumericSensor`, `CIM_Fan`), and permit-gated `RequestPowerStateChange`.
- Zero Kubernetes dependencies; independently publishable under `AGPL-3.0-only`.
- Vendor-specific in-band provisioning protocols and proprietary key material are intentionally excluded.
