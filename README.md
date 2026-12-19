# dash-operator

Out-of-band management for machines with a DMTF DASH controller (for example Realtek RealManage
NICs on AMD PRO systems), exposed two ways from one service:

- **MCP server**: tools for agents to read power state, power a machine on, off or reset it, choose
  the boot device, read hardware inventory and sensors, and attach remote media.
- **Prometheus exporter**: `/metrics` with power state, temperatures, fans and reachability per machine.

Machines are plain configuration: one entry per box (address and credentials reference). The same
binary runs in Kubernetes or on a laptop, so it still works when the cluster it manages is down.

## Status

Early. Nothing here is usable yet. First target hardware: GMKtec EVO-X5 Pro (Realtek RTL8127AP,
RealManage 2.0).

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
