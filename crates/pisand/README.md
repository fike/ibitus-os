# `pisand` — Networking & WireGuard System Cotis

<!-- SPDX-License-Identifier: Apache-2.0 -->

`pisand` (*pysã* — "net") owns `PisanService` (`#![forbid(unsafe_code)]`), managing host links, routing, WireGuard tunnels, DHCPv4, SLAAC, and DNS without shelling out to `ip` or `nmcli`.

- **Key entrypoints:** `src/server.rs`, `src/sysfs.rs`
- **Capabilities (`v0.2.0`):** Safe `rustix::net` `NETLINK_ROUTE`, live WireGuard Generic Netlink, built-in DHCPv4 / RFC 4861 SLAAC / DNS configuration, and `/sys/class/net` + `/proc/net/dev` telemetry.
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p pisand --locked
```
