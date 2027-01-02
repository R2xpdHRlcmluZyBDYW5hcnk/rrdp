# rrdp

[简体中文](README.zh-CN.md) | [Configuration](doc/README.md) | [Deployment](doc/operations.md) | [Build and test](doc/build.md)

rrdp is a dual-stack policy router for Linux. It selects an exit for each new flow using addresses, ports, protocols, GeoIP groups and local socket identity. A stateful firewall controls access independently of route selection.

Both forwarding modes use `rrdp.service`. The installation template selects kernel eBPF with adaptive RPS.

| `forwarding` | Packet path |
| --- | --- |
| `"dpdk"` | DPDK 26.11 forwards eligible traffic between two ports. Linux TAP interfaces and eBPF handle host traffic, virtual exits and exceptions. |
| `"kernel"` | Linux eBPF programs attached through TCX handle forwarding. Optional XDP or RPS distributes receive processing. |

## Getting started

The release packages target Linux 6.12 or later on ARM64 and x86-64-v3. Installation leaves the service disabled on a fresh system.

1. Set managed interfaces, named outputs and routing rules in [`/etc/rrdp/config.toml`](rrdp.toml). DPDK also needs [`ports.toml`](examples/ports.toml) in the same directory.
2. Choose an access policy. **The stock template allows new connections on all managed ports.** The [one-way firewall](examples/one-way.toml) limits new connections on the example external interface. Firewall rules require `action` and routing rules require `output`.
3. Run `rrdp check /etc/rrdp/config.toml`. This checks the main configuration. The [deployment guide](doc/operations.md) covers port ownership, GeoIP data, network startup and service activation.

The [complete example](examples/rrdp-full.toml) shows every main configuration field. The optional IPv4 and IPv6 relays run as [independent services](doc/operations.md#relays).

For changes to a running service, [reload policy in place or queue a full restart](doc/operations.md#changes).

[MIT license](LICENSE)
