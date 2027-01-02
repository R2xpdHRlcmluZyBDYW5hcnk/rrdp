# Configuration reference

[rrdp](../README.md) | [简体中文](README.zh-CN.md) | [Deployment](operations.md) | [Build](build.md)

- [Reading the configuration](#overview)
- [DPDK ports](#ports)
- [CPU and interrupts](#cpu)
- [Routing and exits](#routing)
- [Firewall and rule matching](#rules)
- [Connection tracking and NAT](#state)
- [Path MTU and TCP MSS](#mtu)
- [Relay socket and standalone services](#relays)

<a id="overview"></a>

## Reading the configuration

The service reads [`config.toml`](../rrdp.toml) at startup. [The full example](../examples/rrdp-full.toml) contains every main field in one valid file. Its forwarding mode, policy, log level and relay listener deliberately differ from the installed template. The example uses documentation addresses and requires a GeoIP cache. A rule targeting `tun0` will drop matching traffic while that exit is absent.

`rrdp check /etc/rrdp/config.toml` checks TOML syntax and policy constraints. It does not read `ports.toml` or the relay JSON files, open devices, check CPU availability or download data. Use [reload or restart](operations.md#changes) to apply edits. Kernel network events and GeoIP updates are handled while running.

The middle column shows the shipped value where one exists, otherwise a valid example. A `?` beside a field means it can be omitted from its parent table. Other fields are required when their table exists, including fields for disabled features. Quoted values are strings, bare numbers are integers, `true` and `false` are booleans. Unknown TOML fields are rejected. At least one of routing, IRQ control or receive steering must be enabled.

### Top level

| Field | Template or example | Meaning |
| --- | --- | --- |
| `forwarding`? | `"kernel"` | `"dpdk"` needs a DPDK build, routing and a sibling `ports.toml`. Omitting the key selects `"kernel"` for older configurations. Place it before the first table. |
| `qdisc`? | `"fq_codel"` | Kernel transmit scheduling. Accepts `"fq"`, `"fq_codel"` or `"system"`. |
| `tcp_congestion_control`? | `"bbr"` | Congestion control for new local TCP connections in kernel mode. Accepts `"bbr"` or `"system"`. |
| `monitor` | `[monitor]` | CPU pool, sampling and diagnostics. |
| `irq` | `[irq]` | Migration of eligible network interrupts. |
| `flow` | `[flow]` | Kernel receive steering. This table is also validated in DPDK mode. |
| `routing` | `[routing]` | Logical interfaces, policies, state tables and optional host services. |

### Kernel queues and TCP

Put both optional keys before the first table. Omitted keys use the template defaults. Select `"system"` independently to leave either function to the host. Changes require `rrdp restart`. DPDK validates both keys and ignores them at runtime.

`fq` schedules flows fairly and supports local socket pacing. `fq_codel` adds active queue management for persistent delays. Neither sets a link bandwidth limit. At startup and on device discovery, rrdp uses `tc` on `routing.managed_interfaces` when routing is enabled and on `flow.interfaces` when receive steering is enabled. Single queues use the root. Multiqueue devices keep an `mq` hierarchy with one scheduler per transmit queue. An implicit `mq 0:` needs a named `mq` root first. Switching may discard queued packets.

rrdp manages automatically assigned `pfifo_fast`, `fq` and `fq_codel` queues. It leaves `noqueue` and custom trees alone. Check existing policies with `tc -s qdisc show dev eth0`. Service stop restores queues still owned by rrdp from its journal. Default leaves of a previously named `mq` are restored with explicit handles. Reserve handles `4000:` through `5fff:` and `7000:` for rrdp.

A cgroup v2 eBPF sockops link selects BBR at active and passive TCP establishment for sockets under the cgroup mount in the service network namespace. This includes other applications in that namespace. The choice is independent of the system TCP default and writes no congestion control sysctl. Existing connections and forwarded TCP are unaffected. Applications can change the socket algorithm afterwards. Stopping the service removes the hook and leaves established connections intact. BBR, cgroup v2 and sockops support are required. Preload `tcp_bbr` if necessary. An unavailable algorithm or failed attachment is a startup error. Per-socket failures are counted and logged.

<a id="ports"></a>

## DPDK ports

[AF_PACKET example](../examples/ports.toml) and [PCI example](../examples/ports-pci.toml) are alternative contents of `/etc/rrdp/ports.toml`. Each position in `tap`, `wire`, `mac` and optional `prepare_pci` refers to the same device. Array order does not set routing priorities. The two physical devices must remain distinct from the TAPs.

### `ports.toml`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `backend` | `"af_packet"` | `"af_packet"` uses the Linux r8169 driver. `"pci"` expects pre-bound RTL8125 devices using `uio_pci_generic`. No automatic driver rebinding. |
| `tap` | `["eth1", "eth0"]` | Two distinct TAP names. Include each in `routing.managed_interfaces` or declare it as a named output. |
| `wire` | `["rrlan", "rrwan"]` | Two capture interface names for AF_PACKET, or two PCI addresses in `dddd:bb:ss.f` form for PCI. |
| `mac` | `["02:00:00:00:01:01", "02:00:00:00:02:01"]` | Two distinct nonzero unicast Ethernet addresses. Use the operational addresses, including any configured clones. |
| `prepare_pci`? | `["0000:01:00.0", "0000:02:00.0"]` | AF_PACKET with `serve` only. Two PCI addresses identify the devices that rrdp may rename and isolate. Omit for manually prepared ports. The test value `"veth"` is restricted to virtual pairs in a private network namespace. |

Port preparation runs before the network manager. A conflicting name, active unprepared port, existing IP address or unexpected device can stop startup. The [deployment guide](operations.md) describes prerequisites and the effect of changing modes.

<a id="cpu"></a>

## CPU and interrupts

### `[monitor]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `log_level`? | `"error"` | `"error"` is the fallback. `"info"` adds statistics, device changes, IRQ moves and update messages. Some startup messages are unconditional. |
| `cpus` | `"auto"` | Online CPUs allowed by process affinity. An explicit set such as `"0,2-5"` must be nonempty, contain only available CPUs and use IDs from 0 to 65535. DPDK requests one queue pair per effective logical CPU, up to 64. Driver and memory limits can reduce this count. Multiqueue CPU IDs must be below 1024. See the [operations guide](operations.md). |
| `interval_ms` | `3000` | Positive sampling interval in milliseconds. DPDK also checks routing events on a shorter wait capped at 350 ms. |
| `report_samples` | `10` | Positive number of monitoring iterations per periodic report. The duration depends on wakeups and the active backend. |

The effective process affinity includes systemd `AllowedCPUs=` and `CPUAffinity=` constraints. An explicit `monitor.cpus` set can narrow the pool. Out-of-range selections fail. Load-driven migration picks the least busy sampled eligible CPU without another managed interrupt from an up interface.

### `[irq]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Enables load-based migration of dedicated, active network interrupts with writable affinity. No effect on a PCI polling queue. |
| `interfaces` | `["eth0", "eth1"]` | Unique interface names. Required to be nonempty when enabled. AF_PACKET maps TAP names to their physical ports. |
| `busy_percent` | `50` | Minimum source CPU usage in percent, 0–100 inclusive. |
| `gap_points` | `20` | Minimum difference between source and target usage, 1–100 percentage points. |
| `consecutive` | `2` | Consecutive eligible samples needed for the same binding. At least 1. |
| `cooldown_ms` | `60000` | Positive delay in milliseconds after a migration decision before considering another move. |
| `verify_attempts` | `10` | Positive limit on readback attempts after an affinity write. |
| `verify_interval_ms` | `25` | Positive interval between readback attempts, in milliseconds. |

A move needs both thresholds. A target already handling another managed active interrupt is excluded. For example, a busy CPU at 70% and a free candidate at 45% satisfy the template thresholds. A candidate at 55% does not. Each decision selects at most one move. Among eligible moves, the scheduler first separates active IRQs that share a CPU.

A single interrupt vector moves as a unit. Its effective CPU can change again after the cooldown when the load shifts. RPS uses the flow hash to spread later receive processing even on a single RX queue. The IRQ target and the RPS CPU set are independent. Adaptive RPS tracks load during traffic and requires a repeated target, an expired cooldown and unchanged interface indices and receive counters over the sampling interval before changing the mask. Packets arriving after the last sample can still be reordered.

### `[flow]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Enables receive steering in kernel mode. DPDK bypasses the kernel XDP and RPS controllers. |
| `interfaces` | `["eth0", "eth1"]` | Unique interfaces whose receive processing is managed. Nonempty when enabled. |
| `mode` | `"rps"` | `"generic"` uses generic XDP, `"native"` requires driver support for XDP redirect, `"rps"` writes Linux receive packet steering masks. |
| `rps_adaptive`? | `true` | RPS only. Adjusts the CPU set by sustained load and per-core capacity. Explicit `false` or an omitted key keeps the full pool. |
| `rps_cooldown_ms`? | `30000` | Minimum time in milliseconds between successful adaptive RPS changes. Positive, defaults to 30000. |
| `slack_points` | `20` | XDP candidate window above the least busy CPU, 0–100 percentage points. |
| `choices` | `256` | XDP candidate table entries, 1–65536. Larger tables give finer weight resolution. |
| `queue_size` | `2048` | Per-CPU XDP redirect queue depth, 1–16384 packets. |
| `slots` | `262144` | Fixed XDP hash buckets, 1–16777216. Flows sharing a bucket use the same CPU. |
| `idle_ms` | `0` | Minimum idle time before XDP may reassign a bucket. Zero disables reselection. Milliseconds converted to nanoseconds must fit an unsigned 64-bit integer. |
| `key` | `"five_tuple"` | `"five_tuple"` groups ordinary TCP and UDP flows by addresses, ports and protocol. `"endpoints"` groups by addresses for traffic that may fragment. |

In both XDP modes, new buckets take turns across a weighted CPU list. Each CPU's entries are spaced through the list according to its spare capacity. The ingress interface selects one of 64 cursors. Interfaces sharing a cursor advance the same schedule. Updates affect new or expired buckets only. Concurrent arrivals and collisions can change the distribution. RPS uses the Linux flow hash and does not use this list.

IRQ and flow interface names use 1–15 ASCII letters, digits, dots, underscores or hyphens. The names `.` and `..` are invalid. In RPS mode, changing a mask can reorder packets within a flow. The service records each original mask and only restores a queue that still belongs to the same device and retains the value it applied.

<a id="routing"></a>

## Routing and exits

### `[routing]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Enables policy routing and its state tables. Required in DPDK mode. |
| `managed_interfaces`? | `["eth0", "eth1"]` | Unordered list of persistent ports. Defaults to empty. Reserve a slot even when a port is missing or down. Named outputs also reserve their slots. |
| `local_output` | `true` | Applies policy on host egress. Linux must first find a route through an attached device. Traffic confined to loopback does not reach this hook. |
| `auto_interfaces` | `true` | Discovers eligible UP Ethernet, bridge and tunnel interfaces, excluding bridge members and DPDK capture devices. |
| `import_policy` | `true` | Imports simple source-all Linux fwmark rules with masks before the first unmarked main lookup. Up to 16 layers across both families, tables 1–252. Other selectors may be skipped. |
| `masquerade4_from` | `[]` | Additional IPv4 ingress interfaces for source NAT on Ethernet egress. Exact names or one trailing wildcard, e.g. `["br-*"]`. |
| `masquerade6_from` | `[]` | Same selection for IPv6. An empty list adds no ingress-based translation. |
| `reverse_path` | `"off"` | Source validation. `"loose"` requires a return route, `"strict"` also checks the incoming port. Strict mode can reject asymmetric paths. |
| `forward_ipv4` | `false` | When true, sets `net.ipv4.ip_forward` to 1 at startup. False leaves it unchanged. TCX forwarding works independently. |
| `forward_ipv6` | `false` | When true, sets `net.ipv6.conf.all.forwarding` to 1. This can affect Linux router advertisement handling. |
| `default_output` | `"direct"` | Exit for unmatched new flows. `"direct"` looks up the route. A named exit selects that target. `"block"` is only valid in rules. |
| `rules` | `[ … ]` | Ordered list of up to 256 steering rules, possibly empty. See [match fields](#rules). |
| `outputs`? | `[routing.outputs.uplink]` | Map of unique output names to interface records. Names `direct` and `block` are reserved. |
| `firewall`? | `[routing.firewall]` | Omission allows new connections from both sides with strict checks off. The [one-way example](../examples/one-way.toml) is a section to append once. |
| `pmtu`? | `[routing.pmtu]` | Path MTU and TCP segment limits. Omitting the entire table selects the packaged table. |
| `conntrack` | `[routing.conntrack]` | Connection, prefix, fragment and NAT limits. |
| `relay_io` | `[routing.relay_io]` | Control socket and permitted relay services. |
| `geoip_file` | `"/var/lib/rrdp/geoip.dat"` | GeoIPList cache. Required groups come from both rule lists. No database is needed without GeoIP rules. |
| `update` | `true` | Downloads a missing cache on startup when needed and checks for updates. Offline boot requires a populated cache. |
| `interval_seconds` | `86400` | Seconds between regular GeoIP updates. Positive when updates are enabled. |
| `retry_seconds` | `1800` | Delay after a failed update in seconds. Positive when enabled. |
| `timeout_seconds` | `120` | Transfer timeout in seconds. Positive when enabled. |
| `max_bytes` | `67108864` | Maximum cache size in bytes, including local reads. The template allows 64 MiB. |
| `url` | `geoip.dat` | HTTPS data URL in the [template](../rrdp.toml). The file must contain all referenced groups. |
| `checksum_url` | `geoip.dat.sha256sum` | HTTPS location of the matching SHA-256 digest. A failed validation keeps the active data. |

The same rules apply on every port. In kernel mode with automatic discovery, a `direct`-only setup needs no named outputs or fixed list. With discovery off, declare each participating interface explicitly. Named outputs can also receive traffic. Up to 63 distinct routing ports can be active or reserved, including relay ports.

For a new transit flow, `output = "direct"` uses the route snapshot, including supported imported policy lookups followed by the main table. A more specific route wins within a table. Without a usable route the flow is dropped. Local `direct` keeps the interface chosen by Linux. To force a particular exit, use its name, for example `output = "uplink"`. A redirect to Ethernet with no explicit gateway uses the matching route or a default gateway belonging to that exit, otherwise it resolves the destination on the link. A missing named exit does not fall back to another one.

### `[routing.outputs.NAME]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `interface` | `"eth0"` | Unique Linux device. A missing explicit exit can drop traffic until it returns. |
| `id` | `1` | Unique integer from 1 to 62. The session table refers to exits by ID. |
| `gateway4` | `""` | Explicit IPv4 next hop. Empty uses the available route or link information. |
| `gateway6` | `""` | Explicit IPv6 next hop without a zone suffix. Empty allows automatic selection. |
| `masquerade4` | `false` | Translates the IPv4 source to the outgoing interface address. |
| `masquerade6` | `false` | Translates the IPv6 source to the outgoing interface address. |

Routing interface names use 1–15 ASCII letters, digits, dots, underscores, hyphens or `@`. A leading dot or hyphen is invalid. A dotted TOML key such as `"eth0.10"` needs quotes.

<a id="rules"></a>

## Firewall and rule matching

### `[routing.firewall]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `default` | `"drop"` | Unmatched new traffic is allowed with `"allow"` and denied with `"drop"`. |
| `strict` | `true` | Enforces stricter state checks for TCP and ICMP echo traffic. |
| `rules` | `[ … ]` | Up to 256 ordered access rules. Each requires `action = "allow"` or `action = "drop"`. |

Fields within a rule are combined with AND. The first match in each list wins. The firewall decides admission before steering chooses an exit. An existing session may keep its original exit. Each rule needs a condition and an action.

Both forwarding modes use TCX for local output. A cached local flow keeps its exit. For a new route decision, each rule checks packet fields, interface and GeoIP before requesting any required UID, process or service identity. Each lookup runs at most once per decision, including misses. A first match on `{local=true,mark=4096,output="direct"}` or DSCP skips identity lookups for later rules. An earlier process rule still takes priority.

While local process rules are active, a separate socket creation hook records matching creator IDs. Transit traffic cannot match local UID, process or service conditions.

MAC rules apply to both IPv4 and IPv6. For example, `{mac="02:00:00:00:00:21",protocol="udp",output="direct"}` selects direct routing for UDP from that source MAC. Transit rules see the received frame. Local output rules see the Ethernet header on the original egress. The address identifies the device on the current link. Traffic from another routed network shows the adjacent router’s MAC. MAC conditions never match on interfaces without an Ethernet header, such as TUN.

### Rule fields

| Field | Template or example | Meaning |
| --- | --- | --- |
| `output` | `"direct"` | Required in `routing.rules`. Select `"direct"`, `"block"` or a named output. |
| `action` | `"allow"` | Required in `routing.firewall.rules`. Select `"allow"` or `"drop"`. |
| `source`? | `"192.0.2.0/24:1024-65535"` | Source IP, CIDR or wildcard, optionally with a port or inclusive range. |
| `destination`? | `"[2001:db8::1]:443"` | Destination endpoint. Use brackets for IPv6 with a port. Both endpoints must use the same address family when specified. |
| `not_destination_port`? | `"8000-8010"` | Excludes a single port or an inclusive range. Ports span 0–65535. |
| `protocol`? | `"tcp"` | `any`, `tcp`, `udp`, `dccp`, `sctp`, `udplite`, `icmp`, `icmpv6`, `gre`, `esp`, `ah` or a quoted number 0–255. Port filters require a port-bearing protocol. |
| `mac`? | `"02:00:00:00:00:21"` | Source MAC, also accepted as `source_mac`. Six colon-separated hexadecimal byte pairs, case-insensitive. |
| `destination_mac`? | `"02:00:00:00:00:01"` | Destination MAC. If both MAC fields are present, both must match. |
| `dscp`? | `4` | Six-bit differentiated services code point, 0–63. |
| `interface`? | `"eth1"` | Ingress device or the original egress for locally generated packets. |
| `process`? | `"example"` | Socket creator’s Linux comm name, up to 15 ASCII bytes. Requires local socket tracking. |
| `service`? | `"example.service"` | Socket cgroup under `system.slice`. Include the `.service` suffix. |
| `uid`? | `1000` | Unsigned 32-bit socket owner ID, including zero. |
| `mark`? | `256` | Nonzero 32-bit mask. All selected bits must be present, so `(packet_mark & mark) == mark`. |
| `geoip`? | `"geoip:private"` | Destination group in GeoIPList. The prefix `geoip:` is mandatory. |
| `onlink`? | `true` | Matches a directly connected non-default route without a gateway. False inverts the condition. |
| `local`? | `true` | Matches packets originating on the router. False selects nonlocal origin. |
| `host_input`? | `true` | Matches packets addressed to the router. False excludes host input. |
| `icmp_type`? | `134` | Type number 0–255. Requires ICMP or ICMPv6. |
| `hop_limit`? | `255` | Exact IPv4 TTL or IPv6 hop limit from 0 to 255. |
| `early`? | `false` | Also installs this firewall rule in the boot guard for the specified interface. Requires `interface` and `host_input=true`. Excludes GeoIP, service, process and on-link tests. |

In the full example, a TCP SYN arriving on `eth1` from `192.0.2.25:50000` to `198.51.100.10:443` first passes the firewall rule for `eth1`. Its source port falls inside 1024–65535 and its destination matches the tunnel rule, so rrdp selects `tun0`. A different destination port skips that rule and evaluation continues.

<a id="state"></a>

## Connection tracking and NAT

All table sizes and lifetimes are positive integers. Time values in this table use seconds. Higher capacities use more kernel memory.

### `[routing.conntrack]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `sessions` | `65536` | Capacity of the session and reverse lookup maps. DPDK and TCX share state. |
| `prefixes` | `131072` | Combined route, proxy and GeoIP prefix budget per snapshot. Maximum 2147483647. Oversized updates retain the previous snapshot. |
| `fragments` | `4096` | Number of fragment associations. |
| `fragment_seconds` | `15` | Lifetime of a fragment association. |
| `handshake_seconds` | `60` | TCP handshake timeout. |
| `established_seconds` | `432000` | Established TCP idle timeout. |
| `closing_seconds` | `120` | Timeout while closing a TCP session. |
| `udp_seconds` | `30` | Base UDP timeout. |
| `udp_stream_after_seconds` | `2` | Minimum age for bidirectional UDP to qualify for the longer stream timeout. |
| `udp_stream_seconds` | `120` | Timeout for qualified UDP streams. |
| `icmp_seconds` | `30` | IPv4 ICMP state timeout. |
| `icmpv6_seconds` | `30` | ICMPv6 state timeout. |
| `other_seconds` | `60` | Timeout for other tracked protocols. |
| `nat_port_min` | `61000` | First translated port, at least 1. |
| `nat_port_max` | `65535` | Last translated port, inclusive. No smaller than the first and at most 65535. |
| `nat_attempts` | `16` | Maximum candidate ports tried per allocation, 1–64. |

<a id="mtu"></a>

## Path MTU and TCP MSS

Path MTU is the largest IP packet a path can carry without fragmentation. TCP MSS limits the payload of a segment. Clamping lowers an existing MSS option in SYN or SYN-ACK packets. It cannot increase an advertised value.

### `[routing.pmtu]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Enables PMTU processing. |
| `discover` | `true` | Enables path discovery and caching when PMTU is enabled. The DPDK transit path does not maintain a separate cache. |
| `minimum_ipv4` | `576` | IPv4 lower bound in bytes, at least 68. |
| `maximum_ipv4` | `1500` | IPv4 upper bound, from the minimum through 65535 bytes. |
| `minimum_ipv6` | `1280` | IPv6 lower bound in bytes, at least 1280. |
| `maximum_ipv6` | `1500` | IPv6 upper bound, from the minimum through 65535 bytes. |
| `cache_seconds` | `600` | Positive lifetime of a learned path entry in seconds. |
| `paths` | `16384` | Positive maximum number of cached paths. |
| `adjust_mss` | `{}` | Map of exact device names to pairs of MSS limits. Example `{ tun0 = { ipv4 = 1360, ipv6 = 1340 } }`. |
| `local_max_mss` | `{ ipv4 = 0, ipv6 = 0 }` | Additional caps for locally generated outbound TCP. |

### MSS limit pair

| Field | Template or example | Meaning |
| --- | --- | --- |
| `ipv4` | `0` | IPv4 payload cap in bytes, 32–65495. Zero disables this cap. |
| `ipv6` | `0` | IPv6 payload cap in bytes, 32–65475. Zero disables this cap. |

<a id="relays"></a>

## Relay socket and standalone services

### `[routing.relay_io]`

| Field | Template or example | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Opens a local listener for relay registrations. Neither relay has to be running for rrdp to start. |
| `ports`? | `["eth1", "eth0"]` | Required when enabled. Give the downstream and upstream device names in that order. Relay registration and ARP proxy handling use these roles. They do not select routing exits. |
| `socket` | `"rrdp.control"` | Abstract Unix socket name without the leading display character `@`. Match `RELAY_IO_SOCKET` in the relay unit. |
| `socket_context` | `""` | Optional SELinux socket creation context. Empty uses the domain default. |
| `ipv4_service` | `"ipv4-relay.service"` | Unit under `system.slice` permitted to request IPv4 roles. |
| `ipv6_service` | `"ipv6-relay.service"` | Unit permitted to request IPv6 roles. Must differ from the IPv4 unit. |
| `probe_timeout_ms`? | `250` | Positive timeout in milliseconds for local send confirmation, default 250. |

Socket and unit names contain 1–106 ASCII letters, digits or `-._@`. Without `RELAY_IO_SOCKET` the relays open their own sockets. Delegated mode uses `RELAY_IO_UID` from `/etc/rrdp/relay.env` to check the server identity. Omitting the UID expects a root peer. See [service setup](operations.md#relays).

### [IPv4 relay JSON](../components/ipv4-relay/config.json.example)

| Field | Template or example | Meaning |
| --- | --- | --- |
| `global`? | `{}` | Optional daemon-wide settings in `/etc/ipv4-relay/config.json`. |
| `interfaces` | `{ "lan": …, "wan": … }` | Map of logical names to IPv4 interface objects. |

### IPv4 global

| Field | Template or example | Meaning |
| --- | --- | --- |
| `log_level`? | `3` | Syslog severity threshold. Low three bits, 3 for errors, 4 warnings, 6 information and 7 debug. Overrides `-l`. |
| `stale_client_sweep_interval_seconds`? | `300` | Cleanup interval in seconds, 1–9223372036. Invalid values are rejected. |

### IPv4 interfaces.NAME

| Field | Template or example | Meaning |
| --- | --- | --- |
| `ifname`? | `"eth1"` | Linux interface. Required for new entries. Reload can reuse a known entry’s name. |
| `master`? | `false` | True marks an upstream. The default is downstream. |
| `arpproxy_routing`? | `true` | Learns routes for IPv4 proxy ARP clients. |

### [IPv6 relay JSON](../components/ipv6-relay/config.json.example)

| Field | Template or example | Meaning |
| --- | --- | --- |
| `global`? | `{}` | Optional daemon-wide settings in `/etc/ipv6-relay/config.json`. |
| `interfaces` | `{ "lan": …, "wan": … }` | Map of logical names to IPv6 interface objects. |

### IPv6 global

| Field | Template or example | Meaning |
| --- | --- | --- |
| `log_level`? | `3` | Syslog threshold using the low three bits. The same levels as IPv4 apply. |
| `send_prefix_deprecation`? | `true` | Advertises withdrawal of obsolete prefixes. A renewed live prefix cancels pending withdrawals. |
| `prefix_mismatch_packet_threshold`? | `3` | Positive number of mismatching packets needed to trigger prefix handling. |
| `send_prefix_deprecation_interval_seconds`? | `300` | Positive interval between withdrawal announcements in seconds. |
| `stale_client_sweep_interval_seconds`? | `300` | Client cleanup every 1–9223372036 seconds. IPv6 ignores out-of-range values. |

### IPv6 interfaces.NAME

| Field | Template or example | Meaning |
| --- | --- | --- |
| `ifname`? | `"eth1"` | Linux interface. New entries need a name. Existing names can be reused on reload. |
| `master`? | `false` | True selects upstream, false downstream. |
| `ndproxy_routing`? | `true` | Learns host routes for IPv6 neighbor proxy clients. |
| `ndp_from_link_local`? | `true` | Uses a link-local source for neighbor discovery. |
