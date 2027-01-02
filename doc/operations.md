# Deployment and maintenance

[rrdp](../README.md) | [简体中文](operations.zh-CN.md) | [Configuration reference](README.md)

## Before installation

The packages target Linux 6.12 or newer with BPF, TCX, bpffs and cgroup v2. The CPU must support ARM64 or x86-64-v3. Install the matching package with `apt install ./rrdp_0.3.8-1_arm64.deb` or `dnf install ./rrdp-0.3.8-1.arm64.rpm` on ARM64. Verify the checksum against `SHA256SUMS` first. A new installation leaves activation to the administrator. Upgrades preserve edited configuration and do not automatically restart the old daemon.

The service runs as `rrdp` with `NoNewPrivileges=yes` and capabilities for networking, BPF, performance monitoring and access to IRQ files. The installer creates the account, `/etc/rrdp` and `/var/lib/rrdp`. Keep configuration files owned by `root:rrdp` with mode `0640`. Check the service can read any existing GeoIP database. Packaged examples and guides are in `/usr/share/doc/rrdp`.

On SELinux systems the installer uses `semodule` and `restorecon` to load `/usr/share/selinux/packages/rrdp.cil` and label files. The policy targets Debian’s default policy. Check for `rrdp_t` with `ps -eZ` and inspect AVC denials after startup. The package ships without a permissive exception. The default relay socket context is empty.

The GeoIP downloader uses the system CA bundle and resolver. If the service logs curl error 77, check that `ca-certificates` is installed and inspect AVC denials for `rrdp_t`. The module allows directory traversal for `cert_t` and read-only access to files labeled `cert_t` or `net_conf_t`. A failed update keeps the previous database.

On SELinux hosts the installer derives labels from the physical RX queues present at installation. Only their `rps_cpus` files receive the `rrdp_rps_t` label. The daemon retains read-only access to ordinary `sysfs_t` files. After replacing or renaming a NIC or adding queues, rerun `/usr/libexec/rrdp/configure-service` as root to refresh the local paths. No service restart is needed to refresh labels.

## Choose a packet path

The packaged [main template](../rrdp.toml) selects kernel forwarding with adaptive RPS and allows new connections on all managed interfaces. Before exposing a WAN, review the [firewall example](../examples/one-way.toml). Edit interface names in the main file and in each rule. If GeoIP rules are present, populate the cache while DNS and Internet access work.

```sh
rrdp check /etc/rrdp/config.toml
rrdp fetch /etc/rrdp/config.toml
rrdp plan /etc/rrdp/config.toml
```

`check` validates main configuration syntax and policy. `fetch` downloads and validates the GeoIP data. `plan` reads the current topology and cache. Its interface list may differ before the TAPs exist. `preview` samples the CPU and device state. `probe` also prepares the selected XDP program without attaching it or writing IRQ or RPS settings.

With `forwarding = "kernel"` Linux keeps the physical interfaces. TCX programs handle routing. XDP or RPS can spread receive processing. Older files without a `forwarding` key select this mode.

With `forwarding = "dpdk"` the physical ports carry frames and Linux sees two TAP devices named by `tap` in `ports.toml`. Ordinary eligible unicast traffic crosses the two DPDK ports directly. Host traffic, virtual exits, fragments, control protocols and unresolved neighbors use TAP and TCX with shared policy and connection state. AF_XDP is unused. Each RX or TX queue has a single owner.

DPDK requests one RX/TX queue pair per effective logical CPU in `monitor.cpus` on each port, up to the TAP limit of 64. With multiple queues, each worker owns the same queue index on both physical ports and both TAPs. Workers bind in ascending CPU order. CPU IDs must be below 1024. With one queue pair, one worker handles both directions or two workers split the directions if multiple CPUs are available. Workers inherit service priority. Sustained polling competes with other tasks on the same cores.

All ports use a common queue count at startup. AF_PACKET hashes flows onto queues. A few large flows can share a queue. Each physical port tries qdisc bypass and larger rings independently. If a probe fails, the port tries without bypass before reducing ring depth and probing both options again. Each direction uses 256 to 4096 frames per queue, up to 16384 per port. PCI tries hardware receive side scaling (RSS) if both NICs support it and verifies it after startup. A rejected deeper PCI RX ring falls back to standard depth. If multiqueue setup fails, the device releases the attempted layout and retries fewer pairs down to one. The `READY DPDK` log reports the active workers and queues. Base I/O, identity or ingress isolation failures stop startup.

The service sets `MemoryHigh=45%`, `MemoryMax=50%` and `MemorySwapMax=0`. The daemon also caps its address space, including mapped packet rings and huge pages, at half of physical memory at startup. Lower inherited limits and visible cgroup v2 memory caps take precedence. Startup reserves headroom for control, connection state and workers before sizing the DPDK pool, rings and queue count. Actual kernel allocations depend on configuration and kernel accounting. Reduce connection tracking capacity or CPU count if the minimum layout cannot fit.

With wake sources available, each worker checks after every 32 empty rounds. Multiqueue polling continues for 8 ms after work on that queue. Single-queue polling continues during dense traffic if the last productive round was less than 250 microseconds ago. Workers then wait for events for up to 5 ms. Steady traffic can keep workers fully busy. PCI and missing event sources use a short sleep.

## Preparing DPDK ports

Both [AF_PACKET](../examples/ports.toml) and [PCI](../examples/ports-pci.toml) examples pair each physical device with a TAP by array position. Copy one to `/etc/rrdp/ports.toml` and replace the example values. Changing port ownership can disconnect SSH. Keep a recovery path and save interface names, MAC addresses, network profiles, routes, offload settings and existing filters before switching.

When a physical port is absent, the service rechecks both devices every two seconds and extends its systemd startup deadline. There is no retry limit. A missing port can delay network startup indefinitely. A wrong device, conflicting name, occupied port or invalid configuration still fails validation.

* **AF_PACKET** keeps r8169. With `prepare_pci` the service checks device identity before renaming the two inactive, addressless devices. It installs ingress isolation before bringing the ports up. Previously prepared ports can be reused. Without this field the environment supplies the prepared ports. Each physical port needs MTU 1500, no master, no IP addresses, GRO off, automatic IPv6 address generation disabled and all multicast enabled. The second physical device also uses promiscuous mode. The sole clsact ingress filter is `matchall skip_hw action drop` to prevent duplicate delivery to Linux.
* **PCI** expects two RTL8125 devices already bound to `uio_pci_generic`, coherent DMA, physical address mode and huge pages mounted at `/dev/hugepages`. EAL requests 64 or 128 MiB. UIO has no DMA isolation. This path is experimental on ARM64. rrdp neither rebinds PCI devices nor requires DKMS.

For AF_PACKET boot preparation, make `tun`, `sch_ingress`, `cls_matchall` and `act_gact` available before startup. NetworkManager should ignore the physical ports and autoconnect the two logical devices using TAP profiles matched by name and driver `tun`. Set `tun.mode=tap`, `tun.pi=yes`, `tun.multi-queue=yes`, `tun.vnet-hdr=no` and `keep-configuration=no` for the matching devices. Disable autoconnection on superseded Ethernet profiles. Preserve the LAN addresses, WAN DHCP client ID, IPv6 settings and route metrics. DHCP renewal and router advertisements remain the network manager’s responsibility.

## Starting the service

`rrdp.service` runs `rrdp serve /etc/rrdp/config.toml` before `network-pre.target`. Stop conflicting routing services or irqbalance before activation. When early rules exist, the main process protects all interfaces named in early rules before notifying systemd. Readiness for network configuration can precede forwarding readiness. Use `systemctl enable rrdp.service` for the next boot or `systemctl start rrdp.service` on an already prepared system. Check `journalctl -u rrdp.service -b`, addresses, DHCP leases, default routes, DNS and both IP families. DPDK reports `DPDK ports ready` and later `READY DPDK`.

Each interface with early rules gets its own pinned TCX ingress and egress links. The service installs available guards while waiting for missing devices. A guard survives process exit. Keep a replacement device down until the service detects it and installs both links. For stable per-flow CPU placement, use `flow.mode = "rps"` with `rps_adaptive = false`. Adaptive mode requires unchanged receive counters and interface indices across the sampling interval before considering a CPU set change. Traffic arriving between samples and the actual write can still be reordered.

TCX caches up to 32 source and 32 destination lookups per CPU for the main routing table. A hit requires the same address family, full address and published snapshot revision. Publishing a snapshot invalidates older hits. Policy routes and GeoIP have separate lookups. Connection tracking keeps its existing lifetime rules.

<a id="changes"></a>

## Applying changes

**Upgrading to 0.3.12 requires a configuration change and a service restart.** Back up the working files before upgrading. Remove `routing.lan` and `routing.wan`. Put the existing device names in `routing.managed_interfaces` to retain queue management and reserve their port IDs. Keep named outputs and routing rules. In firewall rules replace `output` with `action`. Keep each early rule on the intended interface. The old fields are rejected.

For DPDK add `tap` to `ports.toml` in the order of the physical devices. For delegated relays set `routing.relay_io.ports` in downstream, upstream order. Run the new binary's `rrdp check /etc/rrdp/config.toml` before starting the new service. Check the DPDK mapping separately. A running older binary cannot load the new schema with `reload`.

| Command | Effect |
| --- | --- |
| `rrdp reload` or `systemctl reload rrdp.service` | The running process validates the entire file, stages a policy and acknowledges publication. TAPs, workers and connection tables stay in place. A rejected batch leaves the live configuration unchanged. |
| `rrdp restart` | Checks the installed main file, required GeoIP cache and DPDK port syntax, then submits a full nonblocking restart to systemd. A successful response confirms that the job was queued. PID 1 continues after SSH disconnects. |

Reload supports `routing.rules`, `routing.default_output`, ordinary rules in an existing firewall, `monitor.log_level` and `monitor.report_samples`. The firewall default can change if there are no early rules. Rules can be reordered and process names added or removed. A newly registered name covers sockets created after registration. Reordering keeps existing socket records for names that remain registered. New GeoIP groups must exist in the local database. Changed routing rules affect new connections. An access rule can still deny traffic, including management traffic. Rejection leaves the edited file on disk.

Reordering `routing.managed_interfaces`, IRQ or flow interface lists and rewriting the same explicit CPU set are equivalent. If reload reports changes to static settings, compare the named fields with the configuration at startup or the last successful reload.

Other changes require a restart. This includes forwarding mode, device identities, port settings, early protection, strict checking, CPU settings, connection limits and relay sockets. A restart can recreate TAPs and invalidate connections. Services using systemd `RestrictNetworkInterfaces=` can retain the old interface index. Restart affected gateways after the replacement interface becomes available. Verify `systemctl status rrdp.service` and the journal after reconnecting. A successful preflight cannot guarantee that devices will be available. Switching back to kernel mode requires restoring physical names, filters and network profiles first. `rrdp restore` restores recorded CPU settings only. Avoid removing pinned protection with `rrdp unguard IFACE` until alternate protection is in place.

## Relays

IPv4 and IPv6 each have their own service and JSON configuration. Install the optional packages if needed. Check `RELAY-SHA256SUMS` and configure each daemon before activation. Standalone mode opens its own sockets. For delegated I/O, enable `routing.relay_io.enabled`, then install the matching [IPv4 override](../examples/relay-io.conf) or [IPv6 override](../examples/relay-io-v6.conf) as `/etc/systemd/system/ipv4-relay.service.d/rrdp.conf` or `/etc/systemd/system/ipv6-relay.service.d/rrdp.conf`. Match the environment socket name to the main configuration. Remove any legacy shell check that exits after 60 seconds waiting for the socket. Keep `EnvironmentFile=/etc/rrdp/relay.env` for server UID verification. Run `systemctl daemon-reload` after editing units.

`After=rrdp.service` only orders simultaneous startup. Each relay is managed separately. rrdp can start and forward while both are absent. IPv4 relay 0.2.9 and IPv6 relay 0.3.8 recheck missing interfaces and retry missing listeners every two seconds without a retry limit, including at startup. Delegated mode always verifies the server UID and never switches to raw sockets. The IPv6 relay resumes router solicitation after reconnecting. After three successful sends it retries every 30 seconds until it can forward a router advertisement with a positive lifetime to all enabled LANs. A forwarded advertisement schedules a refresh at 75% of its router lifetime, with a minimum interval of 30 seconds. After upgrading the relay binaries, restart each relay once to load the new code. When TAPs are recreated, verify that other clients bound to the old interfaces have reconnected. The relay JSON files use the independent services’ own reload commands.
