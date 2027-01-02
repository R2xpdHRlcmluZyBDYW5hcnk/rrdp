# 部署与维护

[rrdp](../README.zh-CN.md) | [English](operations.md) | [配置参考](README.zh-CN.md)

## 安装准备

发行包面向支持 BPF、TCX、bpffs 和 cgroup v2 的 Linux 6.12 及以上版本。处理器须为 ARM64 或支持 x86-64-v3。先对照 `SHA256SUMS` 校验安装包。在 ARM64 上可用 `apt install ./rrdp_0.3.8-1_arm64.deb` 或 `dnf install ./rrdp-0.3.8-1.arm64.rpm` 安装。首次安装后需要手动启用服务。升级保留已修改的配置，不会自动重启旧进程。

主服务使用专用账户 `rrdp` 和 `NoNewPrivileges=yes`，保留网络、BPF、性能监测及访问 IRQ 文件所需的 Linux capabilities。安装时创建账户、`/etc/rrdp` 和 `/var/lib/rrdp`。配置文件属主和属组为 `root:rrdp`，权限为 `0640`。已有 GeoIP 数据库需要允许服务账户读取。随包文档和样例位于 `/usr/share/doc/rrdp`。

启用 SELinux 时，安装脚本通过 `semodule` 加载 `/usr/share/selinux/packages/rrdp.cil`，用 `restorecon` 恢复文件标签。模块面向 Debian default 策略。启动后通过 `ps -eZ` 检查进程域 `rrdp_t`，并查看 AVC 拒绝记录。发行包不带 permissive 例外。默认中继套接字上下文为空。

GeoIP 下载使用系统 CA 证书和域名解析配置。服务日志出现 curl 错误 77 时，请确认已安装 `ca-certificates`，并检查 `rrdp_t` 的 AVC 拒绝记录。策略允许服务穿过 `cert_t` 目录，并以只读方式访问标记为 `cert_t` 或 `net_conf_t` 的文件。更新失败时保留原数据库。

在 SELinux 系统上，安装程序按当前物理网卡的接收队列生成本机策略，只给这些队列的 `rps_cpus` 文件设置 `rrdp_rps_t` 标签。服务对普通 `sysfs_t` 文件仍只有读取权限。更换或重命名网卡、增加队列后，以 root 运行 `/usr/libexec/rrdp/configure-service` 刷新本机路径。刷新标签无需重启服务。

## 选择转发模式

[安装模板](../rrdp.toml) 默认选择内核转发和自适应 RPS，允许两端发起新连接。接入外网前请查看[单向防火墙示例](../examples/one-way.toml)，同步修改主配置及规则中的接口名。使用 GeoIP 规则时，需要在 DNS 和互联网可用时准备好缓存。

```sh
rrdp check /etc/rrdp/config.toml
rrdp fetch /etc/rrdp/config.toml
rrdp plan /etc/rrdp/config.toml
```

`check` 检查主配置语法和策略。`fetch` 下载并校验 GeoIP 数据。`plan` 读取当前拓扑和缓存，创建 TAP 前看到的接口可能与运行时不同。`preview` 采样 CPU 和设备状态。`probe` 还会准备选定的 XDP 程序，不挂载程序，也不写入 IRQ 或 RPS 设置。

`forwarding = "kernel"` 时，Linux 直接管理物理接口，TCX 程序负责路由，可以通过 XDP 或 RPS 分配收包处理。旧配置省略 `forwarding` 时也会选择此模式。

`forwarding = "dpdk"` 时，物理口收发以太网帧，Linux 使用两个由 `ports.toml` 中的 `tap` 命名的虚拟网卡。满足条件的普通单播流量由 DPDK 直接转发。本机流量、虚拟出口、分片、控制协议和邻居未解析等情况经 TAP 和 TCX 处理，共享策略及连接状态。此路径不使用 AF_XDP。每条收发队列由单一线程负责。

DPDK 按 `monitor.cpus` 的有效逻辑 CPU 数量为每个端口申请收发队列对，TAP 最多 64 对。多队列模式下，线程按 CPU 编号升序绑定，每个线程负责两侧物理口和两个 TAP 上同一编号的队列。CPU 编号须小于 1024。只有一对队列时，一个线程处理双向流量，若有多个 CPU 则由两个线程按方向分工。工作线程继承服务的调度优先级。持续轮询会占用同核任务的执行时间。

启动时，所有端口采用共同支持的队列数。AF_PACKET 按流哈希分队列，少量大流可能集中在一个队列。每个物理口单独尝试绕过排队规则和扩大环形缓冲。驱动拒绝某档配置时，先关闭该口的绕过选项，再逐档缩小缓冲并重新尝试。每队列每方向 256 到 4096 帧，每个端口每方向合计最多 16384 帧。PCI 在两侧均支持时尝试 RSS 硬件分流，启动后读回确认。更深的 PCI 接收队列失败时重试默认深度。多队列初始化失败时释放本轮资源并减少队列，最低为一对。日志中的 `READY DPDK` 给出实际线程数和队列数。基础收发、设备身份或入口隔离校验失败时停止启动。

服务启用 `MemoryHigh=45%`、`MemoryMax=50%` 和 `MemorySwapMax=0`。守护进程还将地址空间限制在启动时系统总内存的一半以内，保留更低的进程限制和可见的 cgroup v2 内存上限。该限制包含映射的收发环和大页。启动预算为控制面、连接跟踪和工作线程预留空间，再选择 DPDK 内存池、缓冲大小和队列数。内核分配的实际开销取决于配置和内核记账。预算不足时可减少连接跟踪容量或 CPU 数。

有事件源时，每 32 个空轮次检查一次等待条件。多队列模式在本队列处理报文后的 8 毫秒内继续轮询，单队列在流量密集且上次收包距今不足 250 微秒时继续轮询。随后等待收包事件，最长 5 毫秒。持续流量可能使工作线程长时间满载。PCI 或事件源不可用时使用短暂休眠。

## DPDK 端口准备

[AF_PACKET](../examples/ports.toml) 和 [PCI](../examples/ports-pci.toml) 样例按数组位置将物理口和 TAP 一一对应。选择一份作为 `/etc/rrdp/ports.toml` 并替换示例值。切换网卡归属可能断开 SSH，切换前需准备恢复通道，保存接口名、MAC、网络配置、路由、卸载设置和过滤器。

物理网口缺失时，服务每两秒重新检查两个设备，并向 systemd 延长启动等待时间。没有重试次数上限，物理口一直缺失可能使网络启动一直等待。设备身份不符、名称冲突、端口占用或配置错误仍会导致启动失败。

* **AF_PACKET** 保留 r8169。设置 `prepare_pci` 时，服务核对设备身份后对未启用且无地址的网卡改名，在启用网口前安装入口隔离。已准备的物理口可以复用。省略此项时需要外部完成准备。物理口 MTU 为 1500，无上层 master 和 IP 地址，关闭 GRO 和 IPv6 自动地址生成，接收全部组播，第二个物理口额外启用混杂模式。clsact 入口仅安装 `matchall skip_hw action drop`，防止 Linux 重复收到报文。
* **PCI** 需要两块预先绑定 `uio_pci_generic` 的 RTL8125、DMA 缓存一致性、物理地址模式和挂载于 `/dev/hugepages` 的大页。EAL 请求 64 或 128 MiB。UIO 没有 DMA 隔离，ARM64 上此路径仍属实验功能。rrdp 不切换 PCI 驱动，也不依赖 DKMS。

AF_PACKET 开机准备需要提前提供 `tun`、`sch_ingress`、`cls_matchall` 和 `act_gact`。NetworkManager 忽略物理口，按接口名及驱动 `tun` 匹配并自动连接两个逻辑接口。配置 `tun.mode=tap`、`tun.pi=yes`、`tun.multi-queue=yes`、`tun.vnet-hdr=no`，对相应设备设置 `keep-configuration=no`。关闭旧以太网配置的自动连接，保留 LAN 地址、WAN DHCP 客户端标识、IPv6 设置和路由优先级。DHCP 续租及路由通告仍由网络管理器处理。

## 启动服务

`rrdp.service` 在 `network-pre.target` 之前运行 `rrdp serve /etc/rrdp/config.toml`。启动前应停止冲突的路由服务及 irqbalance。存在早期规则时，主进程先为早期规则涉及的各个接口安装防护，再通知 systemd 可以开始配置网络。此时转发可能尚未就绪。`systemctl enable rrdp.service` 设置下次开机启动，准备完毕后也可用 `systemctl start rrdp.service` 启动。通过 `journalctl -u rrdp.service -b` 查看日志，核对地址、DHCP 租约、默认路由、DNS 及双栈连通性。DPDK 会先报告 `DPDK ports ready`，随后报告 `READY DPDK`。

每个配置了早期规则的接口独立固定收发两个 TCX 链接。等待缺失接口时，已出现的接口会先获得保护。进程退出后防护仍然保留。更换设备时，服务检测到新接口后会重新挂载，挂载前应保持新接口停用。需要稳定分流时，可设置 `flow.mode = "rps"` 和 `rps_adaptive = false`。开启自适应后，只有采样间隔内接口编号和收包计数均未变化，才会考虑调整核心集合。采样结束到写入之间到达的报文仍有乱序的可能。

TCX 在每个 CPU 上分别缓存 32 条源地址和 32 条目的地址的主路由表查询结果。只有地址族、完整地址和路由快照版本都相同时才复用。发布新快照后自动失效。策略路由和 GeoIP 仍分别查询，连接表的保留方式不变。

<a id="changes"></a>

## 配置变更

**升级到 0.3.12 需要迁移配置并重启一次服务。** 升级前备份现有文件，删除 `routing.lan` 和 `routing.wan`。把原有接口名填入 `routing.managed_interfaces`，保留队列管理范围和端口编号预留。命名出口和路由规则原样保留。防火墙规则中的 `output` 改为 `action`，逐条核对早期防护规则指定的接口。新版会拒绝旧字段。

使用 DPDK 时，在 `ports.toml` 中按物理口顺序填写 `tap`。使用委托中继时，按下游、上游的顺序填写 `routing.relay_io.ports`。启动前用新版执行 `rrdp check /etc/rrdp/config.toml`，另行核对 DPDK 端口映射。旧进程无法用 `reload` 切换到新版配置格式。

| 命令 | 生效方式 |
| --- | --- |
| `rrdp reload` 或 `systemctl reload rrdp.service` | 当前进程校验整份文件，准备并切换策略，然后返回结果。保留 TAP、工作线程及连接表。任一改动被拒绝时，原运行配置保持不变。 |
| `rrdp restart` | 检查已安装的主配置、所需 GeoIP 缓存及 DPDK 端口语法，再向 systemd 异步提交完整重启任务。成功返回表示任务已入队。SSH 断开后 PID 1 仍会继续执行。 |

热加载支持 `routing.rules`、`routing.default_output`、现有防火墙中的普通规则、`monitor.log_level` 和 `monitor.report_samples`。没有早期规则时还可以修改防火墙默认动作。可以增删进程名和调整规则顺序。新登记的进程名只对登记后创建的套接字生效。持续登记的名称在规则重排后仍能匹配原有的套接字记录。新增 GeoIP 分组须在本地数据库中存在。分流变更用于新连接。访问策略仍可能阻断流量，包括管理流量。重载失败时，磁盘文件保留编辑后的内容。

调整 `routing.managed_interfaces`、IRQ 或分流接口列表的顺序、改写同一组显式 CPU 编号不会触发重启要求。若热加载因静态设置变化被拒绝，检查返回的字段名，并对照服务上次启动或成功重载时的配置。

其他改动需要重启，包括转发模式、设备身份、网口、早期防护、严格检查、CPU 设置、连接容量和中继套接字。重启可能重建 TAP 并中断连接。设置了 systemd `RestrictNetworkInterfaces=` 的服务可能仍引用旧接口编号，需在新接口就绪后重启受影响的网关。重新连接后使用 `systemctl status rrdp.service` 及日志确认结果。预检无法保证实际网卡一定可用。切回内核模式前需恢复物理口名称、过滤器及网络配置。`rrdp restore` 只恢复已记录的 CPU 设置。使用 `rrdp unguard IFACE` 移除固定防护前应先准备其他防护措施。

<a id="relays"></a>

## 中继服务

IPv4 和 IPv6 中继各有独立服务及 JSON 文件。按需安装相应软件包，对照 `RELAY-SHA256SUMS` 校验，在启用前完成配置。独立模式下各自打开套接字。委托模式需要启用 `routing.relay_io.enabled`，将 [IPv4 覆盖配置](../examples/relay-io.conf) 或 [IPv6 覆盖配置](../examples/relay-io-v6.conf) 分别安装到 `/etc/systemd/system/ipv4-relay.service.d/rrdp.conf` 或 `/etc/systemd/system/ipv6-relay.service.d/rrdp.conf`。环境变量中的套接字名须与主配置一致。旧覆盖文件中若有等待套接字 60 秒后退出的脚本，需移除该项。保留 `EnvironmentFile=/etc/rrdp/relay.env` 校验服务端 UID。修改单元后运行 `systemctl daemon-reload`。

`After=rrdp.service` 只约束同时启动时的顺序。两个中继分别管理。即使都未启动，rrdp 也能启动并转发。IPv4 中继 0.2.9 和 IPv6 中继 0.3.8 从启动起每两秒复查缺失接口并重试未建立的监听，不限制重试次数。委托模式始终校验服务端 UID，不会退回原始套接字模式。IPv6 中继重连后重新发送路由器请求。成功发送三次后，每 30 秒继续请求，直到向所有已启用的 LAN 转发了路由器生存期大于零的通告。成功转发后，在生存期的 75% 处重新请求，间隔至少 30 秒。更新中继程序后，分别重启一次中继服务以加载新版。重建 TAP 后还需确认绑定旧接口的其他客户端已重新连接。中继 JSON 文件由各自服务的重载命令处理。
