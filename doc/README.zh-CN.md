# 配置参考

[rrdp](../README.zh-CN.md) | [English](README.md) | [部署](operations.zh-CN.md) | [构建](build.zh-CN.md)

- [如何阅读配置](#overview)
- [DPDK 端口](#ports)
- [CPU 和中断](#cpu)
- [路由与出口](#routing)
- [防火墙与规则匹配](#rules)
- [连接跟踪与地址转换](#state)
- [路径 MTU 与 TCP MSS](#mtu)
- [中继套接字与独立服务](#relays)

<a id="overview"></a>

## 如何阅读配置

服务启动时读取 [`config.toml`](../rrdp.toml)。[完整样例](../examples/rrdp-full.toml) 在一个有效文件中展示了主配置的所有字段。它的转发模式、访问策略、日志级别和中继监听与安装模板不同。样例使用文档示例地址，运行时需要 GeoIP 缓存。若 `tun0` 不存在，指向它的规则会丢弃匹配流量。

`rrdp check /etc/rrdp/config.toml` 检查 TOML 语法和策略约束，不读取 `ports.toml` 和中继 JSON，不打开网卡，也不检查可用 CPU 或下载数据。配置变更可通过[重载或重启](operations.zh-CN.md#changes)生效。运行期间会处理内核网络事件和 GeoIP 更新。

中列优先列出安装模板的值，模板没有该项时给出示例。字段名旁的 `?` 表示可从所属表中省略。只要该表存在，其余字段都要填写，即使对应功能已关闭。带引号的是字符串，数字为整数，`true` 和 `false` 为布尔值。未知 TOML 字段会被拒绝。路由、IRQ 调度、接收分流至少开启一项。

### 顶层

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `forwarding`? | `"kernel"` | `"dpdk"` 需要支持 DPDK 的构建、启用路由和同目录的 `ports.toml`。旧配置省略该字段时采用 `"kernel"`。该字段位于第一个表之前。 |
| `qdisc`? | `"fq_codel"` | 内核模式的发送队列，可选 `"fq"`、`"fq_codel"` 或 `"system"`。 |
| `tcp_congestion_control`? | `"bbr"` | 内核模式下新建本机 TCP 连接的拥塞控制，可选 `"bbr"` 或 `"system"`。 |
| `monitor` | `[monitor]` | CPU 候选范围、采样与诊断。 |
| `irq` | `[irq]` | 可迁移网卡中断的调度。 |
| `flow` | `[flow]` | 内核收包分流。DPDK 模式也会校验此表。 |
| `routing` | `[routing]` | 逻辑接口、策略、状态表及可选本机服务。 |

### 内核发送队列与 TCP

两个顶层字段都放在第一个表之前，省略时采用模板默认值。每个字段可独立设为 `"system"`，由系统管理对应功能。变更需要 `rrdp restart`。DPDK 模式解析但不应用这两项。

`fq` 在不同流之间调度，支持本机套接字指定发包节奏。`fq_codel` 结合公平调度与持续排队延迟控制。两者都不限制链路总带宽。管理范围包括启用路由时的 `routing.managed_interfaces` 和启用收包分流时的 `flow.interfaces`。服务启动及接口出现时通过 `tc` 检查队列。单队列网卡使用根队列，多队列网卡保留 `mq` 结构，按发送队列配置子队列。内核自动创建的 `mq 0:` 需要先换成带句柄的 `mq`。切换时可能丢弃队列中的包。

服务接管系统自动分配的 `pfifo_fast`、`fq`、`fq_codel`，跳过 `noqueue` 和其他自定义队列树。显式配置过队列的接口应先检查 `tc -s qdisc show dev eth0`。服务停止时通过恢复日志撤销仍由它管理的队列。原有带句柄的 `mq` 以独立句柄恢复默认子队列。保留句柄 `4000:` 至 `5fff:` 和 `7000:` 供服务使用。

BBR 通过 cgroup v2 的 eBPF sockops 在 TCP 主动或被动连接建立时设置，范围是挂载点下且与服务处于同一网络命名空间的套接字。包括同一命名空间内其他应用的新连接。设置不依赖系统 TCP 默认值，不写网络拥塞控制 sysctl。已有连接和过境 TCP 仍按原来方式运行。程序随后可自行更改套接字算法。停止服务会卸载挂钩，已建立的连接保留其算法。系统需支持 BBR、cgroup v2 和 sockops。缺少模块时先由管理员加载 `tcp_bbr`。启动时无法选择 BBR 或挂载程序会报错，个别套接字设置失败只记入错误计数。

<a id="ports"></a>

## DPDK 端口

[AF_PACKET 样例](../examples/ports.toml) 和 [PCI 样例](../examples/ports-pci.toml) 分别展示 `/etc/rrdp/ports.toml` 的两种写法。`tap`、`wire`、`mac` 和可选的 `prepare_pci` 数组按位置对应。数组顺序不决定选路优先级。物理口和 TAP 须使用不同名称。

### `ports.toml`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `backend` | `"af_packet"` | `"af_packet"` 使用 Linux r8169 驱动。`"pci"` 需要已绑定 `uio_pci_generic` 的 RTL8125。程序不会自动切换驱动。 |
| `tap` | `["eth1", "eth0"]` | 两个不同的 TAP 接口名。每个接口应列入 `routing.managed_interfaces` 或声明为命名出口。 |
| `wire` | `["rrlan", "rrwan"]` | AF_PACKET 使用两个收包接口名，PCI 使用两个 `dddd:bb:ss.f` 格式的地址。 |
| `mac` | `["02:00:00:00:01:01", "02:00:00:00:02:01"]` | 两个不同的非零单播以太网地址。若配置了克隆 MAC，使用实际生效的克隆值。 |
| `prepare_pci`? | `["0000:01:00.0", "0000:02:00.0"]` | 仅用于 `serve` 的 AF_PACKET 模式。两个 PCI 地址指定允许改名和隔离的物理端口。外部已准备好端口时省略。测试值 `"veth"` 仅限独立网络命名空间中的虚拟接口对。 |

网口准备早于网络管理器。名称冲突、未准备的网口已启用、已有 IP 地址或设备身份不符，都可能阻止启动。[部署指南](operations.zh-CN.md) 说明环境要求和模式切换的影响。

<a id="cpu"></a>

## CPU 和中断

### `[monitor]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `log_level`? | `"error"` | 省略时使用 `"error"`。`"info"` 额外记录统计、设备变化、中断迁移及更新情况。部分启动信息始终输出。 |
| `cpus` | `"auto"` | 从在线且进程获准使用的 CPU 中选择。显式列表如 `"0,2-5"` 必须非空，所有编号都可用，范围为 0 至 65535。DPDK 按有效逻辑 CPU 数申请队列对，最多 64 对，驱动或内存受限时自动减少。多队列模式要求 CPU 编号小于 1024。详见[运行指南](operations.zh-CN.md)。 |
| `interval_ms` | `3000` | 采样间隔，正整数，单位毫秒。DPDK 还会以最长 350 毫秒的等待周期检查路由事件。 |
| `report_samples` | `10` | 每次定期报告之间的监控循环次数，须大于零。实际时间随唤醒事件和后端变化。 |

systemd 的 `AllowedCPUs=` 和 `CPUAffinity=` 会限制进程可用范围。`monitor.cpus` 可以进一步缩小范围。超出范围的显式配置会报错。负载迁移在可用集合中选择采样负载最低且没有其他受管活动网卡中断占用的核心。

### `[irq]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `enabled` | `true` | 允许按负载迁移活跃、独占且可写亲和性的网卡中断。对 PCI 轮询队列无效。 |
| `interfaces` | `["eth0", "eth1"]` | 不重复的接口名，启用时列表非空。AF_PACKET 会把 TAP 接口名映射到物理口。 |
| `busy_percent` | `50` | 源 CPU 忙碌率下限，百分比，范围 0 至 100。 |
| `gap_points` | `20` | 源核和目标核的负载差下限，1 至 100 个百分点。 |
| `consecutive` | `2` | 同一绑定连续满足迁移条件的采样次数，至少 1 次。 |
| `cooldown_ms` | `60000` | 作出迁移决定后暂停下一次迁移的时间，正整数，单位毫秒。 |
| `verify_attempts` | `10` | 写入亲和性后回读确认的次数上限，须大于零。 |
| `verify_interval_ms` | `25` | 回读重试间隔，正整数，单位毫秒。 |

一次迁移必须同时满足两个阈值。已处理其他受管活跃中断的 CPU 不参与候选。例如源核忙碌率为 70% 时，按模板阈值，忙碌率为 45% 的空闲候选核满足条件，55% 的不满足。每次决策最多迁移一个中断。多个中断满足条件时，优先分开挤在同一核心上的活跃中断。

单个中断向量只能整体迁移。冷却结束后，处理它的核心可以随负载再次改变。即使网卡只有一个接收队列，RPS 也能按流哈希分配后续收包处理。中断迁移与 RPS 核心集合分别管理。自适应 RPS 在有流量时持续采样负载，只有候选集合连续相同、冷却结束，且采样间隔内接口编号与收包计数均未变化时才调整掩码。最后一次采样与写入之间到达的包仍可能乱序。

### `[flow]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `enabled` | `true` | 在内核模式下开启收包分流。DPDK 不运行内核 XDP 或 RPS 调度器。 |
| `interfaces` | `["eth0", "eth1"]` | 由程序管理收包的接口名列表，不可重复，启用时非空。 |
| `mode` | `"rps"` | `"generic"` 使用通用 XDP，`"native"` 要求驱动支持 XDP 重定向，`"rps"` 写入 Linux 接收包分流掩码。 |
| `rps_adaptive`? | `true` | 仅用于 RPS，根据持续负载和各核算力调整参与集合。显式设置为 `false` 或省略此项时保留完整 CPU 集合。 |
| `rps_cooldown_ms`? | `30000` | 两次成功调整自适应 RPS 的最小间隔，正整数，默认 30000 毫秒。 |
| `slack_points` | `20` | XDP 候选 CPU 相对最闲核允许高出的忙碌率，0 至 100 个百分点。 |
| `choices` | `256` | XDP 候选表项数，1 至 65536。表越大，权重粒度越细。 |
| `queue_size` | `2048` | XDP 重定向到每个 CPU 的队列深度，1 至 16384 个包。 |
| `slots` | `262144` | 固定 XDP 哈希桶数量，1 至 16777216。同一桶内的流使用同一个 CPU。 |
| `idle_ms` | `0` | XDP 可重选桶所属 CPU 前所需的连续空闲毫秒数。零关闭重选。换算为纳秒后须能放入 64 位无符号整数。 |
| `key` | `"five_tuple"` | `"five_tuple"` 按地址、端口和协议划分普通 TCP 和 UDP 流。`"endpoints"` 按两端地址分组，适合可能分片的流量。 |

两种 XDP 模式都按剩余算力分配候选表项，将同一核心的表项分散排列。每个新桶按顺序取一个表项。入接口编号决定使用 64 个轮转位置中的哪一个，映射到同一位置的接口共用进度。更新权重只影响新桶和已过期的桶。并发到达和哈希冲突可能影响实际分布。RPS 使用 Linux 的流哈希，不使用该表。

IRQ 和 flow 接口名为 1 至 15 个 ASCII 字母、数字、点、下划线或连字符，不允许 `.` 和 `..`。RPS 掩码变更可能造成流内乱序。程序记录原掩码，恢复时只处理仍属于同一设备且保留程序写入值的队列。

<a id="routing"></a>

## 路由与出口

### `[routing]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `enabled` | `true` | 启用策略路由及状态表。DPDK 模式下必须开启。 |
| `managed_interfaces`? | `["eth0", "eth1"]` | 长期管理的接口名列表，顺序任意，默认空。接口暂时缺失或停用时仍保留编号。命名出口也保留编号。 |
| `local_output` | `true` | 在本机发包时应用策略。Linux 须先选出经过受管接口的路由。仅经过回环的报文不会到达此挂点。 |
| `auto_interfaces` | `true` | 自动发现已启用的以太网、网桥和隧道，跳过网桥从接口及 DPDK 物理收包口。 |
| `import_policy` | `true` | 导入首条无标记 main 查询之前、源为 all 的简单 Linux fwmark 和掩码规则。双栈合计最多 16 层，表号 1 至 252。其余选择条件可能被跳过。 |
| `masquerade4_from` | `[]` | 从这些接口收到的 IPv4 流量经以太网出口时额外执行源地址转换。可用精确名称或一个末尾通配符，如 `["br-*"]`。 |
| `masquerade6_from` | `[]` | 按相同规则选择 IPv6 来源接口。空列表不额外按来源启用转换。 |
| `reverse_path` | `"off"` | 源地址反向检查。`"loose"` 要求存在返回路由，`"strict"` 还检查入接口。严格模式可能拒绝非对称路由。 |
| `forward_ipv4` | `false` | 为真时启动时将 `net.ipv4.ip_forward` 设为 1。为假时保留原值。TCX 转发独立工作。 |
| `forward_ipv6` | `false` | 为真时将 `net.ipv6.conf.all.forwarding` 设为 1，可能改变 Linux 处理路由通告的方式。 |
| `default_output` | `"direct"` | 未匹配新流的出口。`"direct"` 查路由，指定名称则选择相应出口。`"block"` 仅用于规则。 |
| `rules` | `[ … ]` | 按顺序匹配的分流规则，最多 256 条，允许空列表。见[匹配字段](#rules)。 |
| `outputs`? | `[routing.outputs.uplink]` | 出口名到接口记录的映射。名称唯一，保留 `direct` 和 `block`。 |
| `firewall`? | `[routing.firewall]` | 省略时允许所有受管接口发起新连接，关闭严格检查。[单向防火墙示例](../examples/one-way.toml) 是可追加一次的配置段。 |
| `pmtu`? | `[routing.pmtu]` | 路径 MTU 及 TCP 分段限制。整表省略时使用内置模板。 |
| `conntrack` | `[routing.conntrack]` | 连接、前缀、分片及 NAT 限制。 |
| `relay_io` | `[routing.relay_io]` | 控制套接字与允许接入的中继服务。 |
| `geoip_file` | `"/var/lib/rrdp/geoip.dat"` | GeoIPList 缓存路径。所需分组取自两个规则列表。没有 GeoIP 规则时无需数据库。 |
| `update` | `true` | 需要时在启动阶段下载缺失缓存并定期更新。离线启动需要预先准备缓存。 |
| `interval_seconds` | `86400` | 正常更新间隔，单位秒。开启更新时须大于零。 |
| `retry_seconds` | `1800` | 更新失败后的重试间隔，单位秒。开启更新时须大于零。 |
| `timeout_seconds` | `120` | 下载超时，单位秒。开启更新时须大于零。 |
| `max_bytes` | `67108864` | 数据库大小上限，单位字节。本地读取也受此限制，模板允许 64 MiB。 |
| `url` | `geoip.dat` | [模板](../rrdp.toml) 中的 HTTPS 数据地址。文件须包含用到的全部分组。 |
| `checksum_url` | `geoip.dat.sha256sum` | 与数据库配套的 SHA-256 摘要 HTTPS 地址。验证失败时继续使用当前数据。 |

所有接口使用同一套规则。内核模式下，启用自动发现且只用 `direct` 时，可以省略固定接口列表和命名出口。关闭自动发现时，需显式声明参与转发的接口。命名出口也能接收流量。受管、自动发现、命名出口和中继接口合并去重后最多占用 63 个端口编号。

新建转发连接命中 `output = "direct"` 时，rrdp 使用路由快照，先看已导入且匹配的策略路由，再查主路由表。同一张表内优先匹配更具体的前缀。没有可用路由时丢弃。本机发包命中 `direct` 时保留 Linux 已选的接口。需要固定出口时写出口名，例如 `output = "uplink"`。重定向到以太网接口且未填写网关时，优先使用该接口的匹配路由或默认网关，否则尝试在该链路上解析目的地址。指定出口缺失时不会改走其他接口。

### `[routing.outputs.NAME]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `interface` | `"eth0"` | 唯一的 Linux 接口。明确指定的出口缺失时，匹配的流量可能被丢弃，直至接口恢复。 |
| `id` | `1` | 1 至 62 范围内的唯一整数。会话表按编号引用出口。 |
| `gateway4` | `""` | IPv4 下一跳地址，留空时使用可用路由或链路信息。 |
| `gateway6` | `""` | IPv6 下一跳地址，不带区域后缀。留空时自动选择。 |
| `masquerade4` | `false` | 将 IPv4 源地址转换为出口接口地址。 |
| `masquerade6` | `false` | 将 IPv6 源地址转换为出口接口地址。 |

路由接口名由 1 至 15 个 ASCII 字母、数字、点、下划线、连字符或 `@` 组成，不能以点或连字符开头。含点的 TOML 键名如 `"eth0.10"` 需要引号。

<a id="rules"></a>

## 防火墙与规则匹配

### `[routing.firewall]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `default` | `"drop"` | 新流量未匹配规则时，`"allow"` 放行，`"drop"` 丢弃。 |
| `strict` | `true` | 加强 TCP 状态及 ICMP 回显报文检查。 |
| `rules` | `[ … ]` | 最多 256 条有序访问规则。每条须填写 `action = "allow"` 或 `action = "drop"`。 |

同一条规则中的条件必须同时成立，每个列表取首个匹配项。防火墙先决定是否接纳新连接，分流再选择出口。已建立的会话可能沿用原出口。每条规则都需要条件和动作。

两种转发模式都使用 TCX 处理本机出站分流。已有连接命中缓存时沿用原出口。对需要选路的新流量，按顺序先检查当前规则的报文字段、接口和 GeoIP，再按需查询 UID、进程名和服务。每种身份在一次匹配中最多查询一次，查不到也会记住结果。例如首条 `{local=true,mark=4096,output="direct"}` 命中后，不会为后面的进程规则查套接字。DSCP 规则同理。若进程规则排在前面，则优先检查该规则。

配置本机进程分流规则时，内核会在创建套接字时记录匹配的进程名标识。该步骤独立于发包时的规则匹配。转发流量不匹配本机 UID、进程或服务。

同一条 MAC 规则同时适用于 IPv4 和 IPv6。例如，`{mac="02:00:00:00:00:21",protocol="udp",output="direct"}` 让来自该源 MAC 的 UDP 流量直连。转发流量匹配收到的以太网帧，本机出站匹配选路前出口上的帧。MAC 地址只标识当前二层链路上的设备，经过另一台路由器时看到的是相邻路由器的地址。TUN 等没有以太网头的接口跳过带 MAC 条件的规则。

### 规则字段

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `output` | `"direct"` | 仅用于 `routing.rules`，必填。可选 `"direct"`、`"block"` 或命名出口。 |
| `action` | `"allow"` | 仅用于 `routing.firewall.rules`，必填。可选 `"allow"` 或 `"drop"`。 |
| `source`? | `"192.0.2.0/24:1024-65535"` | 源 IP、CIDR 网段或通配符，可附单个端口或闭区间。 |
| `destination`? | `"[2001:db8::1]:443"` | 目标端点。IPv6 带端口时用方括号。两端都指定地址时必须同属一个地址族。 |
| `not_destination_port`? | `"8000-8010"` | 排除一个端口或一个闭区间。端口范围为 0 至 65535。 |
| `protocol`? | `"tcp"` | 可选 `any`、`tcp`、`udp`、`dccp`、`sctp`、`udplite`、`icmp`、`icmpv6`、`gre`、`esp`、`ah` 或带引号的 0 至 255 协议号。端口过滤需要带端口的协议。 |
| `mac`? | `"02:00:00:00:00:21"` | 源 MAC 地址，可写作 `source_mac`。六组两位十六进制数，用冒号分隔，忽略大小写。 |
| `destination_mac`? | `"02:00:00:00:00:01"` | 目的 MAC 地址，与源 MAC 同时指定时两者都要匹配。 |
| `dscp`? | `4` | 六位差分服务代码点，范围 0 至 63。 |
| `interface`? | `"eth1"` | 入接口，本机发包时为原始出接口。 |
| `process`? | `"example"` | 创建套接字的 Linux 进程短名，最多 15 个 ASCII 字节。需要本机套接字跟踪。 |
| `service`? | `"example.service"` | 套接字所属的 `system.slice` 服务控制组，名称包含 `.service` 后缀。 |
| `uid`? | `1000` | 套接字所有者的 32 位无符号用户编号，允许 0。 |
| `mark`? | `256` | 非零的 32 位掩码。所选位必须全部置位，即 `(packet_mark & mark) == mark`。 |
| `geoip`? | `"geoip:private"` | GeoIPList 中的目标地址分组。必须带 `geoip:` 前缀。 |
| `onlink`? | `true` | 匹配没有网关的直连非默认路由。为假时取反。 |
| `local`? | `true` | 匹配路由器本机发出的报文。为假时匹配非本机来源。 |
| `host_input`? | `true` | 匹配发给路由器的报文。为假时排除本机入站。 |
| `icmp_type`? | `134` | 类型号 0 至 255，须指定 ICMP 或 ICMPv6。 |
| `hop_limit`? | `255` | 精确匹配 IPv4 TTL 或 IPv6 跳数限制，范围 0 至 255。 |
| `early`? | `false` | 同时在指定接口的启动防护中安装这条防火墙规则。须指定 `interface` 和 `host_input=true`，不能使用 GeoIP、服务、进程或直连条件。 |

在完整样例中，`eth1` 收到从 `192.0.2.25:50000` 到 `198.51.100.10:443` 的 TCP SYN，首先命中 `eth1` 放行规则。源端口在 1024 至 65535 内且目的地址和端口符合隧道规则，因此选择 `tun0`。如果目的端口不同，则继续检查后续规则。

<a id="state"></a>

## 连接跟踪与地址转换

各表容量及有效期均为正整数，本表时间单位为秒。容量越大，占用的内核内存越多。

### `[routing.conntrack]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `sessions` | `65536` | 会话与反向查找表的容量。DPDK 与 TCX 共享状态。 |
| `prefixes` | `131072` | 每份快照的路由、代理和 GeoIP 前缀总预算。最大 2147483647。更新超限时保留原快照。 |
| `fragments` | `4096` | 分片关联记录容量。 |
| `fragment_seconds` | `15` | 分片关联有效期。 |
| `handshake_seconds` | `60` | TCP 握手超时。 |
| `established_seconds` | `432000` | 已建立 TCP 连接的空闲超时。 |
| `closing_seconds` | `120` | TCP 关闭阶段的超时。 |
| `udp_seconds` | `30` | 普通 UDP 超时。 |
| `udp_stream_after_seconds` | `2` | 双向 UDP 可进入长流超时状态的最小流龄。 |
| `udp_stream_seconds` | `120` | 满足长流条件的 UDP 超时。 |
| `icmp_seconds` | `30` | IPv4 ICMP 状态超时。 |
| `icmpv6_seconds` | `30` | ICMPv6 状态超时。 |
| `other_seconds` | `60` | 其他受跟踪协议的超时。 |
| `nat_port_min` | `61000` | 转换后的首个端口，至少为 1。 |
| `nat_port_max` | `65535` | 转换后的末端口，包含该值。不小于首端口且不超过 65535。 |
| `nat_attempts` | `16` | 单次分配最多尝试的端口数，范围 1 至 64。 |

<a id="mtu"></a>

## 路径 MTU 与 TCP MSS

路径 MTU 是路径中无需分片即可传输的最大 IP 包长度。TCP MSS 限制单段载荷。程序只会降低 SYN 或 SYN-ACK 中已有的 MSS 选项值。

### `[routing.pmtu]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `enabled` | `true` | 开启路径 MTU 处理。 |
| `discover` | `true` | 启用路径 MTU 处理后允许发现和缓存路径信息。DPDK 过境路径没有独立缓存。 |
| `minimum_ipv4` | `576` | IPv4 字节数下限，至少为 68。 |
| `maximum_ipv4` | `1500` | IPv4 字节数上限，从对应下限至 65535。 |
| `minimum_ipv6` | `1280` | IPv6 字节数下限，至少为 1280。 |
| `maximum_ipv6` | `1500` | IPv6 字节数上限，从对应下限至 65535。 |
| `cache_seconds` | `600` | 学习到的路径记录有效期，正整数，单位秒。 |
| `paths` | `16384` | 路径缓存容量，须大于零。 |
| `adjust_mss` | `{}` | 精确接口名到两组 MSS 限制的映射。如 `{ tun0 = { ipv4 = 1360, ipv6 = 1340 } }`。 |
| `local_max_mss` | `{ ipv4 = 0, ipv6 = 0 }` | 本机发出的 TCP 额外受此限制。 |

### MSS 限制值

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `ipv4` | `0` | IPv4 载荷字节数上限，32 至 65495。零关闭此限制。 |
| `ipv6` | `0` | IPv6 载荷字节数上限，32 至 65475。零关闭此限制。 |

<a id="relays"></a>

## 中继套接字与独立服务

### `[routing.relay_io]`

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `enabled` | `false` | 开启本地监听以接收中继注册。两个中继都未启动时，rrdp 也能启动。 |
| `ports`? | `["eth1", "eth0"]` | 启用中继套接字时必填，依次填写下游和上游接口。方向用于中继注册与 ARP 代理，不参与路由选路。 |
| `socket` | `"rrdp.control"` | 抽象 Unix 套接字名，不带显示用的前缀 `@`。与中继单元的 `RELAY_IO_SOCKET` 一致。 |
| `socket_context` | `""` | 可选 SELinux 套接字创建上下文，空值使用域的默认标签。 |
| `ipv4_service` | `"ipv4-relay.service"` | 允许申请 IPv4 角色的 `system.slice` 服务单元。 |
| `ipv6_service` | `"ipv6-relay.service"` | 允许申请 IPv6 角色的单元。不能与 IPv4 单元重名。 |
| `probe_timeout_ms`? | `250` | 等待本地发送确认的时间，正整数，单位毫秒，默认 250。 |

套接字和服务名称由 1 至 106 个 ASCII 字母、数字或 `-._@` 组成。未设置 `RELAY_IO_SOCKET` 时，中继自行打开套接字。委托模式从 `/etc/rrdp/relay.env` 读取 `RELAY_IO_UID` 校验服务端身份，省略 UID 时要求对端为 root。见[服务配置](operations.zh-CN.md#relays)。

### [IPv4 中继 JSON](../components/ipv4-relay/config.json.example)

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `global`? | `{}` | `/etc/ipv4-relay/config.json` 中可选的全局设置。 |
| `interfaces` | `{ "lan": …, "wan": … }` | 逻辑名称到 IPv4 接口对象的映射。 |

### IPv4 全局设置

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `log_level`? | `3` | 系统日志级别阈值，取低三位。3 错误，4 警告，6 信息，7 调试。覆盖 `-l`。 |
| `stale_client_sweep_interval_seconds`? | `300` | 客户端过期清理周期，1 至 9223372036 秒。越界会报错。 |

### IPv4 接口 interfaces.NAME

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `ifname`? | `"eth1"` | Linux 接口名。新增项需要填写，重载时已知条目可以沿用原接口名。 |
| `master`? | `false` | 为真表示上游，默认是下游。 |
| `arpproxy_routing`? | `true` | 为使用 ARP 代理的 IPv4 客户端学习路由。 |

### [IPv6 中继 JSON](../components/ipv6-relay/config.json.example)

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `global`? | `{}` | `/etc/ipv6-relay/config.json` 中可选的全局设置。 |
| `interfaces` | `{ "lan": …, "wan": … }` | 逻辑名称到 IPv6 接口对象的映射。 |

### IPv6 全局设置

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `log_level`? | `3` | 系统日志级别阈值，取低三位，级别含义与 IPv4 相同。 |
| `send_prefix_deprecation`? | `true` | 通告旧前缀失效。前缀恢复有效后取消后续撤销通告。 |
| `prefix_mismatch_packet_threshold`? | `3` | 触发前缀处理所需的不匹配报文数，须大于零。 |
| `send_prefix_deprecation_interval_seconds`? | `300` | 重复发送撤销通告的周期，正整数，单位秒。 |
| `stale_client_sweep_interval_seconds`? | `300` | 每隔 1 至 9223372036 秒清理过期客户端。IPv6 忽略越界值。 |

### IPv6 接口 interfaces.NAME

| 字段 | 模板值或示例 | 含义 |
| --- | --- | --- |
| `ifname`? | `"eth1"` | Linux 接口名。新增项需要填写，重载时已有条目可以沿用原名。 |
| `master`? | `false` | 真为上游，假为下游。 |
| `ndproxy_routing`? | `true` | 为 IPv6 邻居代理客户端学习主机路由。 |
| `ndp_from_link_local`? | `true` | 邻居发现使用链路本地源地址。 |
