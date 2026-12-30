# router-route

面向 Linux 6.12 及以上的双栈策略路由服务。Rust 管理 nftables、策略路由、GeoIP、网卡中断和 CPU 分配。Clang 编译的 eBPF 对象嵌入可执行文件。支持 ARM64 和 x86-64-v3 及以上。项目采用 MIT 许可。

## 安装与配置

安装匹配架构的 DEB 或 RPM 后先编辑 `/etc/router-route/config.toml`。软件包不会自动启动。完整模板见 [router-route.toml](router-route.toml)，也可以用 `router-route defaults` 导出。程序拒绝未知或缺失的配置字段。请预留管理通道，先核对防火墙、接口、网络命名空间、标记和路由表。

默认 eth0 是 WAN，eth1 是 LAN，所有目的地使用现有路由，IPv4 和 IPv6 地址伪装均关闭。修改 `irq.interfaces` 和 `flow.interfaces` 匹配物理网卡。不需要的功能在对应段设置 `enabled = false`。接口要提前创建，TUN 由外部应用持有。一个分流示例如下，将以下字段放入已有的 `[routing]` 段并在文件末尾追加出口段。

```toml
default_output = "tunnel"
rules = [
  {source="192.0.2.5:1024-65535",destination="198.51.100.25:443",protocol="tcp",output="lowdelay"},
  {source="[2001:db8:1::/64]:*",destination="[2001:db8:2::5]:443",protocol="udp",output="tunnel"},
  {destination="*:123",output="uplink"}
]
dscp = [{value=4, output="lowdelay"}]
direct = ["geoip:private", "geoip:cn"]
direct_cidrs = ["192.0.2.0/24"]
exclude_services = ["example.service"]
exclude_processes = ["example"]
exclude_interfaces = ["lo", "tun0", "tun1"]
exclude_ports = [{protocol="tcp",direction="either",ports="22"}, {protocol="udp",direction="dst",ports="8000-8099"}]

[routing.outputs.tunnel]
id = 2
interface = "tun0"
table = 12001
gateway4 = ""
gateway6 = ""
masquerade4 = false
masquerade6 = false

[routing.outputs.lowdelay]
id = 3
interface = "tun1"
table = 12002
gateway4 = ""
gateway6 = ""
masquerade4 = false
masquerade6 = false
```

出口 ID 在 1 至 62 之间且各不相同。WAN 固定用表 0 表示保留主机路由。每个其他出口使用独立空表，物理下一跳填写对应的 gateway4 和 gateway6，点对点接口可以留空。使用 `masquerade4` 和 `masquerade6` 分别控制 LAN 到该出口的 SNAT。现有防火墙中的 NAT 规则仍然生效。

程序只分类指定 LAN 的入站流量以及可选的本机输出。先排除接口、本机用户、服务、进程、标记和回包，再保护本机、广播和多播。端口排除支持 tcp、udp、sctp、dccp、udplite 的 src、dst、either。新流先按配置顺序匹配 rules，再检查 LAN/WAN 直连前缀和 direct_cidrs，然后依次检查 DSCP、GeoIP 和默认出口。显式 rules 可以覆盖默认直连网段。不要用宽泛的规则接管管理网流量。

每条规则中已填写的条件要同时成立，第一条命中即确定出口。可省略 source 或 destination，也可用星号通配地址或端口。端口范围包含两端。IPv6 附加端口时把地址或前缀放进方括号。省略 protocol 时，有端口的规则匹配 TCP、UDP、DCCP、SCTP 和 UDP-Lite，无端口时匹配所有 IP 协议。可以指定协议号字符串，或 tcp、udp、icmp、icmpv6、gre、esp、ah 等名称。DSCP 使用 0 到 63 的十进制值。已标记的连接优先恢复原有出口。管理网在其他网段时需显式加入 direct_cidrs。直连沿用主机路由和已有的防火墙。

服务排除使用 cgroup v2 的 system.slice 直属服务，随轮询重新识别。进程排除匹配创建 socket 时的线程 comm，最多 15 字节，依赖根 cgroup 的 sock_create BPF 链接。已有 socket、其他切片和自行覆写 SO_MARK 的程序宜同时用 UID 或标记排除。exclude_marks 按掩码中所有位匹配。将外部隧道服务的出站连接排除，避免回环。程序只根据 IP 信息选路，不解析域名。

## 转发和防火墙

* 保留 Linux 的邻居解析、ARP、IPv6 NDP、ICMP 错误、分片和已有二层网桥。路由接口不会把 ARP 广播或任意以太帧送往三层 TUN。IP 转发选择不限制协议号，接收端丢弃也不会切换出口。
* 在启动时按配置启用 IPv4 和 IPv6 转发。关闭管理开关代表要求该项预先启用。退出时保持 forwarding，不写 sysctl.d。使用 RA 的 WAN 需确认开启转发后仍能学习默认路由。
* 保留一个完整且独占的 skb mark 和 ct mark 字节，默认是最高字节。低六位保存路径，另两位记录正反向授权。首次及两个方向尚未通过的报文正常走主机防火墙。请把 admission_priority 放在所有用于准入的 postrouting 过滤和 NAT 链之后。程序自己的表不替代主机默认拒绝策略。若依赖 netdev egress 拒绝、逐包审计、限速、IPsec、自定义 conntrack zone 或每包重新鉴权，请关闭 fast_path。
* 已确认、见过应答、双向通过且接口匹配的普通 TCP/UDP 连接可由 TCX 入口依据内核 conntrack 元组直接重定向，支持源地址和端口转换以及逆转换。此时跳过常规三层转发与 postrouting 处理。TCP 建连和关闭、DNAT、分片、扩展头、TTL 或 MTU 异常、邻居未就绪等仍走内核。快速路径不会逐包同步 TCP 窗口、主机防火墙计数或日志。规则变更不能立即撤销现有授权，维护时先关快速路径并按需清理相关连接跟踪项。修改出口含义或复用标记前也要让旧连接过期。
* 默认每 86400 秒从 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat/releases/tag/latest) 更新 GeoIPList 格式的 geoip.dat。可分别设置 HTTPS 数据源、SHA-256 校验文件地址、重试和大小限制。校验及分类解析成功后原子替换，下载失败保留旧库。同源摘要只校验一致性。离线使用时预置数据库并关闭 update，不用 GeoIP 时将 direct 设为空列表。
* `cpus = "auto"` 使用当前进程有效亲和性与在线核心的交集。CPU 集或链接变化时服务重新初始化。新流按负载选择 CPU，默认桶不超时，碰撞共用核心。活跃流不会因负载采样重新选择目标。IRQ 迁移、驱动、队列、丢包、服务重启和对端仍可能影响到达顺序。不要同时运行其他 IRQ 或 XDP 调度器。

## 运维

需要 iproute2、nftables、curl、coreutils、systemd、libbpf，以及启用 BTF、BPF、TCX、conntrack、ct mark、所用 nft 表达式和 BPF conntrack kfunc 的内核。内核版本号本身不能保证启用了这些选项。XDP 使用独占链接，退出自动解除，服务恢复自己登记的 IRQ、RPS 和路由对象。需要特权，先在隔离环境试运行。

```sh
cfg=/etc/router-route/config.toml
router-route check "$cfg"
install -d -m750 /var/lib/router-route
router-route fetch "$cfg"   # 启用 GeoIP 时可提前获取
router-route plan "$cfg" | nft -c -f -
router-route preview "$cfg"
router-route probe "$cfg"   # 仅预检 CPU 和 XDP
systemctl enable --now router-route
journalctl -u router-route -f
nft list table inet router_route
ip rule
ip -6 rule
```

配置修改后重启服务。停止用 `systemctl disable --now router-route`。若进程异常退出可执行 `router-route restore` 重试清理。服务运行期间不要复用其表名、规则优先级、路由表和标记位。保留运行时目录以供恢复。

## 本地构建和验证

在 Debian 13 或同版本 WSL 安装 Rust 1.85 以上、Cargo、Clang、GCC、Linux UAPI 头、libbpf 开发包、libelf、zlib、pkg-config、rpm 和 dpkg-dev。交叉编译还需目标架构 Rust 标准库、对应 GCC 交叉链接器和目标架构的 libbpf 等库。在 x86_64 上可用 rustup 安装 aarch64-unknown-linux-gnu 目标和 Debian 的 gcc-aarch64-linux-gnu、libbpf-dev:arm64。Rust 版本以锁文件中依赖的最低要求为准。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash build-release.sh
bash package.sh
(cd dist && sha256sum -c SHA256SUMS)
verus --crate-type lib src/rules.rs
python3 tests/prove.py
bin=target/x86_64-unknown-linux-gnu/release/router-route
sudo bash tests/netns.sh "$bin"
sudo env TEST_DB=/var/lib/router-route/geoip.dat bash tests/route.sh "$bin"
```

脚本支持 CARGO_TARGET_DIR。两项集成测试需 Linux 网络与挂载命名空间、veth、TUN、ping、Python 3 和 root 权限，在专用测试机运行。后者短暂附加测试用 cgroup 程序。TEST_DB 可选。Verus 直接验证 Rust 的 CPU 资格、迁移门槛、路径编号和标记函数，并验证桶锁与双向准入模型。Z3 通过 python3-z3 验证位运算和状态不变式。前提包括桶更新串行化、标记位初始为空且独占、只有对应方向实际放行后才可设置其授权位。证明不覆盖外部软件、编译器、内核、硬件和完整 eBPF 指令序列。
