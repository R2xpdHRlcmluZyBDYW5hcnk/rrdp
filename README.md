# rrdp

Linux 6.12 及以上的双栈策略路由器，支持 ARM64 和 x86-64-v3 及以上。Rust 管理路由快照、规则、GeoIP、控制报文和 CPU 负载。项目采用 MIT 许可。

主分支提供 [DPDK 26.11 转发和验证方法](DPDK.md)。`rrdp dpdk` 使用 Rust 轮询线程，`rrdp run` 保留内核 TCX 转发作为恢复路径。两者复用分流配置和防火墙策略，不能同时接管同一端口。发行构建包含两种模式，安装不会自动启动服务。原版保存在 `ebpf` 分支。

只有一个转发服务 `rrdp.service`，入口为 `rrdp serve /etc/rrdp/config.toml`。在配置文件第一个分节之前设置 `forwarding = "dpdk"` 或 `forwarding = "kernel"`。前者按同目录下的 `ports.toml` 使用 DPDK，后者通过 Linux 接口执行 TCX 转发。旧配置省略该字段时使用 kernel。非法值会阻止启动。切换模式前先按目标模式准备网络接口，重启服务后生效。`[flow].mode` 只控制内核模式的接收调度。

## 内核转发与访问控制

受管接口的单播过境包自首包起由 TCX 入口处理，完成分类、会话校验、可选地址转换和重定向。没有普通 Linux 三层转发后端，不依赖 Netfilter、内核连接跟踪或 forwarding 开关。默认不写转发 sysctl，两个 forward_ipv* 选项只用于需要开启内核转发的其他服务。程序不修改 sysctl.d。物理网卡、TUN、邻居解析、主机本地收发与控制协议继续使用 Linux 接口。本机 INPUT 防火墙仍然有效。

**默认模板没有访问控制策略，两端均可发起可路由的连接。** 现有 nftables FORWARD 链不会过滤经 TCX 重定向的包。需要单向访问时，将 [单向防火墙示例](examples/one-way.toml) 追加到配置，修改接口名。示例允许 LAN 发起、正常回包、关联差错、WAN DHCPv4、DHCPv6、SLAAC 和邻居发现，其他新入站拒绝。允许管理网访问本机的规则应放在宽泛拒绝之前。若有远程管理、端口映射或其他网段，请先在隔离环境核对其访问需求。

防火墙与选路分别按书写顺序首次命中，同一规则内所有字段同时成立。防火墙规则的 output 为 allow 或 drop，default 为未命中时的动作。strict 开启 TCP 建连和 ICMP 请求方向检查。host_input 区分送往本机和转发的包。反向路径检查 reverse_path 默认 off，loose 要求存在可用源路由，strict 还要求回源路由接口等于入口。非对称链路应先检查路由和例外流量。

## 开机保护

主进程在内核模式下使用已有 WAN，在 DPDK 模式下先创建 WAN TAP。若存在 early 规则，进程会先挂载 WAN 主机入站保护和出站回包记录，再通知 systemd 可以配置网络。挂载失败会中止启动。保护不依赖 GeoIP 下载或代理隧道，完整策略加载后优先生效。没有 early 规则时跳过安装。生产入口使用 `serve`，直接运行 `run` 和 `dpdk` 是独立调试入口。

只要同一个 WAN 设备仍在，主进程意外退出后，固定在 bpffs 的内核保护仍然生效。重启时先挂载新链路再替换旧引用。DPDK 进程退出后临时 TAP 通常随之消失，物理口的隔离要保留到网络恢复完成。若要撤销早期保护，应先准备替代防护，停止服务后用 `rrdp unguard eth0` 清理引用，按实际 WAN 名替换 eth0。删除 early 规则本身不会移除已有的引用。

这项保护依赖 bpffs、设备名和启动顺序。网络在 initramfs 中已启用、服务加载失败或热插拔期间可能存在空窗。它不覆盖未受管接口和主机的所有 INPUT 功能。替换已有防火墙前应核对这些边界、容器端口发布和远程管理通路。

## 分流配置

安装包提供 [/etc/rrdp/config.toml](rrdp.toml) 模板。默认 WAN 为 eth0，LAN 为 eth1，地址伪装关闭。以下示例替换已有的 routing.rules 和 default_output，并在文件末尾增加出口。direct 使用实际路由，block 显式丢弃。onlink 匹配无需网关的非默认直连路由。按需将具体端点规则置于宽泛网段规则前。

```toml
default_output = "tunnel"
rules = [
  {local=true,service="example.service",output="direct"},
  {local=true,process="example",output="direct"},
  {local=true,uid=1000,output="direct"},
  {local=true,mark=4096,output="direct"},
  {interface="eth1",source="192.0.2.5:1024-65535",destination="198.51.100.25:443",protocol="tcp",output="lowdelay"},
  {source="[2001:db8:1::/64]:*",destination="[2001:db8:2::5]:443",protocol="udp",output="tunnel"},
  {destination="*:123",protocol="udp",output="direct"},
  {onlink=true,output="direct"},
  {dscp=4,output="lowdelay"},
  {protocol="47",output="tunnel"},
  {geoip="geoip:private",not_destination_port="8000-8010",output="direct"},
  {geoip="geoip:cn",output="direct"}
]

[routing.outputs.tunnel]
id = 2
interface = "tun0"
gateway4 = ""
gateway6 = ""
masquerade4 = false
masquerade6 = false

[routing.outputs.lowdelay]
id = 3
interface = "tun1"
gateway4 = ""
gateway6 = ""
masquerade4 = false
masquerade6 = false
```

接口按实际入口匹配，本机输出按原始出口匹配。启用 local_output 后，本机普通应用无需改代理或网关设置。Linux 完成套接字处理和初始选路，TCX 在受管设备出口对新流匹配相同的路由规则。direct 保留系统已选接口，明确选择其他出口时重定向。未进入设备出口的数据，例如回环、本地投递、无可用初始路由或被主机 OUTPUT 拦截的包，不经过此钩子。已有 TCP 会话不会因为启动服务被重新选路。

LAN 和具名出口可以晚于服务启动。配置的接口缺失或被设置为 down 时保留其编号，命中该出口的流量丢弃，不自动改走 direct。其他接口继续按可用路由工作。地址伪装等待对应地址族获得可用地址。接口恢复或被同名重建后，程序按当前接口索引自动接管，XDP 和 IRQ 在监控周期内重新检查。索引或地址变化时原连接可能需要重建。关闭管理口本身仍会中断经该口的管理连接。

守护进程通过 Netlink 订阅接口、IPv4 和 IPv6 地址、路由及策略规则的变化。收到通知后最多等待 40 毫秒合并突发事件，再重新读取系统快照。接收队列溢出也会触发重读。即使没有通知，上次扫描满 30 秒后的首个监控周期也会重新扫描。订阅失败时恢复逐周期扫描。服务的 cgroup 标识、启用中继时的代理邻居和 GeoIP 文件仍按监控周期检查。

XDP 仅在 CPU 桶首次分配或闲置到期时选取候选 CPU，提交前再次加锁检查。`idle_ms = 0` 表示不按空闲时间重选。TCX 在 `reverse_path = "off"` 时跳过源地址查表。已建立会话仍检查状态、接口和地址，按需解析动态网关。回程目的地址未被转换时可复用当前报文的主表查询结果，不跨报文保存下一跳。

auto_interfaces 自动发现本网络命名空间中已启用的以太网接口、三层 TUN 和容器网桥，跳过回环和从属端口。新接口在下一次成功刷新后生效。动态接口按名称匹配，回程按会话的原始接口和 ifindex 校验。容器进程和另一命名空间的服务使用接口、地址、端口和协议匹配。masquerade4_from、masquerade6_from 按入口名或末尾通配符对发往其他以太网接口的包启用地址伪装，默认列表为空。

服务匹配 system.slice 下的单元，进程按新建套接字时的 Linux comm 匹配，mark 按掩码包含判断。协议接受 0 到 255 的十进制字符串及 tcp、udp、icmp、icmpv6、gre、esp、ah、sctp、dccp、udplite。带端口条件仅适用于有端口的协议。端口和 DSCP 没有隐含改道规则。出口 ID 在 1 至 62 之间且互异。可分别设置 masquerade4 和 masquerade6，物理备用出口可指定下一跳。地址转换的端口池应与本机服务及临时端口池分离。

每天按模板从 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat/releases/tag/latest) 下载 GeoIPList。可更改 HTTPS 数据与校验文件地址、间隔、大小和重试限制。同源 SHA-256 摘要只检查一致性。首次启用 GeoIP 规则时需要可用数据。离线时预置数据文件并关闭 update，或删除所有 geoip 条件。

运行中自动更新在后台下载，手动执行 fetch 或原子替换本地文件后也会在轮询时重读。程序检查文件大小、所需分组及完整快照容量。GeoIP 与路由、策略和代理邻居共用 `conntrack.prefixes` 预算。新快照写入备用表后才切换生效，保留现有连接跟踪和接口挂载，无需重启。

开启 info 日志后，`GeoIP updated` 表示更新成功。下载、校验、容量检查、写盘或发布失败时，守护进程记录 `GeoIP retained`，继续使用旧表。内存保留一份最近可用的文件内容，发现外部替换的文件无效或被删除时尝试恢复磁盘缓存。若恢复失败，重启前需先修复缓存。

## 路径 MTU 和 TCP MSS

路径 MTU 是沿途可以通过的最大 IP 报文长度。MSS 是 TCP 端点声明能接收的最大数据段长度。两者均以字节计。[配置模板](rrdp.toml) 中的 `[routing.pmtu]` 控制 MSS 调整和路径 MTU 学习。旧配置省略整节时读取随包模板。调整时复制完整小节，修改字段后运行 `rrdp check` 并重启服务。

### 接口模式

程序在 SYN 和 SYN-ACK 中只下调已有的 MSS 选项，保留对端声明的更小值。接口 MTU 和 `maximum_ipv4`、`maximum_ipv6` 共同限制包长。按 [RFC 6691](https://www.rfc-editor.org/rfc/rfc6691) 扣除固定 IP 和 TCP 头后，1500 字节的上限分别对应 IPv4 MSS 1460 和 IPv6 MSS 1440。启用时间戳时实际 TCP 负载还会更小。

要为特定接口设置更保守的上限，可替换模板中同名的两行。接口名含点号时须加引号。

```toml
adjust_mss = { eth0 = { ipv4 = 1200, ipv6 = 1440 } }
local_max_mss = { ipv4 = 0, ipv6 = 0 }
```

* `adjust_mss` 按实际接口名设置，对本机收发和经过该接口的握手都有效。过境流量取入口、出口中更小的有效上限。`local_max_mss` 只限制本机发出的握手报文。零表示不额外设限。
* `discover` 开启时，本机连接可根据引用有效出站会话的 IPv4 需要分片差错和 ICMPv6 Packet Too Big 降低路径估计。估计按地址族、对端地址和接口区分，受 `minimum_ipv4`、`minimum_ipv6` 限制。IPv6 下限至少为 1280。缓存最多保留 `paths` 条，默认 600 秒后失效。
* 过境流量的关联差错转给原发送方，过境握手也不读取本机 PMTU 缓存。此模式不会根据 TCP 重传改变上限。路径静默丢弃大包时，可以在受影响的接口设置较小的 MSS。已建立的连接需要端点自行恢复或重连。

关闭 `discover` 可停止学习，关闭 `enabled` 可同时停止学习和 MSS 改写。重启服务会清空记录。非 TCP 流量继续使用出口 MTU 和 ICMP 差错反馈。日志的 `PMTU` 行中，`clamp4`、`clamp6` 统计改写次数，`ptb` 统计写入缓存的过大报文反馈。

## 可选控制协议组件

[IPv4](components/ipv4-relay) 和 [IPv6](components/ipv6-relay) 组件随本仓库维护，使用独立安装包和原有 systemd 服务。独立模式直接打开协议套接字。要统一收发，请在 routing.relay_io 启用 enabled，核对两个服务名，将两个服务的 RELAY_IO_SOCKET 环境变量配置为同一 socket 名，并配置启动顺序。组件 JSON 中的上下游名称须与路由配置一致。参考 [服务覆盖配置](examples/relay-io.conf)。

委托模式下，主进程验证本机 Unix SEQPACKET 对端凭据、systemd 单元和接口角色。DHCP、RA、探测与邻居监听由路由进程收发，协议引擎处理租约、路由与代理邻居表。TCX 根据代理表和直连路由回答代理 ARP 和 NDP。本机自身地址的应答仍由内核负责。连接中断时引擎退出，由 systemd 重启。启用 SELinux 时需核对本地服务域的 Unix 套接字权限。可设置 socket_context 指定监听套接字的 SELinux 上下文，空字符串使用系统默认值。撤销委托时同时移除两个覆盖配置、关闭 relay_io 并重新启动相应服务。

IPv6 邻居探测使用独立的确认通道。中继在添加临时 `/128` 路由后请求路由进程发包，收到内核发送结果后清理路由。确认只表示本机发送结果，不等待远端回应。`routing.relay_io.probe_timeout_ms` 指定等待确认的毫秒数，默认为 250。超时、通道断开或响应格式错误时同样清理临时路由，下一次探测使用新通道，避免误用迟到的确认。

非 root 委托模式使用安装包内的 `/usr/libexec/rrdp/ipv4-relay` 和 `/usr/libexec/rrdp/ipv6-relay`。保留 `ipv4-relay.service` 和 `ipv6-relay.service` 两个独立服务、原有的用户和参数，在各自的覆盖配置中选择对应程序和 JSON 配置。安装脚本在 `/etc/rrdp/relay.env` 写入专用账户 UID。中继通过 SO_PEERCRED 核对内核提供的对端 UID，非法值直接拒绝，未设置时仅兼容原版 root 代理。新版 IPv6 中继要求独立的探测确认通道。

## 内核模式的接收队列与 CPU

要使用 Linux 接收包分流（RPS），在现有配置中将 `flow.enabled` 设为 `true`、`flow.mode` 设为 `"rps"`，并将 `flow.interfaces` 设为需要管理的接口。它与 `generic`、`native` 两种 XDP 模式互斥。`flow.enabled = false` 保持队列原状。TCX 和 IRQ 调度各自独立。

`monitor.cpus` 决定 RPS 的候选范围。`"auto"` 使用全部在线且服务进程有权使用的 CPU，显式列表中的 CPU 必须全部可用。启动时所有受管接收队列使用完整候选集合。例如 `"4-7"` 对应十六进制 `f0`，`"4,6-7"` 对应 `d0`。默认保持此掩码。XDP 的权重、队列和闲置重选参数不参与 RPS 调度。

在 `[flow]` 中设置 `rps_adaptive = true` 可开启动态选核。启动时读取各核的 `cpu_capacity`，有缺失或超出 1 至 1024 范围时统一按等算力处理。每隔 `monitor.interval_ms` 读取每核忙碌率，新样本和历史均值各占一半。连续两次得到相同的新集合才调整，成功后至少等待 `rps_cooldown_ms`（默认 30000 毫秒）。采样不完整或同时迁移 IRQ 时重新采样。

- 同算力时，最忙核达到 50% 且与最闲核相差至少 20 个百分点才缩小集合。至少保留一半核心。最忙核低于 40% 或差距小于 10 个百分点时恢复完整集合。
- 不同算力混用时，最忙核达到 5% 即按每核算力乘以空闲比例估算余量。每类核心的参与数取该类总余量除以单核最大余量的四舍五入值。同一类优先选择较空闲的核，已参与的核有 5 个百分点的保留优势。最忙核低于 2.5% 或所有核均饱和时恢复完整集合。

Linux RPS 在当前掩码内按流哈希选核。单个接收队列只能通过参与核数近似调节各类核心的流量占比，不能保证各核负载相等，也不能拆分一条热点流。改变掩码可能使已有连接换核并短暂乱序。需要固定映射时保留 `rps_adaptive = false`。信息级日志可查看启动算力与掩码切换。

先停止其他管理同一队列的脚本或服务，确认队列未启用 RFS（`rps_flow_cnt` 为零）。执行 `rrdp check /etc/rrdp/config.toml` 后重启 `rrdp.service`。可用 `cat /sys/class/net/eth0/queues/rx-*/rps_cpus` 核对目标网卡，替换为实际接口名。未出现的接口在后续监控周期重试。

写入前记录原掩码和接口索引。新一批队列设置失败时回滚本批并重试。服务停止时只恢复仍属于原接口且掩码与本次设置相符的队列，保留运行期间的外部修改。崩溃后由服务的 `ExecStopPost` 或下次启动恢复。回退到旧包前应先用当前版本停止服务，并恢复旧版支持的配置。

## 运行日志

`monitor.log_level` 默认为 `"error"`，仅输出错误。临时改为 `"info"` 并重启服务可查看接口变化、CPU 负载、转发计数和 GeoIP 更新结果。`check`、`plan`、`preview`、`probe` 等手动命令仍会显示结果。

两个中继各自使用配置文件中的 `global.log_level`。新模板默认 `3`，仅记录错误。需要诊断时改为 `6` 查看一般信息或 `7` 查看调试信息。升级会保留旧配置中显式设置的级别。

## 安装和升级

软件包不会自动启用转发。安装匹配架构的 DEB 或 RPM 后编辑配置。0.1 版本升级前先用旧版本停止服务并确认旧路由规则已恢复，备份旧包和配置，用新模板迁移规则。旧版 fast_path、路由表、优先级、排除列表和独立 DSCP 字段已经移除。先保存可独立恢复的管理通道。

```sh
cfg=/etc/rrdp/config.toml
rrdp defaults
rrdp check "$cfg"
install -d -m750 /var/lib/rrdp
rrdp fetch "$cfg"
rrdp plan "$cfg"
rrdp preview "$cfg"
rrdp probe "$cfg"
systemctl start rrdp.service
journalctl -u rrdp.service -b
```

fetch 只在使用 GeoIP 时执行。plan 读取接口、路由和数据库，probe 检查 CPU 和接收队列，按配置准备 XDP 或显示目标 RPS 掩码，不改动队列。实际挂载、写入和完整内核验证由 run 执行。TCX 计数依次显示转发、地址转换、策略拒绝、无效、未匹配、MTU 与超时反馈、修改失败和关联差错。

## 本地构建和验证

以下基础测试可以单独运行。执行 `build-release.sh` 前按 [DPDK 构建说明](DPDK.md) 配好各目标架构的 pkg-config 路径。

使用 Debian 13 或同版本 WSL，安装 GCC、Linux UAPI 头、libbpf 开发包、libelf、zlib、pkg-config、rpm、dpkg-dev、iproute2、ping、Python 3、python3-z3。主程序使用 Rust 1.85 以上，跨架构编译需目标 Rust 标准库、目标 GCC 和 libbpf。可选组件使用 Rust 1.100.1 和两个 musl 目标。测试需要 root、网络和挂载命名空间、veth、TUN、cgroup v2 以及 nftables 计数器。

```sh
rustup toolchain install nightly --component rust-src,rustfmt
cargo install bpf-linker --version 0.13.0 --locked
cargo +nightly fmt --manifest-path bpf/Cargo.toml --check
bash build-bpf.sh target/ebpf
export ROUTER_BPF_DIR="$PWD/target/ebpf"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
verus --crate-type lib --no-cheating src/rules.rs
verus --crate-type lib --no-cheating bpf/src/decision.rs
python3 tests/prove.py
bash build-release.sh x86_64 aarch64
bash package.sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
bash build-relays.sh
(cd dist && sha256sum -c SHA256SUMS && sha256sum -c RELAY-SHA256SUMS)
for p in components/*; do (cd "$p" && cargo test --locked && bash tools/verify.sh); done
bin=target/x86_64-unknown-linux-gnu/release/rrdp
sudo env ROUTER_BPF_DIR="$ROUTER_BPF_DIR" bash tests/netns.sh "$bin"
sudo bash tests/geoip.sh "$bin"
sudo bash tests/links.sh "$bin"
sudo bash tests/events.sh "$bin"
sudo bash tests/rps.sh "$bin"
sudo bash tests/adaptive.sh "$bin"
sudo env RELAY6="$PWD/target/protocols/x86_64-unknown-linux-musl/release/ipv6-relay" bash tests/probes.sh "$bin"
sudo env TEST_DB=/var/lib/rrdp/geoip.dat \
    RELAY4="$PWD/target/protocols/x86_64-unknown-linux-musl/release/ipv4-relay" \
    RELAY6="$PWD/target/protocols/x86_64-unknown-linux-musl/release/ipv6-relay" \
    bash tests/route.sh "$bin"
```

GeoIP 热更新测试使用 OpenSSL 在隔离命名空间内生成临时证书。接口测试只操作该测试创建的虚拟设备。RPS 测试需要 CPU 4 至 7，覆盖掩码选择、部分写入失败、接口重建、外部改动和崩溃恢复。动态测试在私有挂载命名空间内提供可重复的 CPU 计数和算力。RPS 证明假设队列身份在检查与写入之间稳定，单次掩码写入原子完成。Verus 检查字内置位、余量、切换和恢复条件。Z3 检查跨字 CPU 选择、混合算力分组取整、候选集合约束和任意已写入子集的恢复。证明不涵盖流量分布、吞吐或包序。

### 开发机本地回环对照

使用同一工具链编译两个版本，保存旧版可执行文件为 `/tmp/rrdp-old`。另需 iperf3、taskset、CPU 4 至 7、10 和 12，以及可在隔离 veth 上配置 RPS 的内核。以下命令从仓库根目录运行。

```sh
sudo env ROUNDS=8 bash tests/perf.sh /tmp/rrdp-old "$bin" >runs.csv
sudo env ROUNDS=10 MODES=generic TCP_SECONDS=10 bash tests/perf.sh /tmp/rrdp-old "$bin" >long.csv
sudo env STREAMS=1000 ROUNDS=6 TCP_SECONDS=5 bash tests/perf.sh /tmp/rrdp-old "$bin" >streams.csv
sudo bash tests/scans.sh /tmp/rrdp-old
sudo bash tests/scans.sh "$bin"
```

scans.sh 在没有路由变更、未启用中继的环境里，统计启动后连续 10 个监控周期调用 ip 命令和全量扫描的次数。开启中继后，每周期另需检查 IPv4 和 IPv6 代理邻居。

RPS 对照默认由脚本为旧程序预设掩码，新程序通过内置 RPS 写入。对比内置静态 RPS 和动态 RPS 时，使用支持静态 RPS 的旧程序，设置环境变量 `MODES=rps RPS_ADAPTIVE=1`。两侧均检查初始掩码为 `f0`，并核对退出后的恢复结果。

1000 流模式使用 10 对 iperf3 进程，每对建立 100 条 TCP 数据连接，套接字缓冲参数为 `-w 64K`。发送端绑定 CPU 8 到 18 中的偶数核，接收端绑定 20 到 30 中的偶数核。需要足够的内存和线程配额。预热 2 秒后每组至少测 5 秒。脚本在启动 4 秒时用 ss 逐一核对 1000 条数据连接和 10 条控制连接，确认每条数据流均收到数据。吞吐为 10 个进程报告的接收速率之和，重传为发送端总数。多流模式不运行单流延迟和程序计时。

两个本机网络命名空间通过两对 veth 和 TCX 双向通信，关闭内核普通转发，不经过物理网卡。使用 IPv4 单流、关闭地址转换和 GeoIP，每轮交替新旧顺序。generic 使用通用 XDP，off 只用 TCX，rps 在 TCX 上搭配内核接收包分流。每组先测空载 64 字节 UDP 回显，预热 100 次后取 1000 次的往返时间中位数和第 99 百分位数。TCP 预热 1 秒，默认测 2 秒，记录接收吞吐和发送重传。最后用 BPF_PROG_TEST_RUN 分别测已挂载的 TCX 和 XDP 程序，每批 64 次，预热 20 批后取 201 批的中位数。该耗时不包含实际排队、物理网卡和线路传输，不能直接推算设备吞吐。

### 构建和证明范围

未设置 ROUTER_BPF_DIR 时 Cargo 自动调用 build-bpf.sh。设置该变量时每次修改 bpf 源码后先重新生成对象。BPF_TOOLCHAIN 可指定带 rust-src 的 nightly 工具链。发布构建在 WSL 中使用 rustc 1.103.0-nightly、bpf-linker 0.13.0 和 bpfel v3，测试计数程序单独编译，不在守护进程中运行。

快路径证明假设每个报文读取同一快照、配置完整复制、决策表已初始化。Verus 检查源地址校验、策略查询、回程复用和定期重扫的判定函数。Z3 对照立即查询与延迟查询的下一跳和准入路径，检查 CPU 桶重新加锁后的并发写入、临时区按字节清零、反向路径判断及重新扫描条件。事件模型不保证内核通知的送达时限，真实通知和在用会话的变化由 tests/events.sh 检查。

Verus 直接检查数据平面的默认动作、不可用出口的拒绝条件、接口身份、CPU 重选条件、MSS 上限、接口上限合并、本机与过境的学习条件、缓存使用范围和过大报文的数值约束，控制平面中生成 TCP、UDP、ICMP、反向校验和准入决策表的函数，以及组件的协议判断和记录长度边界。GeoIP 证明在单写者和表选择器原子更新的前提下检查容量计算和事务模型，验证候选数据无效、超限、写入或切换失败时仍选择原表。IPv6 探测验证检查协议版本、发送状态和确认记录的长度。临时路由生命周期模型假设每条有序通道只有一个未完成的请求，通道异常后丢弃，路由清理成功。CPU 桶证明假设单桶加锁，报文证明假设输入元组、方向、单调时钟与表索引正确。Z3 另检查 CPU 和规则优先级模型。证明范围不覆盖内核、硬件、外部组件或整个 eBPF 指令序列。
