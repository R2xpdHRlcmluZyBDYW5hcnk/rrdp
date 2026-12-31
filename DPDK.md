# DPDK 转发

`rrdp dpdk /etc/rrdp/config.toml /etc/rrdp/ports.toml` 在两个物理端口和两个同名 Linux TAP 接口之间转发。配置中的 LAN、WAN、虚拟隧道和策略名称沿用原来的逻辑接口。TAP 是向内核收发以太网帧的虚拟接口。重建接口会分配新的 ifindex，绑定旧接口的 DHCP 客户端、中继、代理和管理连接需要重新建立。

## 转发范围

Rust 线程轮询 DPDK PMD（网卡驱动）。普通单播包在路由、策略、会话、邻居和 MTU 允许时直接送往另一端口。控制流量、本机、虚拟出口、分片、特殊协议、邻居缺失等走 TAP 和 Linux TCX。两个路径共享策略和连接跟踪表，仍需要内核 eBPF 支持。DPDK 路径不使用 AF_XDP。显式拒绝的流量不能借回退绕过防火墙。包经过 TAP 时仍受对应接口的规则约束。

每个端口使用一个接收队列和一个发送队列。有效 CPU 至少有两个时，每个方向由独立线程处理，同一发送队列只允许一个线程提交。默认 `monitor.cpus = "auto"`，Linux 在进程允许的 CPU 之间调度。线程连续 32 轮没有工作后等待收包事件。AF_PACKET 后端在 Linux 上监听已有的物理口和 TAP 描述符，最长等待 5 毫秒，包到达可提前唤醒。描述符不可用、反复误唤醒或 PCI 模式下采用短暂休眠。实际唤醒延迟受系统负载影响。流量饱和时仍可能占满两个核心。

`irq.enabled` 用于能识别出专用包中断的内核接口。负载持续超过阈值并满足差值和冷却期才尝试迁移，写入后读回验证。内核驱动保留时接口名自动映射到物理口。PCI 轮询不迁移链路状态通知。DPDK 模式不运行内核转发模式的 XDP 或 RPS 调度器。

## 端口准备

`ports.toml` 中两组数组的顺序均为 LAN、WAN。下面的地址用于说明格式，实际部署需要匹配接口的有效 MAC。

```toml
backend = "af_packet"
wire = ["rrlan", "rrwan"]
mac = ["02:00:00:00:01:01", "02:00:00:00:02:01"]
```

- **AF_PACKET** 保留内核 r8169。物理口更名后应处于 UP 状态，MTU 为 1500，无地址、无上层 master。关闭物理口 GRO 和 IPv6 自动配置，接收全部组播，确保 IPv6 路由通告、邻居发现和 DHCP 能到达 TAP。两口均需独立的 clsact 入口，仅有一条软件 `matchall skip_hw action drop`，避免 packet socket 取包后再向内核提交第二份。部署前保存原有网络状态，已有其他过滤器的端口应先评估冲突。程序校验地址、驱动和入口隔离，组播接收和卸载设置由部署端维护。
- **PCI** 使用 `backend = "pci"`，将 `wire` 替换为两块已绑定 `uio_pci_generic` 的 RTL8125 的 PCI 地址，例如 `["0000:01:00.0", "0000:02:00.0"]`。要求可用的物理地址模式、DMA 缓存一致性和挂载在 `/dev/hugepages` 的大页内存，EAL 请求 128 MiB。UIO 缺少 DMA 隔离。仅在已确认硬件和隔离条件的实验环境使用。此路径尚未在目标 ARM64 硬件上验证。程序不会更换 PCI 驱动，不依赖 DKMS。

## AF_PACKET 开机准备

若两个 r8169 端口在系统初始化时由 udev 命名为配置中的 LAN 和 WAN，可在 `ports.toml` 增加 `prepare_pci = ["0000:01:00.0", "0000:02:00.0"]`。使用实际 PCI 地址，顺序与 `wire` 和 `mac` 一致。这里的 PCI 地址用于核对设备身份，驱动继续绑定 r8169。省略该项时仍由部署环境准备端口。

`rrdp serve` 最多等待 25 秒。主进程先检查两个接口的驱动、位置、地址、MTU、主从关系和已有入口过滤器。原始接口必须未启用且无地址。进程将接口改为 `wire` 名称，设置 MAC、禁用自动链路本地地址生成，安装入口隔离，关闭 GRO，接收组播，WAN 额外开启混杂模式。入口隔离核对通过后才能启动物理口。重启服务时可复用已经隔离的物理口。不要从承载 SSH 的在线物理口直接执行首次切换。

开机前确认系统可用的模块包括 tun、sch_ingress、cls_matchall、act_gact，且 bpffs 已挂载。NetworkManager 应忽略两个物理口，只管理逻辑 TAP。为 LAN 和 WAN 分别准备绑定接口名的 tun 配置，设置 `tun.mode=tap`、`tun.pi=yes`、`tun.multi-queue=yes`、`tun.vnet-hdr=no` 和 `match.driver=tun`，开启自动连接。在匹配这两个 TAP 的 device 配置中使用 `keep-configuration=no`。保留原 LAN 地址、WAN DHCP 客户端标识、IPv6 地址生成方式和路由优先级。禁用旧以太网配置的自动连接。在设备和策略核对完成后执行 `systemctl enable rrdp.service`，下次启动生效。

中继由各自的服务单独启用。示例中的 `After=rrdp.service` 只约束同时启动时的先后顺序。迁移旧系统时应替换旧的中继覆盖文件，清除指向旧程序的依赖。未启动中继时，主程序独立监听套接字，不等待注册。

## 运行和恢复

1. 保存网口、路由、地址、过滤器、卸载设置、设备管理配置和中继服务状态。停止冲突的转发服务。不要在仍承担管理连接的端口上直接执行设备解绑。
2. 在配置文件顶层选择 `forwarding = "dpdk"`。使用 `rrdp check /etc/rrdp/config.toml` 校验策略，准备 GeoIP 数据和两个物理端口。逻辑接口名必须空闲。启动 `rrdp.service` 后，主进程创建 TAP、挂载已配置的早期防护，再开始收包。物理口切换、续租和回滚由部署环境负责。切回内核模式时先恢复网络设备，设置 `forwarding = "kernel"` 再启动同一服务。
3. 日志出现 `DPDK ports ready` 后在新 TAP 上设置原来的地址管理和 WAN 保护。动态上游需让网络管理器在 WAN TAP 上使用原 DHCP 客户端标识并正常接收 IPv6 路由通告。核实租约剩余时间、默认路由、链路本地地址与前缀。固定复制一次地址无法续租。
4. 出现 `READY DPDK` 后，确认两端地址、路由和上游可达。启用委托时，`routing.relay_io.socket` 与两个 relay 的 `RELAY_IO_SOCKET` 必须相同。旧版套接字名也可继续使用。[中继覆盖配置](examples/relay-io.conf) 默认引用 DPDK 主服务 `rrdp.service`。启动中继并核对 3 条 IPv4 和 8 条 IPv6 注册连接。重建绑定接口的代理连接。用客户端验证双栈、分流和 SSH 后再转入持续监测。
5. 恢复时停止中继，释放临时 DHCP 配置，停止 DPDK，执行 `rrdp restore` 恢复程序记录的 CPU 设置。另行恢复物理口的入口过滤器、名称、卸载和地址管理，启动原 WAN 保护和转发程序，然后重新连接代理和中继。仅停止 DPDK 进程无法恢复物理网络。

## 服务身份与 SELinux

DEB 和 RPM 提供 systemd 单元、sysusers 账户定义、两个支持 UID 校验的中继程序和 `/usr/share/selinux/packages/rrdp.cil`。主服务和 WAN 保护使用专用账户 `rrdp` 及 `NoNewPrivileges=yes`。网络端口、原始包、BPF、性能监测和 IRQ 文件写入仍需 Linux capabilities。DAC_OVERRIDE 用于访问由 root 管理的 IRQ 亲和性文件和旧版互斥锁。配置归 root 管理，运行状态和数据库由服务账户维护。执行跨版本迁移时要核对已有数据库文件的所有者。

SELinux 模块面向 Debian 的 default 策略。启用 SELinux 时需先提供 `semodule` 和 `restorecon`。安装脚本加载模块并恢复程序和数据目录的标签。服务从 systemd 启动后应进入 `rrdp_t`。只有调试时才将该域临时设为 permissive，核对 AVC 拒绝记录后移除调试例外。发行包没有 permissive 声明。不要将旧代理的套接字标签复制到新服务，保持 `routing.relay_io.socket_context = ""`。使用第三方中继策略时需要核对该域的连接权限。

现有的 relay 服务可以使用安装包内的兼容程序，无需覆盖原可执行文件。分别为 IPv4 和 IPv6 选择对应程序、配置路径和服务依赖，保留 `EnvironmentFile=/etc/rrdp/relay.env`。配置变更或账户重新分配后，需重新生成 UID 文件并重启两个中继。

## 构建

先安装 [README](README.md) 中的 Rust 和 eBPF 工具链以及 Meson、Ninja、pkg-config 和目标架构的 libnuma 开发文件。使用 [DPDK 26.11](https://github.com/DPDK/dpdk/releases/tag/v26.11) 的静态库。Rust 调用的少量 C 封装位于 `src/dpdk/eth.c`，用于内联收发函数和与版本相关的以太网设备结构。

```bash
# 在 DPDK 26.11 源码目录运行。交叉构建时传入目标架构的 Meson cross file。
meson setup build --prefix=/usr --libdir=lib -Ddrivers_install_subdir=rrdp/pmds \
  -Dplatform=generic -Ddefault_library=static -Dbuildtype=release \
  -Denable_drivers=net/r8169,net/tap,net/af_packet,net/ring,net/null,mempool/ring,bus/pci,bus/vdev \
  -Denable_libs=ethdev,net,gso,mbuf,mempool,kvargs,eal,ring,hash,rcu,timer,pci,cmdline,telemetry,metrics \
  -Ddisable_apps='*' -Dtests=false -Dexamples='' -Dmax_lcores=128 -Dmax_numa_nodes=1
ninja -C build
DESTDIR="$PWD/stage" ninja -C build install
sed -i "s|^prefix=/usr$|prefix=$PWD/stage/usr|" stage/usr/lib/pkgconfig/libdpdk*.pc
export PKG_CONFIG_PATH="$PWD/stage/usr/lib/pkgconfig"
pkg-config --modversion libdpdk
```

在仓库根目录运行 `cargo build --release --locked --features dpdk`。确认 `pkg-config --static --libs libdpdk` 和 `--cflags` 指向正确的暂存目录。多架构构建使用 `DPDK_ARM64_PC` 和 `DPDK_AMD64_PC` 分别指向各自的 pkgconfig 目录，执行 `bash build-release.sh` 和 `bash package.sh`。发行构建同时编译两个 GNU 目标的中继程序。默认 Cargo 构建仅提供内核路径。

## 验证

```bash
verus --no-cheating --crate-type lib src/rules.rs
verus --no-cheating --crate-type lib bpf/src/decision.rs
python3 tests/prove.py
python3 tests/prove-dpdk.py
bash tests/unit-order.sh
cargo test --locked --features dpdk
rustc --edition 2021 -O tests/support/flows.rs -o /tmp/rrdp-flows
new=target/x86_64-unknown-linux-gnu/release/rrdp
old=/tmp/router-route
sudo env POOL=0-31 CLIENT_CPU=10 SERVER_CPU=12 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh "$old" ebpf
sudo env POOL=0-31 CLIENT_CPU=10 SERVER_CPU=12 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh "$new" dpdk
# NetworkManager 1.52, dbus-daemon and dnsmasq in isolated namespaces
sudo env POOL=0-31 CHECK_BOOT=1 CHECK_NM=1 bash tests/dpdk-lab.sh "$new" dpdk
sudo env POOL=0-31 CHECK_BOOT=1 CHECK_PARTIAL=1 CHECK_NM=1 CHECK_BROADCAST=1 bash tests/dpdk-lab.sh "$new" dpdk
```

使用 `ebpf` 分支编译旧程序。按测试机的可用 CPU 调整测试参数。拓扑使用私有网络和挂载命名空间，数据端口为 veth。可同时指定 `POLICY` 和 `GEO_DB` 传入现有配置和数据库，测试脚本把 lan1 和 wan 映射到实验接口，核对规则，关闭后台更新、自动接口发现、IRQ 迁移和中继。合成配置支持 `CHECK_POLICY=1`，也支持 `CHECK_RELAYS=1` 配合 `RELAY4` 和 `RELAY6` 指定可执行文件来检验 DHCPv4、DHCPv6、RA、ARP 和 NDP。使用 `CHECK_IDLE=1` 测量无流量时的线程 CPU 占用。

每种协议保持 5000 个套接字，先预热，再测 25000 次 64 字节回显的往返延迟和 1200 字节、窗口 64 的有效载荷吞吐。CSV 列依次为模式、协议、阶段、流数、字节数、完成数、丢失数、秒数、P50/P95/P99 微秒和单向 Mbps。另用 `IPERF=1` 运行四连接单向测试，加 `RATE_TEST=1` 可测 60 Mbps 上行和 1000 Mbps 下行目标。上述数据不能代表 PCI 直通性能。
