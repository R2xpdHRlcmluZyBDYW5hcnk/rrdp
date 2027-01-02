# 构建与测试

[rrdp](../README.zh-CN.md) | [English](build.md) | [配置参考](README.zh-CN.md)

## 安装包

GitHub Actions 的 **Linux packages** 工作流在推送 `release/**` 分支时触发，也可手动运行。只读任务在 Debian 13 上从源码构建 DPDK 和 Rust 程序，执行单元测试与 Z3 检查，解包并核对文件。`linux-packages` 产物包含两种架构、两种格式、三个服务共 12 个安装包。`SHA256SUMS` 用于主程序，`RELAY-SHA256SUMS` 用于可选中继。正式发布单独进行。

## 本地构建

工作流列出软件包、编译器版本、下载地址和校验值。构建需要 Rust、GCC、Linux 头文件、libbpf、libelf、zlib、libnuma、pkg-config、Python 及 pyelftools、Meson、Ninja、rpm 和 dpkg-dev。交叉编译 ARM64 时还需目标库和 GCC 工具链。eBPF 使用带 rust-src 的 Rust nightly 及 bpf-linker 0.13.0。默认 Cargo 构建提供内核模式，DPDK 构建还会编译少量用于设备内联函数的 C 封装。

在 [DPDK 26.11](https://github.com/DPDK/dpdk/releases/tag/v26.11) 源码目录构建，为每个架构使用独立暂存目录。以下命令适用于本机架构。交叉构建还需要工作流中的 Meson 交叉配置和目标 pkg-config 搜索路径。

先将 `RRDP_SRC` 设为 rrdp 源码的绝对路径。在干净的 DPDK 源码目录中先应用一次补丁。它为 AF_PACKET 增加按流分配的 `flow` 选项，保留原有分片处理，避免队列拥塞时将同一条流临时改送其他队列。

```bash
patch --batch --fuzz=0 -p1 < "$RRDP_SRC/packaging/dpdk-af-packet-flow.patch"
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

在仓库根目录将 `DPDK_ARM64_PC` 和 `DPDK_AMD64_PC` 分别指向两个目标的 pkgconfig 暂存目录。下列命令需要 PATH 中已有 bpf-linker。主包内含 GNU 目标的中继程序，独立中继包使用 musl。

```bash
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl
rustup toolchain install nightly-2026-12-30 --profile minimal --component rust-src
export BPF_TOOLCHAIN=nightly-2026-12-30
bash build-bpf.sh target/ebpf
export ROUTER_BPF_DIR="$PWD/target/ebpf"
bash build-release.sh
bash package.sh
bash build-relays.sh
(cd dist && sha256sum -c SHA256SUMS && sha256sum -c RELAY-SHA256SUMS)
```

## 验证

本机测试时将 `PKG_CONFIG_PATH` 指向相应 DPDK 目录。形式化检查需要 Verus 和 Python Z3。网络实验需要 root、Linux 网络和挂载命名空间、veth、TUN、cgroup v2、iproute2、ethtool、ping 及 Python 3.12 或更高版本。按测试进程实际可用的 CPU 调整编号。

```bash
cargo test --locked
cargo test --locked --features dpdk
cargo build --locked
sudo bash tests/egress.sh target/debug/rrdp
sudo bash tests/interfaces.sh target/debug/rrdp
sudo bash tests/kernel-boot.sh target/debug/rrdp
bash tests/unit-order.sh
verus --no-cheating --crate-type lib src/rules.rs
verus --no-cheating --crate-type lib bpf/src/decision.rs
python3 tests/prove.py
python3 tests/prove-dpdk.py
bin=target/x86_64-unknown-linux-gnu/release/rrdp
sudo env POOL=0-3 CHECK_QUEUES=1 CHECK_IDLE=1 CHECK_PORT_IDS=1 CHECK_RELOAD=1 bash tests/dpdk-lab.sh "$bin" dpdk
sudo env POOL=0-3 CHECK_PORT_IDS=1 CHECK_RELOAD=1 bash tests/dpdk-lab.sh "$bin" ebpf
```

重载测试保持一条管理连接和一条过境 TCP 连接，覆盖新流策略生效、拒绝无效或不兼容的改动、准备阶段失败及恢复。形式化检查覆盖模型中的状态转换和串行发布时的规则表选择，不能保证端到端可用性。

## 5000 条流对比

从 `ebpf` 分支构建旧版程序并保存为 `/tmp/router-route`。每种协议使用 5000 个套接字。预热后先测 25000 次 64 字节回显，再以窗口 64 测量 1200 字节载荷吞吐。CSV 包含完成数、丢失数、耗时秒数、P50/P95/P99 往返微秒数及单向载荷 Mbps。实验使用 veth 和 AF_PACKET，不能据此推断 PCI 性能。

```bash
rustc --edition 2021 -O tests/support/flows.rs -o /tmp/rrdp-flows
sudo env POOL=0-3 CLIENT_CPU=0 SERVER_CPU=1 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh /tmp/router-route ebpf
sudo env POOL=0-3 CLIENT_CPU=0 SERVER_CPU=1 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh "$bin" dpdk
```
