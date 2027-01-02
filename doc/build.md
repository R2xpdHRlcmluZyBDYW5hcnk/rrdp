# Build and test

[rrdp](../README.md) | [简体中文](build.zh-CN.md) | [Configuration](README.md)

## Packages

The **Linux packages** GitHub Actions workflow runs on pushes to `release/**` and on manual dispatch. Its read-only job builds DPDK and Rust from source on Debian 13, runs the unit tests and Z3 checks, extracts the packages and compares their contents with the source tree. The `linux-packages` artifact contains 12 packages for two architectures, two formats and three services. `SHA256SUMS` covers rrdp, and `RELAY-SHA256SUMS` covers the optional relay services. Publication is separate.

## Local build

The workflow lists the exact packages, compiler versions, download URLs and checksums. The build requires Rust, GCC, Linux headers, libbpf, libelf, zlib, libnuma, pkg-config, Python with pyelftools, Meson, Ninja, rpm and dpkg-dev. For ARM64 cross compilation install the target libraries and GCC toolchain. The eBPF build uses Rust nightly with rust-src and bpf-linker 0.13.0. The default Cargo build includes kernel mode. DPDK builds also compile a small C wrapper for inline device functions.

From a [DPDK 26.11](https://github.com/DPDK/dpdk/releases/tag/v26.11) source directory, use a separate staging directory for each target. The following commands build for the host. Cross builds need the Meson cross file and target pkg-config search path shown in the workflow.

Set `RRDP_SRC` to the absolute path of the rrdp source tree. Apply the patch once inside a clean DPDK source directory. The AF_PACKET `flow` mode uses flow hashing without IP reassembly or rollover to another queue when one queue fills.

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

In the repository root, set `DPDK_ARM64_PC` and `DPDK_AMD64_PC` to the respective staged pkgconfig directories. The commands below require bpf-linker on PATH. The main packages include GNU relay executables. The separate relay packages use musl.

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

## Verification

For the native tests, set `PKG_CONFIG_PATH` to the matching DPDK directory. Install Verus and Python Z3 for the proof checks. The network lab needs root, Linux network and mount namespaces, veth, TUN, cgroup v2, iproute2, ethtool, ping and Python 3.12 or newer. Choose CPU indices available to the test process.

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

The reload test holds a management connection and a forwarded TCP connection open. It exercises new flow policy, rejection of an invalid or incompatible batch, staging failure and recovery. The proof checks cover modeled state transitions and bank selection under serialized publication. They do not guarantee end-to-end availability.

## Comparing 5,000 flows

Build the previous implementation from branch `ebpf` as `/tmp/router-route`. Each protocol uses 5,000 sockets, a warmup, 25,000 echoes with a 64-byte payload, then 1,200-byte payloads with a window of 64. The CSV reports completion and loss counts, elapsed seconds, P50/P95/P99 round trips in microseconds and one-way payload Mbps. The lab uses veth and AF_PACKET, so results do not predict PCI performance.

```bash
rustc --edition 2021 -O tests/support/flows.rs -o /tmp/rrdp-flows
sudo env POOL=0-3 CLIENT_CPU=0 SERVER_CPU=1 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh /tmp/router-route ebpf
sudo env POOL=0-3 CLIENT_CPU=0 SERVER_CPU=1 BENCH=/tmp/rrdp-flows bash tests/dpdk-lab.sh "$bin" dpdk
```
