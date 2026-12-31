#!/bin/bash
# Build optional protocol engines separately so their service/config ownership is preserved.
set -euo pipefail
cd "$(dirname "$0")"
bash tests/unit-order.sh
top=$PWD
out=$(realpath -m "${1:-dist}")
mkdir -p "$out"
export CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-target}/protocols")
export CARGO_HOME=$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
common="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/src --remap-path-prefix=$(rustc --print sysroot)=/rust --remap-path-prefix=$CARGO_TARGET_DIR=/target"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$common"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$common -C target-cpu=x86-64-v3"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for name in ipv4-relay ipv6-relay;do
    cd "$top/components/$name"
    version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
    cargo build --locked --release --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
    for cpu in aarch64 x86_64;do
        label=arm64
        deb=arm64
        if [ "$cpu" = x86_64 ];then label=x86_64_v3;deb=amd64;fi
        bin="$CARGO_TARGET_DIR/$cpu-unknown-linux-musl/release/$name"
        d="$out/${name}_${version}_$label.deb"
        bash tools/build_deb.sh "$version" "$deb" "$bin" "$d"
        root="$tmp/$name-$cpu"
        mkdir -p "$root/SOURCES/payload"
        dpkg-deb -x "$d" "$root/SOURCES/payload"
        rpmbuild -bb --target "$cpu" --define "_topdir $root" --define "_buildhost localhost" \
          --define "component $name" --define "component_version $version" "$top/packaging/relay.spec"
        install -m644 "$root/RPMS/$cpu/$name-$version-1.$cpu.rpm" "$out/$name-$version-1.$label.rpm"
    done
done
cd "$out"
sha256sum ipv?-relay*.{rpm,deb} > RELAY-SHA256SUMS
sha256sum -c RELAY-SHA256SUMS
