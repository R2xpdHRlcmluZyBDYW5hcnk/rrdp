#!/bin/bash
set -euo pipefail
dst=$(realpath -m "${1:-target/ebpf}")
mkdir -p "$dst"
cd "$(dirname "$0")/bpf"
export CARGO_TARGET_DIR="${BPF_TARGET_DIR:-$dst/target}"
export CARGO_HOME=$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")
toolchain=${BPF_TOOLCHAIN:-nightly}
sysroot=$(rustup run "$toolchain" rustc --print sysroot)
export CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037' "--remap-path-prefix=$PWD=/ebpf" "--remap-path-prefix=$CARGO_HOME=/cargo" "--remap-path-prefix=$sysroot=/rust" "--remap-path-prefix=$CARGO_TARGET_DIR=/target" "-Ctarget-cpu=v3")
export CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS%$'\037'}
for name in router fast observe tcp;do
    rustup run "$toolchain" cargo rustc --locked -Z build-std=core --target bpfel-unknown-none --release --features "$name" -- -C link-arg=--btf -C link-arg=--disable-memory-builtins
    cp "$CARGO_TARGET_DIR/bpfel-unknown-none/release/librr_bpf.so" "$dst/$name.o"
done
