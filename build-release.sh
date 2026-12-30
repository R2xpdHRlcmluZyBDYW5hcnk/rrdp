#!/bin/bash
# Debian 13 builder, GCC multiarch + Rust nightly BPF backend, stable Rust.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-target}")
export CARGO_HOME=$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")
common="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/router-route --remap-path-prefix=$(rustc --print sysroot)=/rust"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-} $common"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-} $common -C target-cpu=x86-64-v3"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-x86_64-linux-gnu-gcc}
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
if (( $# == 0 )); then set -- aarch64 x86_64; fi
for cpu in "$@"; do
        case "$cpu" in aarch64|x86_64) ;; *) echo 'expect aarch64 or x86_64' >&2; exit 2;; esac
        cargo build --release --locked --target "$cpu-unknown-linux-gnu"
        file "$CARGO_TARGET_DIR/$cpu-unknown-linux-gnu/release/router-route"
done
