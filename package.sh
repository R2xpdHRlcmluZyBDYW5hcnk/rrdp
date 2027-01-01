#!/bin/bash
# Packaging runs unprivileged. Package installation never auto-enables XDP.
set -euo pipefail
cd "$(dirname "$0")"
bash tests/unit-order.sh
out=$(realpath -m "${1:-dist}")
target=$(realpath -m "${CARGO_TARGET_DIR:-target}")
v=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cdroot=$PWD
for arch in aarch64 x86_64; do
    case "$arch" in
        aarch64) deb=arm64; level=arm64;;
        x86_64) deb=amd64; level=x86_64_v3;;
    esac
    exe="$target/$arch-unknown-linux-gnu/release/rrdp"
    test -x "$exe"
    if LC_ALL=C grep -aqE '/mnt/[a-z]/|/Users/|/home/[^/]+/|/root/\.cargo/' "$exe"; then
        echo 'Unmapped build paths in executable' >&2
        exit 1
    fi
    root="$tmp/$arch"
    p="$root/SOURCES/payload"
    install -Dm755 "$exe" "$p/usr/sbin/rrdp"
    for relay in ipv4-relay ipv6-relay; do
        worker="$target/$arch-unknown-linux-gnu/release/$relay"
        if LC_ALL=C grep -aqE '/mnt/[a-z]/|/Users/|/home/[^/]+/|/root/\.cargo/' "$worker"; then
            echo 'Unmapped build paths in relay' >&2
            exit 1
        fi
        install -Dm755 "$worker" "$p/usr/libexec/rrdp/$relay"
    done
    install -Dm644 packaging/rrdp.sysusers "$p/usr/lib/sysusers.d/rrdp.conf"
    install -Dm644 packaging/rrdp.cil "$p/usr/share/selinux/packages/rrdp.cil"
    install -Dm755 packaging/configure-service "$p/usr/libexec/rrdp/configure-service"
    install -Dm644 rrdp.toml "$p/etc/rrdp/config.toml"
    install -Dm644 rrdp.service "$p/usr/lib/systemd/system/rrdp.service"
    for f in README.md README.zh-CN.md doc/*.md examples/*.toml examples/*.conf \
             components/ipv{4,6}-relay/config.json.example LICENSE rrdp.toml \
             bpf/Cargo.toml bpf/Cargo.lock bpf/src/*.rs; do
        install -Dm644 "$f" "$p/usr/share/doc/rrdp/$f"
    done
    rpmbuild -bb --target "$arch" --define "_topdir $root" \
        --define "_buildhost localhost" --define "flow_version $v" \
        --define "cpu_level $level" "$cdroot/packaging/rrdp.spec"
    install -m644 "$root/RPMS/$arch/rrdp-$v-1.$arch.rpm" "$out/rrdp-$v-1.$level.rpm"

    mkdir "$p/DEBIAN"
    cat > "$p/DEBIAN/control" <<EOF
Package: rrdp
Version: $v-1
Architecture: $deb
Maintainer: rrdp maintainers <maintainers@example.org>
Section: net
Priority: optional
Depends: libc6 (>= 2.34), libgcc-s1, libbpf1 (>= 1.4), libnuma1, systemd, iproute2, ethtool, curl, ca-certificates, coreutils
Recommends: policycoreutils
Description: Rust dual-stack policy routing with DPDK 26.11 ($level, Linux 6.12+)
 Review /etc/rrdp/config.toml before enabling the service.
EOF
    echo /etc/rrdp/config.toml > "$p/DEBIAN/conffiles"
    for script in postinst postrm prerm; do
        cat > "$p/DEBIAN/$script" <<'SH'
#!/bin/sh
set -e
if [ -z "${DPKG_ROOT:-}" ]; then
    case "$DPKG_MAINTSCRIPT_NAME:$1" in
        postinst:configure) /usr/libexec/rrdp/configure-service ;;
        postrm:remove)
            if [ -e /sys/fs/selinux/enforce ] && semodule -l | grep -qx rrdp; then
                semodule -r rrdp
            fi
            ;;
        postrm:purge) rm -f /etc/rrdp/relay.env ;;
    esac
fi
if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
    if [ "$DPKG_MAINTSCRIPT_NAME" = prerm ] && [ "$1" = remove ]; then
        systemctl stop rrdp.service
    fi
    systemctl daemon-reload
fi
if [ -z "${DPKG_ROOT:-}" ] && [ "$DPKG_MAINTSCRIPT_NAME" = prerm ]; then
    if [ "$1" = remove ] || { [ "$1" = upgrade ] && dpkg --compare-versions "$2" lt 0.3.6-1; }; then
        /usr/libexec/rrdp/configure-service --restore-rps-labels
    fi
fi
SH
        chmod 755 "$p/DEBIAN/$script"
    done
    dpkg-deb --root-owner-group --build "$p" "$out/rrdp_${v}-1_${level}.deb"
done
cd "$out"
sha256sum rrdp-"$v"-1.{arm64,x86_64_v3}.rpm rrdp_"$v"-1_{arm64,x86_64_v3}.deb >SHA256SUMS
sha256sum -c SHA256SUMS
