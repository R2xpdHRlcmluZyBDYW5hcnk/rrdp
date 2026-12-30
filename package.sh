#!/bin/bash
# Packaging runs unprivileged. Package installation never auto-enables XDP.
set -euo pipefail
cd "$(dirname "$0")"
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
    exe="$target/$arch-unknown-linux-gnu/release/router-route"
    test -x "$exe"
    if LC_ALL=C grep -aqE '/mnt/[a-z]/|/Users/|/home/[^/]+/|/root/\.cargo/' "$exe"; then
        echo 'Unmapped build paths in executable' >&2
        exit 1
    fi
    root="$tmp/$arch"
    p="$root/SOURCES/payload"
    install -Dm755 "$exe" "$p/usr/sbin/router-route"
    install -Dm644 router-route.toml "$p/etc/router-route/config.toml"
    install -Dm644 router-route.service "$p/usr/lib/systemd/system/router-route.service"
    install -Dm644 router-route-guard@.service "$p/usr/lib/systemd/system/router-route-guard@.service"
    for f in README.md examples/one-way.toml examples/relay-io.conf LICENSE LICENSE-RELAY router-route.toml bpf/Cargo.toml bpf/Cargo.lock bpf/src/*.rs; do
        install -Dm644 "$f" "$p/usr/share/doc/router-route/$f"
    done
    rpmbuild -bb --target "$arch" --define "_topdir $root" \
        --define "_buildhost localhost" --define "flow_version $v" \
        --define "cpu_level $level" "$cdroot/packaging/router-route.spec"
    install -m644 "$root/RPMS/$arch/router-route-$v-1.$arch.rpm" "$out/router-route-$v-1.$level.rpm"

    mkdir "$p/DEBIAN"
    cat > "$p/DEBIAN/control" <<EOF
Package: router-route
Version: $v-1
Architecture: $deb
Maintainer: Router Route maintainers <maintainers@example.org>
Section: net
Priority: optional
Depends: libc6 (>= 2.34), libgcc-s1, libbpf1 (>= 1.4), systemd, iproute2, curl, coreutils
Description: Dual-stack policy routing and CPU steering ($level, Linux 6.12+)
 Review /etc/router-route/config.toml before enabling the service.
EOF
    echo /etc/router-route/config.toml > "$p/DEBIAN/conffiles"
    for script in postinst postrm prerm; do
        cat > "$p/DEBIAN/$script" <<'SH'
#!/bin/sh
set -e
if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
    if [ "$DPKG_MAINTSCRIPT_NAME" = prerm ] && [ "$1" = remove ]; then systemctl disable --now router-route.service; fi
    systemctl daemon-reload
fi
SH
        chmod 755 "$p/DEBIAN/$script"
    done
    dpkg-deb --root-owner-group --build "$p" "$out/router-route_${v}-1_${level}.deb"
done
cd "$out"
sha256sum router-route-"$v"-1.{arm64,x86_64_v3}.rpm router-route_"$v"-1_{arm64,x86_64_v3}.deb >SHA256SUMS
sha256sum -c SHA256SUMS
