#!/bin/sh
# Bygger natlabb_<version>_<arkitektur>.deb i target/debian/, med en .sha256 bredvid.
# Kör från repots rot:  sh packaging/build-deb.sh [--no-build]
#   --no-build   bygg inte om, använd binären som redan finns i target/release/
# CARGO_TARGET_DIR respekteras om den är satt.
set -eu

BUILD=1
for arg in "$@"; do
    case "$arg" in
        --no-build) BUILD=0 ;;
        -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
        *) echo "okänd flagga: $arg" >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")/.."
TARGET=${CARGO_TARGET_DIR:-target}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
ARCH=$(dpkg --print-architecture)
PKG=$TARGET/debian/natlabb_${VERSION}_${ARCH}
ROOT=$PKG.root

if [ "$BUILD" = 1 ]; then
    cargo build --release
fi
[ -x "$TARGET/release/natlabb" ] || { echo "saknar $TARGET/release/natlabb – kör utan --no-build" >&2; exit 1; }

rm -rf "$ROOT"
install -Dm755 "$TARGET/release/natlabb" "$ROOT/usr/bin/natlabb"
strip "$ROOT/usr/bin/natlabb"
install -Dm644 packaging/natlabb.desktop "$ROOT/usr/share/applications/natlabb.desktop"
install -Dm644 packaging/natlabb.svg "$ROOT/usr/share/icons/hicolor/scalable/apps/natlabb.svg"
install -Dm644 packaging/se.natlabb.helper.policy "$ROOT/usr/share/polkit-1/actions/se.natlabb.helper.policy"
install -Dm644 README.md "$ROOT/usr/share/doc/natlabb/README.md"
install -Dm644 -t "$ROOT/usr/share/doc/natlabb/docs/handbok" docs/handbok/*.md
install -Dm644 packaging/copyright "$ROOT/usr/share/doc/natlabb/copyright"

# changelog.Debian.gz: en post för den här versionen, punkterna hämtas ur CHANGELOG.md.
DATE=$(date -R -u -d "@${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}")
NOTES=$(awk -v v="$VERSION" '
    /^## / { on = ($2 == v); next }
    on && /^- / { sub(/^- /, "  * "); print }
' CHANGELOG.md)
[ -n "$NOTES" ] || NOTES="  * Se CHANGELOG.md i källkoden."
{
    echo "natlabb ($VERSION) unstable; urgency=low"
    echo
    echo "$NOTES"
    echo
    echo " -- Felix Arvid <felixarvid@gmail.com>  $DATE"
} | gzip -9n > "$ROOT/usr/share/doc/natlabb/changelog.Debian.gz"
chmod 644 "$ROOT/usr/share/doc/natlabb/changelog.Debian.gz"

# Högsta glibc-version som binären kräver (även svagt länkade symboler räknas).
GLIBC=$(readelf -V "$ROOT/usr/bin/natlabb" | grep -o 'Name: GLIBC_[0-9.]*' | sed 's/Name: GLIBC_//' | sort -uV | tail -1)
# X11/Wayland/OpenGL laddas med dlopen och syns inte i ELF-filen, så de listas här.
DEPENDS="libc6 (>= $GLIBC), libgcc-s1, libgl1, libegl1, libx11-6, libxcursor1, libxi6, libxrandr2, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-cursor0, libwayland-egl1, iproute2, curl, ca-certificates"
SIZE=$(du -sk "$ROOT" | cut -f1)

install -d -m755 "$ROOT/DEBIAN"
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: natlabb
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Felix Arvid <felixarvid@gmail.com>
Installed-Size: $SIZE
Depends: $DEPENDS
Recommends: openvswitch-switch, tcpdump, nftables, pkexec | policykit-1, xdg-utils, iputils-ping, qemu-system-x86, qemu-utils, cloud-image-utils, traceroute, wireguard-tools, dnsmasq-base, isc-dhcp-client, ethtool
Suggests: wireshark, podman | docker.io, nginx | apache2, libnginx-mod-http-modsecurity, modsecurity-crs, dnsdist, bind9, haproxy, postgresql, squid, tinyproxy, suricata, snort, conntrack, wireguard-go, openvpn, strongswan-swanctl, strongswan-charon, chrony, rsyslog, snmpd, snmp, prometheus, postfix, dovecot-imapd, slapd, ldap-utils, frr, samba, smbclient, nfs-ganesha, nfs-ganesha-vfs, freeradius, samba-ad-dc, winbind, libnss-winbind, krb5-user, asterisk, asterisk-core-sounds-en-gsm, baresip, stayrtr, frr-rpki-rtrlib, mosquitto, openssl, hostapd, wpasupplicant, keepalived, ppp, pppoe, tayga, iw, iperf3 (>= 3.12), netcat-openbsd, bind9-dnsutils, lldpd, openssh-client, openssh-server, ipxe-qemu, unzip, bzip2, kea-dhcp6-server, awscli
Homepage: https://github.com/felixarvid2/natlabb
Vcs-Git: https://github.com/felixarvid2/natlabb.git
Vcs-Browser: https://github.com/felixarvid2/natlabb
Description: rita ett nät och bygg det på riktigt i Linux
 Nätlabb är ett skrivbordsprogram som liknar Packet Tracer, men det som
 ritas byggs på riktigt i Linuxkärnan: namnrymder som datorer och routrar,
 veth-par som kablar, Linuxbryggor och Open vSwitch som switchar, VXLAN,
 VLAN-subgränssnitt, nftables och TAP-gränssnitt för riktiga VM:ar.
 .
 Programmet ändrar datorns nät som root. Använd det i en VM eller på en
 labbdator.
CONTROL
chmod 644 "$ROOT/DEBIAN/control"

dpkg-deb --root-owner-group --build "$ROOT" "$PKG.deb" >/dev/null
(cd "$(dirname "$PKG")" && sha256sum "$(basename "$PKG").deb" > "$(basename "$PKG").deb.sha256")
echo "$PKG.deb"
