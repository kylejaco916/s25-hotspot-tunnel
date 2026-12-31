#!/usr/bin/env bash
set -e
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

[ "$EUID" -ne 0 ] && echo "[!] Run with sudo: sudo bash $0" && exit 1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="https:"

apt-get update -y
apt-get install -y adb curl unzip iproute2 procps psmisc bind9-dnsutils tcpdump nftables util-linux

if ! command -v tun2socks >/dev/null 2>&1; then
  ARCH=$(uname -m)
  [ "$ARCH" = "x86_64" ] && T2S="linux-amd64" || T2S="linux-arm64"
  curl -Lo /tmp/t2s.zip "$S//github.com/xjasonlyu/tun2socks/releases/download/v2.5.2/tun2socks-${T2S}.zip"
  unzip -o /tmp/t2s.zip -d /tmp/
  mv "/tmp/tun2socks-${T2S}" /usr/local/bin/tun2socks
  chmod +x /usr/local/bin/tun2socks
  rm -f /tmp/t2s.zip
fi

# Configure dnscrypt-proxy for TCP-only transport, IPv6 AAAA blocking, and Tailscale .ts.net split forwarding
TOML="/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
FWD="/etc/dnscrypt-proxy/forwarding-rules.txt"
if [ -f "$TOML" ]; then
  cat << 'FWD_EOF' > "$FWD"
ts.net 100.100.100.100
100.in-addr.arpa 100.100.100.100
FWD_EOF
  sed -i "/^force_tcp/d; /^ipv4_servers/d; /^ipv6_servers/d; /^block_ipv6/d; /^forwarding_rules/d" "$TOML"
  sed -i "1i force_tcp = true\nipv4_servers = true\nipv6_servers = false\nblock_ipv6 = true\nforwarding_rules = '/etc/dnscrypt-proxy/forwarding-rules.txt'" "$TOML"
  systemctl daemon-reload
  systemctl restart dnscrypt-proxy.socket dnscrypt-proxy.service || true
fi

# Stop Tailscale from overwriting /etc/resolv.conf with UDP/IPv6 resolvers
if command -v tailscale >/dev/null 2>&1 && systemctl is-active --quiet tailscaled.service 2>/dev/null; then
  tailscale set --accept-dns=false || true
fi

# Remove legacy permanent boot-time wlp2s0 reject table; s25-client now manages s25_killswitch dynamically
nft delete table inet s25_killswitch 2>/dev/null || true
cp "$SCRIPT_DIR/nftables-killswitch.conf" /etc/nftables.conf

cp "$SCRIPT_DIR/s25-client" /usr/local/bin/s25-client
chmod 755 /usr/local/bin/s25-client
cp "$SCRIPT_DIR/99-s25-auto" /etc/NetworkManager/dispatcher.d/99-s25-auto
chmod 755 /etc/NetworkManager/dispatcher.d/99-s25-auto
chown root:root /etc/NetworkManager/dispatcher.d/99-s25-auto

echo "[+] Debian 13 S25 Client v2 installed!"
# If currently connected to an S25 hotspot or USB ADB, activate immediately
if [ "$(adb get-state 2>/dev/null)" = "device" ] || ip -4 route show | grep -qE "^10\."; then
  /usr/local/bin/s25-client restart
fi
