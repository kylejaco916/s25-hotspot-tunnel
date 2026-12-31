#!/usr/bin/env bash
# deploy-debian.sh — Push updated s25-client suite from S25 Termux (or Kali) to Debian 13
# Auto-detects active hotspot LAN client IP (10.x.x.x) or falls back to Tailscale 'debian'.
set -e
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  LAN_IP=$(ip neigh show 2>/dev/null | awk '/^(10\.|192\.168\.)/ && $NF !~ /FAILED/ {print $1; exit}')
  if [ -n "$LAN_IP" ] && timeout 2 bash -c "</dev/tcp/$LAN_IP/22" 2>/dev/null; then
    TARGET="skirnir@$LAN_IP"
  else
    TARGET="debian"
  fi
fi

echo "[*] Syncing s25-hotspot-tunnel/debian13-client to $TARGET:~/s25-hotspot-tunnel/ ..."
ssh -o ConnectTimeout=6 "$TARGET" "mkdir -p ~/s25-hotspot-tunnel/debian13-client"
scp -o ConnectTimeout=6 \
  "$REPO_DIR/debian13-client/s25-client" \
  "$REPO_DIR/debian13-client/99-s25-auto" \
  "$REPO_DIR/debian13-client/nftables-killswitch.conf" \
  "$REPO_DIR/debian13-client/install-debian.sh" \
  "$REPO_DIR/debian13-client/leak-audit.sh" \
  "$TARGET:~/s25-hotspot-tunnel/debian13-client/"

echo "[*] Running sudo installer on $TARGET (enter sudo password if prompted)..."
ssh -t "$TARGET" "chmod +x ~/s25-hotspot-tunnel/debian13-client/*.sh ~/s25-hotspot-tunnel/debian13-client/s25-client ~/s25-hotspot-tunnel/debian13-client/99-s25-auto && sudo bash ~/s25-hotspot-tunnel/debian13-client/install-debian.sh"
echo "[+] Debian 13 deployment & verification complete!"
