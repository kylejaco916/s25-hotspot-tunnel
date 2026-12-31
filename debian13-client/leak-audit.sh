#!/usr/bin/env bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
[ "$EUID" -ne 0 ] && exec sudo "$0" "$@"

STATE="/run/s25-client.state"
if [ -f "$STATE" ]; then
  source "$STATE"
fi
DEV="${DEV:-wlp2s0}"
GW="${GW:-$(ip -4 route show dev "$DEV" | awk '/default/ {print $3}' | head -n1)}"

echo "[*] Capturing non-gateway WAN leak packets on $DEV (Gateway: $GW) during a 5 MB download..."
timeout 8 tcpdump -ni "$DEV" -c 500 "not host $GW and not arp and not udp port 67 and not udp port 68" > /tmp/leak_audit.txt 2>&1 &
PID=$!
sleep 1
curl -s4 --max-time 15 -w "Downloaded: %{size_download} bytes in %{time_total}s\n" -o /dev/null "https://speed.cloudflare.com/__down?bytes=5000000"
kill -INT "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
echo "========================================================"
cat /tmp/leak_audit.txt
echo "========================================================"
