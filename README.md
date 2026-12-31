# S25 Ultra (Android 16) + Debian 13 Hotspot Bypass Tunnel (v2 — TCP + UDP + Tailscale Coexistence)

Userspace SOCKS5 tunneling suite that routes Debian 13 system, Kali Distrobox, and Tailscale peer traffic through Termux (`s25-socks5d`) on an unrooted Samsung Galaxy S25 Ultra (Android 16), bypassing the carrier DUN tethering bearer (`rmnet_data10`) and utilizing primary unthrottled cellular data (`rmnet_data0` / `rmnet_data7`).

## What's New in v2
1. **Native Go RFC 1928 SOCKS5 TCP + `UDP ASSOCIATE` Daemon (`s25-socks5d`)**: Full TCP `CONNECT` + `UDP ASSOCIATE` (`10800-10999`), optional RFC 1929 Username/Password auth, loopback SSRF protection, and live JSON telemetry (`127.0.0.1:1081/status`) with automatic `microsocks` fallback.
2. **Tailscale MagicDNS & Direct LAN WireGuard Coexistence**:
   - Automatically runs `tailscale set --accept-dns=false` so Tailscale never overwrites `/etc/resolv.conf` with UDP/IPv6 resolvers, while configuring `dnscrypt-proxy` split forwarding (`ts.net -> 100.100.100.100`) so `.ts.net` hostnames still resolve instantly.
   - Allows traffic strictly terminating on the S25 gateway (`ip daddr $GW`, excluding port 53) so **direct `<2ms` LAN Tailscale WireGuard**, **direct LAN SSH**, **SOCKS5 TCP `:1080`**, and **SOCKS5 `UDP ASSOCIATE`** all work natively without touching Android's `FORWARD` / DUN tethering NAT.
3. **Serialized `flock` Auto-Dispatcher (`99-s25-auto` & `s25-client`)**: Eliminates NetworkManager `up` + `dhcp4-change` race conditions and skips redundant restarts when already healthy on the same gateway.
4. **3-Mode Transport & Post-Quantum TLS 1.3 Optimization**: Auto-detects **USB ADB** (`127.0.0.1:1080`), **USB RNDIS** (`usb*`/`rndis*`/`enx*`), and **Wi-Fi Hotspot** (`wlan*`/`wlp*`/`wlx*`), clamps `tun0` MTU to `1280`, binds `tun2socks --interface $DEV`, enables RFC 4821 `tcp_mtu_probing=1`, and runs a 15-second cellular RRC keepalive.
5. **Dynamic Tunnel-Scoped Kill-Switch**: `s25_killswitch` nftables rules activate atomically with `s25-client` and unload cleanly on `s25-client stop`, preventing off-hotspot Wi-Fi blackholes while guaranteeing zero WAN/DNS leaks while active.

## Quick Installation & Deployment

1. **On Samsung S25 Ultra (Termux):**
   ```bash
   bash ~/s25-hotspot-tunnel/termux-s25/install-termux.sh
   ```

2. **Deploy to Debian 13 from S25 Termux (over Hotspot LAN or Tailscale):**
   ```bash
   bash ~/s25-hotspot-tunnel/deploy-debian.sh
   ```
   *(Or directly on Debian 13: `git pull && sudo bash ./debian13-client/install-debian.sh`)*

3. **Run Binary Verification Suite:**
   ```bash
   python3 ~/s25-hotspot-tunnel/tests/test_s25_suite.py
   ```
