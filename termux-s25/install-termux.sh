#!/data/data/com.termux/files/usr/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export DEBIAN_FRONTEND=noninteractive
if ! command -v microsocks >/dev/null 2>&1 || ! command -v tmux >/dev/null 2>&1; then
  pkg update -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"
  pkg install -y microsocks golang net-tools tmux procps termux-tools curl
fi

if command -v go >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/s25-socks5d.go" ]; then
  echo "[*] Building native ARM64 s25-socks5d (TCP CONNECT + UDP ASSOCIATE)..."
  go build -ldflags="-s -w" -o "$PREFIX/bin/s25-socks5d" "$SCRIPT_DIR/s25-socks5d.go"
  chmod +x "$PREFIX/bin/s25-socks5d"
fi

cp "$SCRIPT_DIR/s25-tunnel" "$PREFIX/bin/s25-tunnel"
chmod +x "$PREFIX/bin/s25-tunnel"

mkdir -p ~/.shortcuts
cat << 'SC_EOF' > ~/.shortcuts/S25-Tunnel-Start
#!/data/data/com.termux/files/usr/bin/bash
s25-tunnel start
read -p "Press Enter to close..."
SC_EOF
chmod +x ~/.shortcuts/S25-Tunnel-Start

if [ -f ~/.bashrc ]; then
  python3 - <<'PY_EOF'
from pathlib import Path
import re
p = Path.home() / ".bashrc"
txt = p.read_text()
txt = re.sub(
    r'if ![^\n]*microsocks[^\n]*\n\s*"\$PREFIX/bin/s25-tunnel" start\nfi',
    'if ! pgrep -f "(^|/)(s25-socks5d|microsocks)([[:space:]]|$)" >/dev/null 2>&1; then\n  "$PREFIX/bin/s25-tunnel" start\nfi',
    txt,
)
p.write_text(txt)
PY_EOF
fi
grep -q "s25-tunnel" ~/.bashrc 2>/dev/null || cat << 'RC_EOF' >> ~/.bashrc
if ! pgrep -f "(^|/)(s25-socks5d|microsocks)([[:space:]]|$)" >/dev/null 2>&1; then
  "$PREFIX/bin/s25-tunnel" start
fi
RC_EOF

s25-tunnel restart
s25-tunnel test
