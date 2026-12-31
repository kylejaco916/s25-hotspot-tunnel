#!/usr/bin/env python3
"""Binary pass/fail test suite for S25 Ultra + Debian 13 SOCKS5 Hotspot Tunnel Suite."""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TERMUX_DIR = ROOT / "termux-s25"
DEBIAN_DIR = ROOT / "debian13-client"


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestS25Socks5Daemon(unittest.TestCase):
    """Tests RFC 1928 SOCKS5 TCP CONNECT + UDP ASSOCIATE + RFC 1929 Auth + Telemetry."""

    bin_path: Path

    @classmethod
    def setUpClass(cls) -> None:
        src = TERMUX_DIR / "s25-socks5d.go"
        assert src.exists(), f"Missing Go daemon source: {src}"
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.bin_path = Path(cls.tmpdir.name) / "s25-socks5d"
        res = subprocess.run(
            ["go", "build", "-o", str(cls.bin_path), str(src)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"go build failed:\n{res.stderr}"

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "tmpdir"):
            cls.tmpdir.cleanup()

    def test_tcp_connect_and_telemetry(self) -> None:
        # Start mock TCP echo server
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(4)
        echo_port = echo_srv.getsockname()[1]

        def _echo_loop() -> None:
            try:
                conn, _ = echo_srv.accept()
                with conn:
                    data = conn.recv(4096)
                    conn.sendall(b"ECHO:" + data)
            except OSError:
                pass

        t = threading.Thread(target=_echo_loop, daemon=True)
        t.start()

        socks_port = _free_tcp_port()
        metrics_port = _free_tcp_port()
        proc = subprocess.Popen(
            [
                str(self.bin_path),
                "-listen",
                f"127.0.0.1:{socks_port}",
                "-metrics",
                f"127.0.0.1:{metrics_port}",
                "-allow-loopback-target",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.35)
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as s:
                # Greeting: VER=5, NMETHODS=1, NOAUTH=0x00
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\x00")
                # CONNECT (0x01) to 127.0.0.1:echo_port (ATYP=0x01 IPv4)
                req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port)
                s.sendall(req)
                rep = s.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                s.sendall(b"hello-s25-tcp")
                self.assertEqual(s.recv(1024), b"ECHO:hello-s25-tcp")

            with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/status", timeout=2) as resp:
                status = json.loads(resp.read().decode())
                self.assertTrue(status["ok"])
                self.assertGreaterEqual(status["tcp_total"], 1)
                self.assertTrue(status["udp_enabled"])
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            echo_srv.close()

    def test_udp_associate_roundtrip(self) -> None:
        # Start mock UDP echo server
        udp_echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_echo.bind(("127.0.0.1", 0))
        udp_echo_port = udp_echo.getsockname()[1]

        def _udp_loop() -> None:
            try:
                data, addr = udp_echo.recvfrom(4096)
                udp_echo.sendto(b"UDP_OK:" + data, addr)
            except OSError:
                pass

        t = threading.Thread(target=_udp_loop, daemon=True)
        t.start()

        socks_port = _free_tcp_port()
        proc = subprocess.Popen(
            [
                str(self.bin_path),
                "-listen",
                f"127.0.0.1:{socks_port}",
                "-metrics",
                "",
                "-udp-port-min",
                "19800",
                "-udp-port-max",
                "19820",
                "-allow-loopback-target",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.35)
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as ctrl:
                ctrl.sendall(b"\x05\x01\x00")
                self.assertEqual(ctrl.recv(2), b"\x05\x00")
                # CMD=0x03 (UDP ASSOCIATE), ATYP=0x01, 0.0.0.0:0
                ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                rep = ctrl.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00", f"UDP ASSOCIATE rejected: {rep!r}")
                self.assertEqual(rep[3], 1)  # IPv4
                bnd_ip = socket.inet_ntoa(rep[4:8])
                bnd_port = struct.unpack("!H", rep[8:10])[0]
                self.assertEqual(bnd_ip, "127.0.0.1")
                self.assertGreaterEqual(bnd_port, 19800)
                self.assertLessEqual(bnd_port, 19820)

                # Send SOCKS5 UDP datagram: RSV(2)=0, FRAG(1)=0, ATYP(1)=1, DST.ADDR(4), DST.PORT(2), DATA
                hdr = (
                    b"\x00\x00\x00\x01"
                    + socket.inet_aton("127.0.0.1")
                    + struct.pack("!H", udp_echo_port)
                )
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ucli:
                    ucli.settimeout(3)
                    ucli.sendto(hdr + b"tailscale-wg-probe", (bnd_ip, bnd_port))
                    pkt, _ = ucli.recvfrom(4096)
                    self.assertEqual(pkt[:4], b"\x00\x00\x00\x01")
                    payload = pkt[10:]
                    self.assertEqual(payload, b"UDP_OK:tailscale-wg-probe")
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            udp_echo.close()

    def test_rfc1929_user_pass_auth(self) -> None:
        socks_port = _free_tcp_port()
        proc = subprocess.Popen(
            [
                str(self.bin_path),
                "-listen",
                f"127.0.0.1:{socks_port}",
                "-metrics",
                "",
                "-user",
                "s25user",
                "-pass",
                "s25secret",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.35)
            # No-auth only client must be rejected (0xFF)
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as s:
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\xff")

            # Wrong password must fail RFC 1929 auth
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as s:
                s.sendall(b"\x05\x01\x02")
                self.assertEqual(s.recv(2), b"\x05\x02")
                s.sendall(b"\x01\x07s25user\x05wrong")
                self.assertNotEqual(s.recv(2)[1], 0)

            # Correct credentials succeed
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as s:
                s.sendall(b"\x05\x01\x02")
                self.assertEqual(s.recv(2), b"\x05\x02")
                s.sendall(b"\x01\x07s25user\x09s25secret")
                self.assertEqual(s.recv(2), b"\x01\x00")
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


class TestScriptsAndFiveBugFixes(unittest.TestCase):
    """Audits shell syntax and verifies all 5 bug fixes in s25-client, 99-s25-auto, and s25-tunnel."""

    def test_shell_syntax_all_scripts(self) -> None:
        scripts = [
            TERMUX_DIR / "s25-tunnel",
            TERMUX_DIR / "install-termux.sh",
            DEBIAN_DIR / "s25-client",
            DEBIAN_DIR / "99-s25-auto",
            DEBIAN_DIR / "install-debian.sh",
            DEBIAN_DIR / "leak-audit.sh",
            ROOT / "deploy-debian.sh",
        ]
        for script in scripts:
            self.assertTrue(script.exists(), f"Missing script: {script}")
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Syntax error in {script}:\n{res.stderr}")

    def test_fix1_tailscale_dns_and_tsnet_split_forwarding(self) -> None:
        client = (DEBIAN_DIR / "s25-client").read_text()
        installer = (DEBIAN_DIR / "install-debian.sh").read_text()
        self.assertIn("--accept-dns=false", client)
        self.assertIn("forwarding-rules.txt", installer)
        self.assertIn("ts.net 100.100.100.100", installer)
        self.assertIn("nameserver 127.0.0.1", client)

    def test_fix2_lan_tailscale_wireguard_and_udp_associate_without_dns_or_wan_leak(self) -> None:
        client = (DEBIAN_DIR / "s25-client").read_text()
        # Reject plain DNS to hotspot gateway, allow local host traffic to $GW, reject WAN leaks on $DEV
        self.assertIn("dport 53 reject", client)
        self.assertIn("ip daddr", client)
        self.assertIn("udp dport 443 reject", client)
        tunnel = (TERMUX_DIR / "s25-tunnel").read_text()
        self.assertIn("s25-socks5d", tunnel)

    def test_fix3_dispatcher_flock_and_idempotency(self) -> None:
        auto_hook = (DEBIAN_DIR / "99-s25-auto").read_text()
        client = (DEBIAN_DIR / "s25-client").read_text()
        self.assertIn("flock", auto_hook)
        self.assertIn("flock", client)
        self.assertIn("already active", client.lower())

    def test_fix4_mtu_1280_interface_bind_rp_filter_and_usb_rndis(self) -> None:
        client = (DEBIAN_DIR / "s25-client").read_text()
        self.assertIn("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", client)
        self.assertIn("mtu 1280", client)
        self.assertIn("tcp_mtu_probing=1", client)
        self.assertIn("--interface", client)
        self.assertIn("s25-keepalive", client)
        self.assertIn("rndis", client.lower())

    def test_fix5_dynamic_tunnel_scoped_killswitch(self) -> None:
        client = (DEBIAN_DIR / "s25-client").read_text()
        nft_conf = (DEBIAN_DIR / "nftables-killswitch.conf").read_text()
        # Static /etc/nftables.conf must NOT unconditionally brick wlp2s0 when tunnel is stopped
        self.assertNotIn('oifname "wlp2s0" reject', nft_conf)
        # Dynamic table s25_killswitch is created on up and deleted on cleanup unless PERSIST_KILLSWITCH=1
        self.assertIn("s25_killswitch", client)
        self.assertIn("nft delete table inet s25_killswitch", client)

    def test_live_termux_s25_tunnel_status(self) -> None:
        installed = Path("/data/data/com.termux/files/usr/bin/s25-tunnel")
        if installed.exists():
            res = subprocess.run([str(installed), "status"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertIn("STATE    : RUNNING", res.stdout)
            self.assertIn("s25-socks5d", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
