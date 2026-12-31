// s25-socks5d.go — High-concurrency RFC 1928 SOCKS5 TCP (CONNECT) + UDP (UDP ASSOCIATE)
// & RFC 1929 Auth proxy daemon for S25 Ultra (Android 16 Termux) & cross-platform hosts.
package main

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	listenAddr          string
	metricsAddr         string
	username            string
	password            string
	udpPortMin          int
	udpPortMax          int
	allowLoopbackTarget bool
	quiet               bool

	startTime  time.Time
	tcpActive  atomic.Int64
	tcpTotal   atomic.Uint64
	udpActive  atomic.Int64
	udpTotal   atomic.Uint64
	udpPackets atomic.Uint64
	bytesTX    atomic.Uint64
	bytesRX    atomic.Uint64
}

type countingWriter struct {
	w       io.Writer
	counter *atomic.Uint64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		cw.counter.Add(uint64(n))
	}
	return n, err
}

func main() {
	srv := &Server{startTime: time.Now()}
	flag.StringVar(&srv.listenAddr, "listen", "0.0.0.0:1080", "SOCKS5 TCP listen address")
	flag.StringVar(&srv.metricsAddr, "metrics", "127.0.0.1:1081", "Local JSON telemetry HTTP address (empty to disable)")
	flag.StringVar(&srv.username, "user", "", "Optional SOCKS5 RFC 1929 username")
	flag.StringVar(&srv.password, "pass", "", "Optional SOCKS5 RFC 1929 password")
	flag.IntVar(&srv.udpPortMin, "udp-port-min", 10800, "Minimum UDP relay port for UDP ASSOCIATE")
	flag.IntVar(&srv.udpPortMax, "udp-port-max", 10999, "Maximum UDP relay port for UDP ASSOCIATE")
	flag.BoolVar(&srv.allowLoopbackTarget, "allow-loopback-target", false, "Allow loopback targets (for unit testing)")
	flag.BoolVar(&srv.quiet, "q", false, "Quiet logging")
	flag.Parse()

	if srv.metricsAddr != "" {
		go srv.serveMetrics()
	}

	ln, err := net.Listen("tcp", srv.listenAddr)
	if err != nil {
		log.Fatalf("[!] Failed to listen on %s: %v", srv.listenAddr, err)
	}
	log.Printf("[+] s25-socks5d listening on %s (TCP CONNECT + UDP ASSOCIATE %d-%d)", srv.listenAddr, srv.udpPortMin, srv.udpPortMax)

	for {
		conn, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}
		go srv.handleConn(conn)
	}
}

func (s *Server) serveMetrics() {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"daemon":       "s25-socks5d",
			"listen":       s.listenAddr,
			"udp_enabled":  true,
			"udp_port_min": s.udpPortMin,
			"udp_port_max": s.udpPortMax,
			"auth_enabled": s.username != "" || s.password != "",
			"uptime_sec":   int64(time.Since(s.startTime).Seconds()),
			"tcp_active":   s.tcpActive.Load(),
			"tcp_total":    s.tcpTotal.Load(),
			"udp_active":   s.udpActive.Load(),
			"udp_total":    s.udpTotal.Load(),
			"udp_packets":  s.udpPackets.Load(),
			"bytes_tx":     s.bytesTX.Load(),
			"bytes_rx":     s.bytesRX.Load(),
		})
	})
	_ = http.ListenAndServe(s.metricsAddr, mux)
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	needAuth := s.username != "" || s.password != ""
	var chosen byte = 0xFF
	for _, m := range methods {
		if needAuth && m == 0x02 {
			chosen = 0x02
			break
		}
		if !needAuth && m == 0x00 {
			chosen = 0x00
			break
		}
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}

	if chosen == 0x02 {
		if !s.authenticateRFC1929(conn) {
			return
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	targetHost, targetPort, err := readSocksAddr(conn, atyp)
	if err != nil {
		sendReply(conn, 0x08, nil, 0)
		return
	}

	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case 0x01: // CONNECT
		s.handleTCPConnect(conn, targetHost, targetPort)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(conn)
	default:
		sendReply(conn, 0x07, nil, 0) // Command not supported
	}
}

func (s *Server) authenticateRFC1929(conn net.Conn) bool {
	verUlen := make([]byte, 2)
	if _, err := io.ReadFull(conn, verUlen); err != nil || verUlen[0] != 0x01 {
		return false
	}
	ubuf := make([]byte, int(verUlen[1]))
	if _, err := io.ReadFull(conn, ubuf); err != nil {
		return false
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(conn, plen); err != nil {
		return false
	}
	pbuf := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(conn, pbuf); err != nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare(ubuf, []byte(s.username)) == 1
	pOK := subtle.ConstantTimeCompare(pbuf, []byte(s.password)) == 1
	if uOK && pOK {
		_, _ = conn.Write([]byte{0x01, 0x00})
		return true
	}
	_, _ = conn.Write([]byte{0x01, 0x01})
	return false
}

func (s *Server) isBlockedTarget(host string) bool {
	if s.allowLoopbackTarget {
		return false
	}
	ip := net.ParseIP(host)
	if ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	lower := strings.ToLower(host)
	return lower == "localhost" || strings.HasSuffix(lower, ".localhost")
}

func (s *Server) handleTCPConnect(conn net.Conn, host string, port int) {
	if s.isBlockedTarget(host) {
		sendReply(conn, 0x02, nil, 0) // Connection not allowed by ruleset
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 15 * time.Second,
	}
	upstream, err := dialer.Dial("tcp", target)
	if err != nil {
		sendReply(conn, 0x05, nil, 0)
		return
	}
	defer upstream.Close()
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if !s.quiet {
		log.Printf("[TCP] %s -> %s", conn.RemoteAddr(), target)
	}

	localTCP, _ := upstream.LocalAddr().(*net.TCPAddr)
	var bndIP net.IP
	var bndPort int
	if localTCP != nil {
		bndIP = localTCP.IP
		bndPort = localTCP.Port
	}
	if err := sendReply(conn, 0x00, bndIP, bndPort); err != nil {
		return
	}

	s.tcpActive.Add(1)
	s.tcpTotal.Add(1)
	defer s.tcpActive.Add(-1)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&countingWriter{w: upstream, counter: &s.bytesTX}, conn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&countingWriter{w: conn, counter: &s.bytesRX}, upstream)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) bindUDPRelayPort(bindIP net.IP) (*net.UDPConn, error) {
	ipStr := "0.0.0.0"
	if bindIP != nil && bindIP.To4() == nil {
		ipStr = "::"
	} else if bindIP != nil && bindIP.IsLoopback() {
		ipStr = "127.0.0.1"
	}
	for port := s.udpPortMin; port <= s.udpPortMax; port++ {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ipStr, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		uconn, err := net.ListenUDP("udp", addr)
		if err == nil {
			return uconn, nil
		}
	}
	// Fallback to kernel-assigned ephemeral port if range is exhausted
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ipStr, "0"))
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", addr)
}

func (s *Server) handleUDPAssociate(ctrlConn net.Conn) {
	localTCP, _ := ctrlConn.LocalAddr().(*net.TCPAddr)
	remoteTCP, _ := ctrlConn.RemoteAddr().(*net.TCPAddr)
	if localTCP == nil || remoteTCP == nil {
		sendReply(ctrlConn, 0x01, nil, 0)
		return
	}

	relayConn, err := s.bindUDPRelayPort(localTCP.IP)
	if err != nil {
		sendReply(ctrlConn, 0x01, nil, 0)
		return
	}
	defer relayConn.Close()

	// Outbound WAN UDP socket for communicating with remote UDP targets
	wanConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		sendReply(ctrlConn, 0x01, nil, 0)
		return
	}
	defer wanConn.Close()

	relayAddr := relayConn.LocalAddr().(*net.UDPAddr)
	// Report the exact local interface IP that accepted the TCP control socket
	advIP := localTCP.IP
	if advIP == nil || advIP.IsUnspecified() {
		advIP = net.ParseIP("127.0.0.1")
	}
	if err := sendReply(ctrlConn, 0x00, advIP, relayAddr.Port); err != nil {
		return
	}

	if !s.quiet {
		log.Printf("[UDP] %s associated on %s:%d", remoteTCP.IP, advIP, relayAddr.Port)
	}

	s.udpActive.Add(1)
	s.udpTotal.Add(1)
	defer s.udpActive.Add(-1)

	var clientUDPAddr atomic.Value // stores *net.UDPAddr
	done := make(chan struct{})
	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			close(done)
			_ = relayConn.Close()
			_ = wanConn.Close()
			_ = ctrlConn.Close()
		})
	}

	// Client -> WAN pump
	lastActivity := atomic.Int64{}
	lastActivity.Store(time.Now().Unix())

	// Idle reaper: close UDP association if idle for >90s so half-open control sockets never leak FDs
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if time.Now().Unix()-lastActivity.Load() > 90 {
					shutdown()
					return
				}
			}
		}
	}()

	go func() {
		defer shutdown()
		buf := make([]byte, 65535)
		for {
			n, srcAddr, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Enforce same-IP source binding to prevent LAN UDP relay hijacking
			if !srcAddr.IP.Equal(remoteTCP.IP) && !remoteTCP.IP.IsLoopback() {
				continue
			}
			lastActivity.Store(time.Now().Unix())
			clientUDPAddr.Store(srcAddr)

			dstAddr, payload, err := parseUDPDatagram(buf[:n])
			if err != nil || len(payload) == 0 {
				continue
			}
			if !s.allowLoopbackTarget && (dstAddr.IP.IsLoopback() || dstAddr.IP.IsUnspecified()) {
				continue
			}
			if wn, err := wanConn.WriteToUDP(payload, dstAddr); err == nil {
				s.udpPackets.Add(1)
				s.bytesTX.Add(uint64(wn))
			}
		}
	}()

	// WAN -> Client pump
	go func() {
		defer shutdown()
		buf := make([]byte, 65535)
		for {
			n, srcAddr, err := wanConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cRaw := clientUDPAddr.Load()
			if cRaw == nil {
				continue
			}
			cAddr := cRaw.(*net.UDPAddr)
			lastActivity.Store(time.Now().Unix())
			wrapped := buildUDPDatagram(srcAddr, buf[:n])
			if _, err := relayConn.WriteToUDP(wrapped, cAddr); err == nil {
				s.udpPackets.Add(1)
				s.bytesRX.Add(uint64(n))
			}
		}
	}()

	// Keep association alive strictly until TCP control connection closes (RFC 1928)
	_, _ = io.Copy(io.Discard, ctrlConn)
	shutdown()
	<-done
}

func readSocksAddr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		dlen := make([]byte, 1)
		if _, err := io.ReadFull(r, dlen); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	default:
		return "", 0, errors.New("unsupported ATYP")
	}
	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(r, pbuf); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pbuf)), nil
}

func sendReply(w io.Writer, rep byte, ip net.IP, port int) error {
	ip4 := ip.To4()
	if ip == nil || ip4 != nil {
		if ip4 == nil {
			ip4 = net.IPv4zero.To4()
		}
		buf := make([]byte, 10)
		buf[0] = 0x05
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = 0x01
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(port))
		_, err := w.Write(buf)
		return err
	}
	ip16 := ip.To16()
	buf := make([]byte, 22)
	buf[0] = 0x05
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = 0x04
	copy(buf[4:20], ip16)
	binary.BigEndian.PutUint16(buf[20:22], uint16(port))
	_, err := w.Write(buf)
	return err
}

func parseUDPDatagram(pkt []byte) (*net.UDPAddr, []byte, error) {
	if len(pkt) < 10 {
		return nil, nil, errors.New("short socks5 udp packet")
	}
	// RSV must be 0x0000; FRAG != 0 is unsupported (RFC 1928 drops standalone fragments)
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return nil, nil, errors.New("fragmented or malformed socks5 udp header")
	}
	atyp := pkt[3]
	offset := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < offset+4+2 {
			return nil, nil, errors.New("short ipv4 udp header")
		}
		host = net.IP(pkt[offset : offset+4]).String()
		offset += 4
	case 0x03:
		dlen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dlen+2 {
			return nil, nil, errors.New("short domain udp header")
		}
		host = string(pkt[offset : offset+dlen])
		offset += dlen
	case 0x04:
		if len(pkt) < offset+16+2 {
			return nil, nil, errors.New("short ipv6 udp header")
		}
		host = net.IP(pkt[offset : offset+16]).String()
		offset += 16
	default:
		return nil, nil, errors.New("unknown udp atyp")
	}
	port := int(binary.BigEndian.Uint16(pkt[offset : offset+2]))
	offset += 2
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, err
	}
	return addr, pkt[offset:], nil
}

func buildUDPDatagram(src *net.UDPAddr, payload []byte) []byte {
	if ip4 := src.IP.To4(); ip4 != nil {
		out := make([]byte, 10+len(payload))
		out[3] = 0x01
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], uint16(src.Port))
		copy(out[10:], payload)
		return out
	}
	ip16 := src.IP.To16()
	if ip16 == nil {
		ip16 = net.IPv6zero
	}
	out := make([]byte, 22+len(payload))
	out[3] = 0x04
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], uint16(src.Port))
	copy(out[22:], payload)
	return out
}

func (s *Server) String() string {
	return fmt.Sprintf("s25-socks5d(%s)", s.listenAddr)
}
