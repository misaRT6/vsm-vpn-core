package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vsm-core/pkg/proto"
	"vsm-core/pkg/vsm"
)

func handleSocks5(conn net.Conn, client *vsm.Client) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	_ = conn.SetReadDeadline(time.Time{})

	if cmd == 0x01 {
		remote, err := client.OpenTargetStream(proto.CmdTCP, host, port)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		proto.RelayBiDi(conn, remote)
		return
	}

	if cmd == 0x03 {
		handleSocks5UDPAssociate(conn, client)
		return
	}

	_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func handleSocks5UDPAssociate(tcpCtrl net.Conn, client *vsm.Client) {
	bindIP := net.ParseIP("127.0.0.1")
	if ta, ok := tcpCtrl.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
	}
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()

	laddr := udpLn.LocalAddr().(*net.UDPAddr)
	var rep []byte
	if ip4 := laddr.IP.To4(); ip4 != nil {
		rep = make([]byte, 10)
		rep[0], rep[3] = 0x05, 0x01
		copy(rep[4:8], ip4)
		binary.BigEndian.PutUint16(rep[8:10], uint16(laddr.Port))
	} else {
		rep = make([]byte, 22)
		rep[0], rep[3] = 0x05, 0x04
		copy(rep[4:20], laddr.IP.To16())
		binary.BigEndian.PutUint16(rep[20:22], uint16(laddr.Port))
	}
	if _, err := tcpCtrl.Write(rep); err != nil {
		return
	}

	var mu sync.Mutex
	udpStreams := make(map[string]net.Conn)
	var clientAddrPtr atomic.Pointer[net.UDPAddr]

	defer func() {
		mu.Lock()
		for _, s := range udpStreams {
			_ = s.Close()
		}
		mu.Unlock()
	}()

	go func() {
		var tmp [16]byte
		for {
			if _, err := tcpCtrl.Read(tmp[:]); err != nil {
				_ = udpLn.Close()
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := udpLn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if cur := clientAddrPtr.Load(); cur == nil && srcAddr != nil {
			cp := *srcAddr
			clientAddrPtr.Store(&cp)
		} else if cur != nil && srcAddr != nil && !cur.IP.Equal(srcAddr.IP) {
			continue
		}
		if n < 10 || buf[2] != 0x00 {
			continue
		}

		atyp := buf[3]
		off := 4
		var dstHost string
		switch atyp {
		case 0x01:
			if n < off+4+2 {
				continue
			}
			dstHost = net.IP(buf[off : off+4]).String()
			off += 4
		case 0x03:
			if n < off+1 {
				continue
			}
			dl := int(buf[off])
			off++
			if n < off+dl+2 {
				continue
			}
			dstHost = string(buf[off : off+dl])
			off += dl
		case 0x04:
			if n < off+16+2 {
				continue
			}
			dstHost = net.IP(buf[off : off+16]).String()
			off += 16
		default:
			continue
		}
		dstPort := binary.BigEndian.Uint16(buf[off : off+2])
		off += 2
		payload := buf[off:n]

		key := proto.JoinHostPort(dstHost, dstPort)
		mu.Lock()
		stream := udpStreams[key]
		if stream == nil {
			if len(udpStreams) >= 256 {
				mu.Unlock()
				continue
			}
			s, err := client.OpenTargetStream(proto.CmdUDP, dstHost, dstPort)
			if err != nil {
				mu.Unlock()
				continue
			}
			udpStreams[key] = s
			stream = s
			go func(k string, st net.Conn, h string, p uint16) {
				defer func() {
					mu.Lock()
					delete(udpStreams, k)
					mu.Unlock()
					_ = st.Close()
				}()
				rbuf := make([]byte, 65535)
				var lh [2]byte
				for {
					_ = st.SetReadDeadline(time.Now().Add(90 * time.Second))
					if _, err := io.ReadFull(st, lh[:]); err != nil {
						return
					}
					rl := int(binary.BigEndian.Uint16(lh[:]))
					if rl == 0 {
						continue
					}
					if _, err := io.ReadFull(st, rbuf[:rl]); err != nil {
						return
					}
					pkt := buildSocks5UDPPacket(h, p, rbuf[:rl])
					if dst := clientAddrPtr.Load(); dst != nil {
						_, _ = udpLn.WriteToUDP(pkt, dst)
					}
				}
			}(key, stream, dstHost, dstPort)
		}
		mu.Unlock()

		var lh [2]byte
		binary.BigEndian.PutUint16(lh[:], uint16(len(payload)))
		pkt := make([]byte, 2+len(payload))
		copy(pkt[0:2], lh[:])
		copy(pkt[2:], payload)
		_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := stream.Write(pkt); err != nil {
			mu.Lock()
			if udpStreams[key] == stream {
				delete(udpStreams, key)
			}
			mu.Unlock()
			_ = stream.Close()
		}
	}
}

func buildSocks5UDPPacket(host string, port uint16, data []byte) []byte {
	ip := net.ParseIP(host)
	var hdr []byte
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = make([]byte, 4+4+2+len(data))
			hdr[3] = 0x01
			copy(hdr[4:8], ip4)
			binary.BigEndian.PutUint16(hdr[8:10], port)
			copy(hdr[10:], data)
			return hdr
		}
		ip16 := ip.To16()
		hdr = make([]byte, 4+16+2+len(data))
		hdr[3] = 0x04
		copy(hdr[4:20], ip16)
		binary.BigEndian.PutUint16(hdr[20:22], port)
		copy(hdr[22:], data)
		return hdr
	}
	hdr = make([]byte, 4+1+len(host)+2+len(data))
	hdr[3] = 0x03
	hdr[4] = byte(len(host))
	copy(hdr[5:5+len(host)], host)
	binary.BigEndian.PutUint16(hdr[5+len(host):7+len(host)], port)
	copy(hdr[7+len(host):], data)
	return hdr
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.r.Buffered() > 0 {
		return b.r.Read(p)
	}
	return b.Conn.Read(p)
}

func handleHTTPProxy(conn net.Conn, client *vsm.Client) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	br := bufio.NewReaderSize(conn, 16*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	wrappedConn := &bufferedConn{Conn: conn, r: br}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		pNum, _ := strconv.Atoi(portStr)
		if pNum <= 0 || pNum > 65535 {
			return
		}
		remote, err := client.OpenTargetStream(proto.CmdTCP, host, uint16(pNum))
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			_ = remote.Close()
			return
		}
		proto.RelayBiDi(wrappedConn, remote)
		return
	}

	targetURL := req.URL
	host := targetURL.Hostname()
	if host == "" {
		host = req.Host
	}
	host, portStr, err := net.SplitHostPort(host)
	if err != nil {
		host = targetURL.Hostname()
		if host == "" {
			host = req.Host
		}
		portStr = targetURL.Port()
		if portStr == "" {
			portStr = "80"
		}
	}
	pNum, _ := strconv.Atoi(portStr)
	if pNum <= 0 || pNum > 65535 || host == "" {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	remote, err := client.OpenTargetStream(proto.CmdTCP, host, uint16(pNum))
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}

	req.URL = &url.URL{
		Path:     targetURL.Path,
		RawPath:  targetURL.RawPath,
		RawQuery: targetURL.RawQuery,
	}
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	req.RequestURI = ""
	req.Close = true
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")

	if err := req.Write(remote); err != nil {
		_ = remote.Close()
		return
	}
	proto.RelayBiDi(wrappedConn, remote)
}

func startListener(ctx context.Context, addr string, acceptFn func(net.Conn)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go acceptFn(c)
		}
	}()
	return nil
}

func main() {
	cfgPath := flag.String("config", "client.json", "Path to client config JSON")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("[vsm-client] cannot read config %s: %v", *cfgPath, err)
	}
	var cfg vsm.ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("[vsm-client] bad config json: %v", err)
	}
	if cfg.SocksListen == "" {
		cfg.SocksListen = "127.0.0.1:10808"
	}
	if cfg.HTTPListen == "" {
		cfg.HTTPListen = "127.0.0.1:10809"
	}

	client, err := vsm.NewClient(cfg)
	if err != nil {
		log.Fatalf("[vsm-client] init error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := client.Start(ctx); err != nil {
		log.Fatalf("[vsm-client] start failed: %v", err)
	}
	defer client.Close()

	if err := startListener(ctx, cfg.SocksListen, func(c net.Conn) { handleSocks5(c, client) }); err != nil {
		log.Fatalf("[vsm-client] socks5 listen failed: %v", err)
	}
	if err := startListener(ctx, cfg.HTTPListen, func(c net.Conn) { handleHTTPProxy(c, client) }); err != nil {
		log.Fatalf("[vsm-client] http listen failed: %v", err)
	}

	log.Printf("[vsm-client] ГОТОВ -> SOCKS5: %s | HTTP Proxy: %s", cfg.SocksListen, cfg.HTTPListen)
	<-ctx.Done()
	log.Printf("[vsm-client] остановка...")
}
