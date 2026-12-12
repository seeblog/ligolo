package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armon/go-socks5"
	"github.com/hashicorp/yamux"
	relay "github.com/vertexnet/relaykit"
)

func TestLoadCertificateRequiresBothCertAndKey(t *testing.T) {
	svc := NewRelayService("127.0.0.1:0", "127.0.0.1:0", "only-cert.pem", "", "")
	if _, err := svc.loadCertificate(); err == nil {
		t.Fatal("expected error when only -cert is set without -key")
	}

	svc2 := NewRelayService("127.0.0.1:0", "127.0.0.1:0", "", "only-key.pem", "")
	if _, err := svc2.loadCertificate(); err == nil {
		t.Fatal("expected error when only -key is set without -cert")
	}
}

// startTestClient connects a real TLS+yamux+SOCKS5 client to relayAddr and
// returns the yamux session and a stop function.
func startTestClient(t *testing.T, relayAddr string) (*yamux.Session, *relay.Activity) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("client dial relay: %v", err)
	}
	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		raw.Close()
		t.Fatalf("client TLS handshake: %v", err)
	}
	shaped := relay.NewRecordShaper(tlsConn)

	act := relay.NewActivity()
	sess, err := yamux.Client(shaped, relay.YamuxConfig())
	if err != nil {
		shaped.Close()
		t.Fatalf("yamux.Client: %v", err)
	}

	noiseStream, err := relay.OpenNoiseStream(sess)
	if err != nil {
		sess.Close()
		t.Fatalf("OpenNoiseStream: %v", err)
	}
	go relay.PumpNoise(noiseStream, act, sess.CloseChan())
	go relay.RunWatchdog(sess, act, sess.CloseChan())

	bizCh, err := relay.ServeNoiseStreams(sess, act)
	if err != nil {
		sess.Close()
		t.Fatalf("ServeNoiseStreams: %v", err)
	}

	socksSrv, err := socks5.New(&socks5.Config{})
	if err != nil {
		sess.Close()
		t.Fatalf("socks5.New: %v", err)
	}

	go func() {
		for s := range bizCh {
			go socksSrv.ServeConn(relay.WrapActivityConn(s, act))
		}
	}()

	return sess, act
}

// socks5Echo performs a real SOCKS5 3-byte greeting + CONNECT + echo check.
func socks5Echo(t *testing.T, proxyAddr string, targetAddr *net.TCPAddr, payload []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local socks5: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	// Step 1: 3-byte SOCKS5 greeting (no auth).
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write socks5 greeting: %v", err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(c, greetResp[:]); err != nil {
		t.Fatalf("read socks5 greeting resp: %v", err)
	}
	if greetResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected greeting resp: %x", greetResp)
	}

	// Step 2: CONNECT to IPv4 targetAddr.
	req := make([]byte, 0, 10)
	req = append(req, 0x05, 0x01, 0x00, 0x01)
	req = append(req, targetAddr.IP.To4()...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetAddr.Port))
	req = append(req, portBuf[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write socks5 connect: %v", err)
	}

	var connResp [10]byte
	if _, err := io.ReadFull(c, connResp[:]); err != nil {
		t.Fatalf("read socks5 connect resp: %v", err)
	}
	if connResp[1] != 0x00 {
		t.Fatalf("socks5 connect failed, reply=%d", connResp[1])
	}

	// Step 3: Exchange application payload through the tunnel.
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
}

func TestEndToEndSOCKS5StalledClientIsolationAndReconnect(t *testing.T) {
	// Target echo server behind the tunnel.
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().(*net.TCPAddr)

	// Start server relay listener & local listener on ephemeral ports.
	svc := NewRelayService("", "", "", "", "test-relay.local")
	cert, err := svc.loadCertificate()
	if err != nil {
		t.Fatalf("loadCertificate: %v", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	relayLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	go func() {
		for {
			rc, err := relayLn.Accept()
			if err != nil {
				return
			}
			go svc.handleIncomingRelay(rc, tlsCfg)
		}
	}()

	localLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local listen: %v", err)
	}
	defer localLn.Close()
	go func() {
		for {
			lc, err := localLn.Accept()
			if err != nil {
				return
			}
			go svc.handleLocalConnection(lc)
		}
	}()

	// 1. Stalled TCP peer connects to relay port and sends nothing.
	//    Must NOT block subsequent legitimate clients from connecting.
	stalled, err := net.DialTimeout("tcp", relayLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial stalled: %v", err)
	}
	defer stalled.Close()

	// 2. Legitimate client #1 connects and becomes active immediately.
	start := time.Now()
	sess1, act1 := startTestClient(t, relayLn.Addr().String())
	defer sess1.Close()

	deadline := time.Now().Add(2 * time.Second)
	for svc.getActiveSession() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if svc.getActiveSession() == nil {
		t.Fatal("server accept loop was blocked by stalled TCP peer")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("client #1 took too long despite async handshake: %v", elapsed)
	}

	// 3. Concurrent SOCKS5 requests (validates pointer receiver fix, zero nil-panic,
	//    zero 10s SOCKS5 stall, activity tracking under -race).
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := bytes.Repeat([]byte{byte('A' + id)}, 2048)
			socks5Echo(t, localLn.Addr().String(), targetAddr, msg)
		}(i)
	}
	wg.Wait()

	// Verify client SOCKS5 traffic updated BizIdle (< 1s).
	if idle := act1.BizIdle(); idle > time.Second {
		t.Fatalf("client SOCKS5 traffic did not refresh BizIdle: %v", idle)
	}

	// 4. Unexpected client-initiated business stream must be closed by server.
	unexpected, err := relay.OpenBusinessStream(sess1)
	if err != nil {
		t.Fatalf("OpenBusinessStream from client: %v", err)
	}
	_ = unexpected.SetReadDeadline(time.Now().Add(1 * time.Second))
	var one [1]byte
	if _, err := unexpected.Read(one[:]); err == nil {
		t.Fatal("expected server to close unexpected client-initiated business stream")
	}
	unexpected.Close()

	// 5. Client #2 reconnects: server must immediately supersede & close sess1
	//    and route new SOCKS5 traffic over sess2 without waiting for watchdog.
	sess2, _ := startTestClient(t, relayLn.Addr().String())
	defer sess2.Close()

	select {
	case <-sess1.CloseChan():
	case <-time.After(2 * time.Second):
		t.Fatal("superseded session #1 was not closed when client #2 connected")
	}

	socks5Echo(t, localLn.Addr().String(), targetAddr, []byte("after-reconnect-ok"))
}

func TestStartFailsFastOnInvalidCertOrPort(t *testing.T) {
	// 1. Missing -key must return an error immediately instead of hanging.
	svc := NewRelayService("127.0.0.1:0", "127.0.0.1:0", "only-cert.pem", "", "")
	done := make(chan error, 1)
	go func() { done <- svc.Start() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected Start() error when -key is missing")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() blocked instead of failing fast on invalid cert flags")
	}

	// 2. Occupied relay port must fail fast and not leave local port open.
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer occupied.Close()

	svc2 := NewRelayService("127.0.0.1:0", occupied.Addr().String(), "", "", "test.local")
	done2 := make(chan error, 1)
	go func() { done2 <- svc2.Start() }()
	select {
	case err := <-done2:
		if err == nil {
			t.Fatal("expected Start() error on occupied relay port")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() blocked instead of failing fast on occupied relay port")
	}
}

func TestHTTPSProbeDoesNotEvictActiveSessionAndServerStaysSilentFirst(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().(*net.TCPAddr)

	svc := NewRelayService("", "", "", "", "probe-test.local")
	cert, err := svc.loadCertificate()
	if err != nil {
		t.Fatalf("loadCertificate: %v", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	relayLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	go svc.serveRelay(relayLn, tlsCfg)

	localLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local listen: %v", err)
	}
	defer localLn.Close()
	go svc.serveLocal(localLn)

	// 1. Establish legitimate client session #1.
	sess1, _ := startTestClient(t, relayLn.Addr().String())
	defer sess1.Close()

	deadline := time.Now().Add(2 * time.Second)
	for svc.getActiveSession() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if svc.getActiveSession() == nil {
		t.Fatal("legitimate client did not become active")
	}

	// 2. Probe A: HTTPS GET scanner (like curl -k) completes TLS handshake and sends HTTP.
	probeRaw, err := net.DialTimeout("tcp", relayLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial probe A: %v", err)
	}
	probeTLS := tls.Client(probeRaw, &tls.Config{InsecureSkipVerify: true})
	if err := probeTLS.Handshake(); err != nil {
		probeRaw.Close()
		t.Fatalf("probe A handshake: %v", err)
	}
	// Verify server stays silent before client sends any yamux frame (no fixed downlink-first frame).
	_ = probeTLS.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var early [1]byte
	if n, err := probeTLS.Read(early[:]); n > 0 || err == nil {
		probeTLS.Close()
		t.Fatalf("server sent %d unsolicited bytes immediately after TLS handshake", n)
	}
	// Now send HTTP request like an HTTPS scanner.
	_ = probeTLS.SetDeadline(time.Now().Add(1 * time.Second))
	_, _ = io.WriteString(probeTLS, "GET / HTTP/1.1\r\nHost: probe-test.local\r\n\r\n")
	// Server's yamux must reject HTTP and close the probe connection.
	_, err = probeTLS.Read(early[:])
	probeTLS.Close()
	if err == nil {
		t.Fatal("expected server to reject HTTP probe")
	}

	// 3. Probe B: Silent TLS connection that completes handshake and sends nothing.
	silentRaw, err := net.DialTimeout("tcp", relayLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial probe B: %v", err)
	}
	silentTLS := tls.Client(silentRaw, &tls.Config{InsecureSkipVerify: true})
	if err := silentTLS.Handshake(); err != nil {
		silentRaw.Close()
		t.Fatalf("probe B handshake: %v", err)
	}
	defer silentTLS.Close()

	time.Sleep(100 * time.Millisecond)

	// 4. Legitimate session #1 MUST still be alive and serving SOCKS5 traffic!
	if sess1.IsClosed() {
		t.Fatal("active legitimate session was evicted by HTTPS/silent TLS probe")
	}
	socks5Echo(t, localLn.Addr().String(), targetAddr, []byte("still-alive-after-probes"))
}

func TestSetActiveSessionIgnoresAlreadyClosedSession(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	liveSess, err := yamux.Server(c1, relay.YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Server live: %v", err)
	}
	defer liveSess.Close()

	c3, c4 := net.Pipe()
	deadSess, err := yamux.Server(c3, relay.YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Server dead: %v", err)
	}
	deadSess.Close()
	c3.Close()
	c4.Close()

	svc := NewRelayService("", "", "", "", "")
	svc.setActiveSession(liveSess, relay.NewActivity())
	svc.setActiveSession(deadSess, relay.NewActivity())

	cur := svc.getActiveSession()
	if cur == nil || cur.session != liveSess {
		t.Fatal("already-closed session unexpectedly replaced live active session")
	}
	if liveSess.IsClosed() {
		t.Fatal("live session was unexpectedly closed")
	}
}
