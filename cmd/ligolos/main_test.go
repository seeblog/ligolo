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
