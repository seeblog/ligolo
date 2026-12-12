package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	relay "github.com/vertexnet/relaykit"
)

func TestDialTLSFingerprintAndLegacyMode(t *testing.T) {
	activeProfile = relay.GetClientProfile("chrome")

	cert, fp, err := relay.GenerateCertificate("selfsigned.local")
	if err != nil {
		t.Fatalf("GenerateCertificate: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	addr := ln.Addr().String()

	// 1. No fingerprint: legacy self-signed mode should succeed (with warning).
	c1, err := dialTLS(addr, "", "")
	if err != nil {
		t.Fatalf("dialTLS without fingerprint failed against self-signed server: %v", err)
	}
	c1.Close()

	// 2. Correct fingerprint (even with colons/uppercase): must succeed.
	colonFP := strings.ToUpper(fp[:4] + ":" + fp[4:])
	c2, err := dialTLS(addr, "", colonFP)
	if err != nil {
		t.Fatalf("dialTLS with valid fingerprint failed: %v", err)
	}
	c2.Close()

	// 3. Wrong fingerprint: must fail.
	badFP := strings.Repeat("0", 64)
	if badFP == fp {
		badFP = strings.Repeat("1", 64)
	}
	if c3, err := dialTLS(addr, "", badFP); err == nil {
		c3.Close()
		t.Fatal("dialTLS with mismatched fingerprint unexpectedly succeeded")
	}
}

func TestDialTcpByHttpProxyPreservesBufferedBytesAndClosesOnError(t *testing.T) {
	activeProfile = relay.GetClientProfile("chrome")

	// Case 1: Proxy sends 200 OK followed immediately by early payload in same TCP segment.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	earlyData := "EARLY-BYTES-12345"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		// Drain request headers
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+earlyData)
		time.Sleep(100 * time.Millisecond)
	}()

	conn, err := DialTcpByHttpProxy(ln.Addr().String(), "example.com:443", &ProxyAuth{})
	if err != nil {
		t.Fatalf("DialTcpByHttpProxy(200): %v", err)
	}
	defer conn.Close()

	buf := make([]byte, len(earlyData))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull earlyData: %v", err)
	}
	if string(buf) != earlyData {
		t.Fatalf("early data lost/corrupted: got %q, want %q", string(buf), earlyData)
	}

	// Case 2: Non-200 status returns error and closes connection (peer observes EOF).
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen 2: %v", err)
	}
	defer ln2.Close()

	peerSawClose := make(chan bool, 1)
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			peerSawClose <- false
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var b [1]byte
		_, err = c.Read(b[:])
		peerSawClose <- (err != nil)
	}()

	if c, err := DialTcpByHttpProxy(ln2.Addr().String(), "example.com:443", &ProxyAuth{}); err == nil {
		c.Close()
		t.Fatal("expected 407 error from HTTP proxy")
	}
	if !<-peerSawClose {
		t.Fatal("HTTP proxy connection was not closed on non-200 response")
	}
}
