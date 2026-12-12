package relaykit

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	utls "github.com/refraction-networking/utls"
)

func TestRandDurationNoOverflow(t *testing.T) {
	// Delta > math.MaxInt32 (~2.14s) previously overflowed on 32-bit int casts.
	minD := 60 * time.Second
	maxD := 180 * time.Second
	seenDifferent := false
	for i := 0; i < 64; i++ {
		d := RandDuration(minD, maxD)
		if d < minD || d >= maxD {
			t.Fatalf("RandDuration(%v, %v) = %v out of bounds", minD, maxD, d)
		}
		if d != minD {
			seenDifferent = true
		}
	}
	if !seenDifferent {
		t.Fatal("RandDuration always returned min")
	}

	// Verify > 32-bit nanosecond delta via RandInt64n directly.
	bigN := int64(math.MaxInt32) * 10
	got := RandInt64n(bigN)
	if got < 0 || got >= bigN {
		t.Fatalf("RandInt64n(%d) = %d out of range", bigN, got)
	}
}

func TestStreamTagZeroLatencyShortAndServerFirst(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvSess, err := yamux.Server(c1, YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Server: %v", err)
	}
	defer srvSess.Close()

	cliSess, err := yamux.Client(c2, YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	defer cliSess.Close()

	act := NewActivity()
	bizCh, err := ServeNoiseStreams(cliSess, act)
	if err != nil {
		t.Fatalf("ServeNoiseStreams: %v", err)
	}

	// Case 1: 3-byte SOCKS5 client greeting (0x05, 0x01, 0x00) must arrive immediately intact.
	start := time.Now()
	s1, err := OpenBusinessStream(srvSess)
	if err != nil {
		t.Fatalf("OpenBusinessStream: %v", err)
	}
	defer s1.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := s1.Write(greeting); err != nil {
		t.Fatalf("write greeting: %v", err)
	}

	var peer1 net.Conn
	select {
	case peer1 = <-bizCh:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for business stream (SOCKS5 greeting)")
	}
	defer peer1.Close()

	buf := make([]byte, 3)
	if _, err := io.ReadFull(peer1, buf); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if !bytes.Equal(buf, greeting) {
		t.Fatalf("greeting corrupted: got %x, want %x", buf, greeting)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("short handshake took too long: %v", elapsed)
	}

	// Case 2: Server-speaks-first protocol (e.g. SSH banner) with zero bytes from opener.
	start = time.Now()
	s2, err := OpenBusinessStream(srvSess)
	if err != nil {
		t.Fatalf("OpenBusinessStream 2: %v", err)
	}
	defer s2.Close()

	var peer2 net.Conn
	select {
	case peer2 = <-bizCh:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for server-speaks-first business stream")
	}
	defer peer2.Close()

	banner := []byte("SSH-2.0-TestServer\r\n")
	if _, err := peer2.Write(banner); err != nil {
		t.Fatalf("write banner: %v", err)
	}
	gotBanner := make([]byte, len(banner))
	if _, err := io.ReadFull(s2, gotBanner); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if !bytes.Equal(gotBanner, banner) {
		t.Fatalf("banner mismatch: got %q, want %q", gotBanner, banner)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("server-speaks-first took too long: %v", elapsed)
	}
}

func TestServeNoiseStreamsCloseNoPanic(t *testing.T) {
	// Rapidly open streams while closing the session concurrently to ensure
	// classifyStream never sends on a closed business channel.
	for iter := 0; iter < 20; iter++ {
		c1, c2 := net.Pipe()
		srvSess, err := yamux.Server(c1, YamuxConfig())
		if err != nil {
			t.Fatalf("yamux.Server: %v", err)
		}
		cliSess, err := yamux.Client(c2, YamuxConfig())
		if err != nil {
			t.Fatalf("yamux.Client: %v", err)
		}

		act := NewActivity()
		bizCh, err := ServeNoiseStreams(cliSess, act)
		if err != nil {
			t.Fatalf("ServeNoiseStreams: %v", err)
		}

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if s, err := OpenBusinessStream(srvSess); err == nil {
					_, _ = s.Write([]byte("ping"))
					s.Close()
				}
			}()
		}

		time.Sleep(2 * time.Millisecond)
		cliSess.Close()
		srvSess.Close()
		c1.Close()
		c2.Close()

		for s := range bizCh {
			s.Close()
		}
		wg.Wait()
	}
}

// blackholeConn simulates a silent dead peer: Write always succeeds locally
// (buffering into kernel/yamux windows) while Read blocks forever until Close.
type blackholeConn struct {
	closed  chan struct{}
	once    sync.Once
	writes  atomic.Int32
	deadline time.Time
}

func newBlackholeConn() *blackholeConn {
	return &blackholeConn{closed: make(chan struct{})}
}

func (b *blackholeConn) Read(p []byte) (int, error) {
	<-b.closed
	return 0, io.EOF
}

func (b *blackholeConn) Write(p []byte) (int, error) {
	select {
	case <-b.closed:
		return 0, net.ErrClosed
	default:
		b.writes.Add(1)
		return len(p), nil
	}
}

func (b *blackholeConn) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func (b *blackholeConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (b *blackholeConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (b *blackholeConn) SetDeadline(t time.Time) error      { return nil }
func (b *blackholeConn) SetReadDeadline(t time.Time) error  { return nil }
func (b *blackholeConn) SetWriteDeadline(t time.Time) error { return nil }

func TestWatchdogBlackholeNotMaskedByPumpNoise(t *testing.T) {
	origMinIdle := NoiseMinIdle
	origMinInt := NoiseMinInterval
	origMaxInt := NoiseMaxInterval
	origWD := WatchdogTimeout
	origWDCheck := WatchdogCheckInterval
	t.Cleanup(func() {
		NoiseMinIdle = origMinIdle
		NoiseMinInterval = origMinInt
		NoiseMaxInterval = origMaxInt
		WatchdogTimeout = origWD
		WatchdogCheckInterval = origWDCheck
	})

	NoiseMinIdle = 20 * time.Millisecond
	NoiseMinInterval = 15 * time.Millisecond
	NoiseMaxInterval = 25 * time.Millisecond
	WatchdogTimeout = 120 * time.Millisecond
	WatchdogCheckInterval = 15 * time.Millisecond

	bh := newBlackholeConn()
	act := NewActivity()

	pumpDone := make(chan struct{})
	wdDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		PumpNoise(bh, act, bh.closed)
	}()
	go func() {
		defer close(wdDone)
		RunWatchdog(bh, act, bh.closed)
	}()

	// Watchdog must close bh even though PumpNoise keeps succeeding writes.
	select {
	case <-bh.closed:
	case <-time.After(1 * time.Second):
		bh.Close()
		t.Fatalf("watchdog did not fire on blackholed peer (writes=%d, recvIdle=%v)", bh.writes.Load(), act.RecvIdle())
	}

	if bh.writes.Load() == 0 {
		t.Fatal("expected PumpNoise to have sent at least one frame before watchdog fired")
	}

	// Both goroutines must exit promptly once done channel closes.
	select {
	case <-pumpDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("PumpNoise goroutine leaked after session close")
	}
	select {
	case <-wdDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("RunWatchdog goroutine leaked after session close")
	}
}

func TestPumpNoiseSuppressedByBusinessTrafficAndOneWayKeepalive(t *testing.T) {
	origMinIdle := NoiseMinIdle
	origMinInt := NoiseMinInterval
	origMaxInt := NoiseMaxInterval
	origWD := WatchdogTimeout
	t.Cleanup(func() {
		NoiseMinIdle = origMinIdle
		NoiseMinInterval = origMinInt
		NoiseMaxInterval = origMaxInt
		WatchdogTimeout = origWD
	})

	NoiseMinIdle = 80 * time.Millisecond
	NoiseMinInterval = 15 * time.Millisecond
	NoiseMaxInterval = 20 * time.Millisecond
	WatchdogTimeout = 200 * time.Millisecond

	// Part 1: Active bidirectional business traffic suppresses PumpNoise.
	bh := newBlackholeConn()
	act := NewActivity()
	stopBiz := make(chan struct{})
	go func() {
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopBiz:
				return
			case <-tk.C:
				act.TouchBiz()
				act.TouchSend()
				act.TouchRecv()
			}
		}
	}()
	go PumpNoise(bh, act, bh.closed)

	time.Sleep(120 * time.Millisecond)
	close(stopBiz)
	if w := bh.writes.Load(); w != 0 {
		bh.Close()
		t.Fatalf("expected 0 noise writes during active business traffic, got %d", w)
	}
	bh.Close()

	// Part 2: Pure one-way inbound traffic (TouchBiz + TouchRecv only, no TouchSend)
	// must emit a keepalive noise frame once SendIdle >= WatchdogTimeout/2 (100ms).
	bh2 := newBlackholeConn()
	act2 := NewActivity()
	stopInbound := make(chan struct{})
	go func() {
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopInbound:
				return
			case <-tk.C:
				act2.TouchBiz()
				act2.TouchRecv()
			}
		}
	}()
	go PumpNoise(bh2, act2, bh2.closed)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && bh2.writes.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	close(stopInbound)
	bh2.Close()
	if bh2.writes.Load() == 0 {
		t.Fatal("expected PumpNoise to send keepalive frame during one-way inbound traffic")
	}
}

func TestNewUClientEnforcesHTTP11ALPN(t *testing.T) {
	cert, _, err := GenerateCertificate("test.example.com")
	if err != nil {
		t.Fatalf("GenerateCertificate: %v", err)
	}

	profiles := []string{"chrome", "firefox", "safari"}
	for _, name := range profiles {
		t.Run(name, func(t *testing.T) {
			var capturedProtos []string
			var mu sync.Mutex

			srvCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"http/1.1"},
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					mu.Lock()
					capturedProtos = append([]string(nil), hello.SupportedProtos...)
					mu.Unlock()
					return nil, nil
				},
			}

			ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
			if err != nil {
				t.Fatalf("tls.Listen: %v", err)
			}
			defer ln.Close()

			srvErr := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer c.Close()
				srvErr <- c.(*tls.Conn).Handshake()
			}()

			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("DialTimeout: %v", err)
			}
			defer raw.Close()

			p := GetClientProfile(name)
			ucfg := &utls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"http/1.1"},
				ServerName:         p.Decoy(),
			}
			uconn, err := NewUClient(raw, ucfg, p.HelloID)
			if err != nil {
				t.Fatalf("NewUClient(%s): %v", name, err)
			}
			if err := uconn.Handshake(); err != nil {
				t.Fatalf("uTLS Handshake(%s): %v", name, err)
			}
			uconn.Close()

			if err := <-srvErr; err != nil {
				t.Fatalf("server Handshake(%s): %v", name, err)
			}

			mu.Lock()
			got := capturedProtos
			mu.Unlock()
			want := []string{"http/1.1"}
			if !slices.Equal(got, want) {
				t.Fatalf("profile %s advertised ALPN %v, want %v", name, got, want)
			}
		})
	}
}

// shortWriteConn returns at most maxPerWrite bytes per Write call with err=nil.
type shortWriteConn struct {
	net.Conn
	buf         bytes.Buffer
	maxPerWrite int
	returnZero  bool
}

func (s *shortWriteConn) Write(p []byte) (int, error) {
	if s.returnZero {
		return 0, nil
	}
	n := len(p)
	if n > s.maxPerWrite {
		n = s.maxPerWrite
	}
	return s.buf.Write(p[:n])
}

func (s *shortWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestRecordShaperShortWriteAndChunking(t *testing.T) {
	// Verify short writes (w < n, err == nil) do not skip bytes.
	payload := bytes.Repeat([]byte("abcdefghij"), 4000) // 40KB
	sw := &shortWriteConn{maxPerWrite: 17}
	shaped := NewRecordShaper(sw)

	n, err := shaped.Write(payload)
	if err != nil {
		t.Fatalf("shaped.Write: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("wrote %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(sw.buf.Bytes(), payload) {
		t.Fatal("payload corrupted after short writes")
	}

	// Verify w == 0 && err == nil returns io.ErrShortWrite instead of looping forever.
	swZero := &shortWriteConn{returnZero: true}
	_, err = NewRecordShaper(swZero).Write([]byte("hello"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
}

func TestNewUClientNilConfigDoesNotPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Must return a normal error (missing ServerName/InsecureSkipVerify) rather than panicking.
	if _, err := NewUClient(c1, nil, utls.HelloChrome_120); err == nil {
		t.Fatal("expected error when nil tlsConfig lacks ServerName and InsecureSkipVerify")
	}
}

func TestActivityMonotonicNonNegative(t *testing.T) {
	act := NewActivity()
	time.Sleep(15 * time.Millisecond)
	if act.RecvIdle() < 10*time.Millisecond || act.SendIdle() < 10*time.Millisecond || act.BizIdle() < 10*time.Millisecond {
		t.Fatalf("expected monotonic idle >= 10ms, got recv=%v send=%v biz=%v", act.RecvIdle(), act.SendIdle(), act.BizIdle())
	}
	act.TouchRecv()
	if act.RecvIdle() >= 10*time.Millisecond {
		t.Fatalf("expected RecvIdle reset after TouchRecv, got %v", act.RecvIdle())
	}
}
