package relaykit

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// Explicit 1-byte stream type tags written by the stream opener immediately
// after yamux Session.Open(). Using a 1-byte header avoids peeking into
// application payloads (which broke short client-first handshakes like SOCKS5
// and stalled server-speaks-first protocols like SSH/SMTP).
const (
	streamTypeBusiness byte = 0x01
	streamTypeNoise    byte = 0x02
)

// Activity tracks tunnel liveness and business traffic independently:
//   - lastRecv: last time any bytes were received from the peer (watchdog signal).
//     Local PumpNoise writes NEVER refresh lastRecv so a dead/blackholed link
//     cannot self-renew the watchdog.
//   - lastSend: last time any bytes were written to the peer (lets PumpNoise
//     keep the peer's watchdog alive during one-way inbound transfers).
//   - lastBiz:  last time business traffic moved in either direction (suppresses
//     noise frames while real traffic is flowing).
// monotonicEpoch anchors Activity timestamps to Go's monotonic clock so NTP
// wall-clock adjustments cannot spuriously trip or stall the watchdog.
var monotonicEpoch = time.Now()

func nowMono() int64 { return int64(time.Since(monotonicEpoch)) }

type Activity struct {
	lastRecv int64 // monotonic nanos since monotonicEpoch
	lastSend int64 // monotonic nanos since monotonicEpoch
	lastBiz  int64 // monotonic nanos since monotonicEpoch
}

func NewActivity() *Activity {
	now := nowMono()
	return &Activity{
		lastRecv: now,
		lastSend: now,
		lastBiz:  now,
	}
}

func (a *Activity) TouchRecv() { atomic.StoreInt64(&a.lastRecv, nowMono()) }
func (a *Activity) TouchSend() { atomic.StoreInt64(&a.lastSend, nowMono()) }
func (a *Activity) TouchBiz()  { atomic.StoreInt64(&a.lastBiz, nowMono()) }

func (a *Activity) RecvIdle() time.Duration {
	return time.Duration(nowMono() - atomic.LoadInt64(&a.lastRecv))
}

func (a *Activity) SendIdle() time.Duration {
	return time.Duration(nowMono() - atomic.LoadInt64(&a.lastSend))
}

func (a *Activity) BizIdle() time.Duration {
	return time.Duration(nowMono() - atomic.LoadInt64(&a.lastBiz))
}

// WrapActivityConn wraps a yamux business stream so both Read and Write keep
// Activity timestamps accurate (used by SOCKS5, fixed-target forwarding, and
// server-side relays).
func WrapActivityConn(c net.Conn, act *Activity) net.Conn {
	if act == nil {
		return c
	}
	return &activityConn{Conn: c, act: act}
}

type activityConn struct {
	net.Conn
	act *Activity
}

func (a *activityConn) Read(p []byte) (int, error) {
	n, err := a.Conn.Read(p)
	if n > 0 {
		a.act.TouchRecv()
		a.act.TouchBiz()
	}
	return n, err
}

func (a *activityConn) Write(p []byte) (int, error) {
	n, err := a.Conn.Write(p)
	if n > 0 {
		a.act.TouchSend()
		a.act.TouchBiz()
	}
	return n, err
}

func openTaggedStream(session *yamux.Session, tag byte) (net.Conn, error) {
	stream, err := session.Open()
	if err != nil {
		return nil, err
	}
	_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Write([]byte{tag}); err != nil {
		stream.Close()
		return nil, err
	}
	_ = stream.SetWriteDeadline(time.Time{})
	return stream, nil
}

// OpenBusinessStream opens a business yamux stream and writes the 1-byte
// business stream tag so the peer classifies it immediately without waiting
// for application payload bytes.
func OpenBusinessStream(session *yamux.Session) (net.Conn, error) {
	return openTaggedStream(session, streamTypeBusiness)
}

// OpenNoiseStream opens the noise/heartbeat stream on the given session,
// writes the 1-byte noise stream tag and returns it.
func OpenNoiseStream(session *yamux.Session) (net.Conn, error) {
	return openTaggedStream(session, streamTypeNoise)
}

// ServeNoiseStreams accepts incoming streams until the session closes.
// Noise streams are drained in the background; business streams are delivered
// on the returned channel. The channel is closed only after all in-flight
// classifiers finish, preventing send-on-closed-channel panics.
func ServeNoiseStreams(session *yamux.Session, act *Activity) (<-chan net.Conn, error) {
	business, _, err := ServeNoiseStreamsWithReady(session, act)
	return business, err
}

// ServeNoiseStreamsWithReady behaves like ServeNoiseStreams and additionally
// returns a channel that is closed once the first valid peer noise stream tag
// is observed. The server uses this to avoid activating a session (or evicting
// an existing one) on arbitrary non-yamux TLS probes.
func ServeNoiseStreamsWithReady(session *yamux.Session, act *Activity) (<-chan net.Conn, <-chan struct{}, error) {
	business := make(chan net.Conn, 16)
	noiseReady := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(noiseReady) }) }

	done := session.CloseChan()
	go func() {
		var wg sync.WaitGroup
		defer func() {
			wg.Wait()
			close(business)
		}()
		for {
			stream, err := session.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(s net.Conn) {
				defer wg.Done()
				classifyStream(s, business, act, done, markReady)
			}(stream)
		}
	}()
	return business, noiseReady, nil
}

func classifyStream(stream net.Conn, business chan<- net.Conn, act *Activity, done <-chan struct{}, onNoise func()) {
	var tag [1]byte
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(stream, tag[:]); err != nil {
		stream.Close()
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	act.TouchRecv()

	switch tag[0] {
	case streamTypeNoise:
		if onNoise != nil {
			onNoise()
		}
		// Noise stream: drain forever in its own goroutine, updating receive
		// liveness on every incoming chunk.
		go func() {
			defer stream.Close()
			buf := make([]byte, 4096)
			for {
				n, err := stream.Read(buf)
				if n > 0 {
					act.TouchRecv()
				}
				if err != nil {
					return
				}
			}
		}()
	case streamTypeBusiness:
		select {
		case business <- stream:
		case <-done:
			stream.Close()
		}
	default:
		stream.Close()
	}
}

// PumpNoise writes random-length noise frames on the noise stream at
// randomized intervals while the channel has no recent business traffic (or
// when this side has not sent anything for half of WatchdogTimeout, ensuring
// the peer's receive watchdog stays alive during one-way transfers).
// It exits immediately when done is closed or a write fails.
func PumpNoise(stream net.Conn, act *Activity, done <-chan struct{}) {
	defer stream.Close()
	for {
		delay := RandDuration(NoiseMinInterval, NoiseMaxInterval)
		timer := time.NewTimer(delay)
		select {
		case <-done:
			timer.Stop()
			return
		case <-timer.C:
		}

		// Suppress noise while business traffic is active, unless we have not
		// sent anything to the peer for half the watchdog window.
		if act.BizIdle() < NoiseMinIdle && act.SendIdle() < WatchdogTimeout/2 {
			continue
		}

		_ = stream.SetWriteDeadline(time.Now().Add(WriteTimeout))
		payload := RandBytes(MinNoisePayload + RandIntn(MaxNoisePayload-MinNoisePayload))
		frame := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(frame, uint32(len(payload)))
		copy(frame[4:], payload)
		if _, err := stream.Write(frame); err != nil {
			return
		}
		// Only record send time; never refresh lastRecv so a dead peer cannot
		// be masked by buffered local writes.
		act.TouchSend()
	}
}

// NewPrefixConn replays an already-read byte prefix before reading the
// underlying connection (e.g. bytes buffered by bufio.Reader during an HTTP
// CONNECT proxy handshake).
func NewPrefixConn(c net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return c
	}
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &prefixConn{Conn: c, prefix: cp}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// YamuxConfig returns the shared yamux configuration: keepalive disabled
// (heartbeat is handled by the application-layer noise pump), generous
// write timeout, default windowing.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.ConnectionWriteTimeout = WriteTimeout
	return cfg
}

// RunWatchdog closes the session if no data has been received from the peer
// for WatchdogTimeout, and exits immediately when done is closed.
func RunWatchdog(session io.Closer, act *Activity, done <-chan struct{}) {
	ticker := time.NewTicker(WatchdogCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if act.RecvIdle() > WatchdogTimeout {
				session.Close()
				return
			}
		}
	}
}
