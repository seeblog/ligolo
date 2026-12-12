package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	relay "github.com/vertexnet/relaykit"

	"github.com/hashicorp/yamux"
	"github.com/sirupsen/logrus"
)

const (
	handshakeTimeout     = 15 * time.Second
	maxPendingHandshakes = 64
)

func main() {
	localServer := flag.String("p", "127.0.0.1:1080", relay.Str_SRV_P_HELP.Get())
	relayServer := flag.String("l", "0.0.0.0:443", relay.Str_SRV_L_HELP.Get())
	certFile := flag.String("cert", "", relay.Str_SRV_CERT_HELP.Get())
	keyFile := flag.String("key", "", relay.Str_SRV_KEY_HELP.Get())
	certDomain := flag.String("cert-domain", "", relay.Str_SRV_CN_HELP.Get())

	flag.Parse()

	svc := NewRelayService(*localServer, *relayServer, *certFile, *keyFile, *certDomain)
	if err := svc.Start(); err != nil {
		logrus.Fatal(err)
	}
}

type managedSession struct {
	session *yamux.Session
	act     *relay.Activity
}

// RelayService coordinates the TLS relay listener and the local proxy listener.
type RelayService struct {
	LocalServer string
	RelayServer string
	CertFile    string
	KeyFile     string
	CertDomain  string

	mu      sync.RWMutex
	current *managedSession
}

// NewRelayService creates a new RelayService.
func NewRelayService(localServer string, relayServer string, certFile string, keyFile string, certDomain string) *RelayService {
	return &RelayService{
		LocalServer: localServer,
		RelayServer: relayServer,
		CertFile:    certFile,
		KeyFile:     keyFile,
		CertDomain:  certDomain,
	}
}

func (s *RelayService) setActiveSession(sess *yamux.Session, act *relay.Activity) {
	if sess.IsClosed() {
		return
	}
	ms := &managedSession{session: sess, act: act}

	s.mu.Lock()
	// Re-check under lock in case the session closed just before acquiring it.
	if sess.IsClosed() {
		s.mu.Unlock()
		return
	}
	prev := s.current
	s.current = ms
	s.mu.Unlock()

	if prev == nil {
		logrus.Println(relay.Str_SRV_SESSION_ACQ.Get())
	} else {
		logrus.WithFields(logrus.Fields{"remoteaddr": sess.RemoteAddr()}).Println(relay.Str_SRV_SESSION_NEW.Get())
		// Close superseded session so reconnects take effect immediately.
		prev.session.Close()
	}

	go func() {
		<-sess.CloseChan()
		logrus.WithFields(logrus.Fields{"remoteaddr": sess.RemoteAddr()}).Println(relay.Str_SRV_SESSION_DOWN.Get())
		s.mu.Lock()
		if s.current == ms {
			s.current = nil
		}
		s.mu.Unlock()
	}()
}

func (s *RelayService) getActiveSession() *managedSession {
	s.mu.RLock()
	cur := s.current
	s.mu.RUnlock()
	return cur
}

// Start initializes the TLS certificate and both listeners synchronously so
// configuration or bind failures fail fast instead of leaving a half-running
// process, then serves relay and local connections.
func (s *RelayService) Start() error {
	cer, err := s.loadCertificate()
	if err != nil {
		logrus.Errorf(relay.Str_ERR_LOAD_CERT.Get(), err)
		return err
	}

	relayLn, err := net.Listen("tcp4", s.RelayServer)
	if err != nil {
		logrus.Errorf(relay.Str_ERR_BIND.Get()+"\n", err)
		return err
	}

	localLn, err := net.Listen("tcp4", s.LocalServer)
	if err != nil {
		relayLn.Close()
		logrus.Errorf(relay.Str_ERR_BIND.Get()+"\n", err)
		return err
	}

	logrus.WithFields(logrus.Fields{"socks5server": s.LocalServer, "listen": s.RelayServer}).Println(relay.Str_SRV_STARTED.Get())

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cer}}
	go s.serveRelay(relayLn, tlsConfig)
	s.serveLocal(localLn)
	return nil
}

// loadCertificate loads a custom keypair when provided, or generates a fresh
// deployment-specific self-signed certificate.
func (s *RelayService) loadCertificate() (tls.Certificate, error) {
	if (s.CertFile != "") != (s.KeyFile != "") {
		return tls.Certificate{}, errors.New("both -cert and -key must be specified together")
	}
	if s.CertFile != "" && s.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
		if err != nil {
			return tls.Certificate{}, err
		}
		fp, err := relay.CertFingerprint(cert)
		if err != nil {
			return tls.Certificate{}, err
		}
		logrus.Infof(relay.Str_SRV_LOADED_CERT.Get(), fp)
		return cert, nil
	}

	cn := s.CertDomain
	if cn == "" {
		cn = randomCommonName()
	}
	cert, fp, err := relay.GenerateCertificate(cn)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(relay.Str_ERR_GEN_CERT.Get(), err)
	}
	logrus.Infof(relay.Str_SRV_GEN_CERT.Get(), cn, fp)
	logrus.Infof(relay.Str_SRV_PASS_FP.Get(), fp)
	return cert, nil
}

func randomCommonName() string {
	names := []string{
		"cdn-gateway", "update-service", "api-gateway", "metrics-collector",
		"assets-cache", "status-endpoint", "sync-service", "log-ingestor",
	}
	tlds := []string{"net", "com", "io", "cloud", "cdn"}
	return fmt.Sprintf("%s-%d.%s", names[relay.RandIntn(len(names))], relay.RandIntn(65536), tlds[relay.RandIntn(len(tlds))])
}

// serveRelay accepts incoming relay connections. Each connection performs its
// TLS handshake asynchronously with a bounded deadline and bounded pending
// concurrency so stalled peers or connection floods cannot exhaust resources.
func (s *RelayService) serveRelay(listener net.Listener, config *tls.Config) {
	defer listener.Close()
	sem := make(chan struct{}, maxPendingHandshakes)

	for {
		rawConn, err := listener.Accept()
		if err != nil {
			logrus.Errorf(relay.Str_ERR_ACCEPT.Get()+"\n", err)
			return
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				s.handleIncomingRelay(c, config)
			}(rawConn)
		default:
			rawConn.Close()
		}
	}
}

func (s *RelayService) handleIncomingRelay(rawConn net.Conn, config *tls.Config) {
	tlsConn := tls.Server(rawConn, config)
	_ = tlsConn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		logrus.Errorf(relay.Str_ERR_SESSION_START.Get()+"\n", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	// Apply record shaping only after the TLS handshake completes.
	shaped := relay.NewRecordShaper(tlsConn)

	session, act, err := handleRelayConnection(shaped)
	if err != nil {
		shaped.Close()
		logrus.Errorf(relay.Str_ERR_SESSION_START.Get()+"\n", err)
		return
	}
	s.setActiveSession(session, act)
}

// serveLocal accepts incoming local proxy connections.
func (s *RelayService) serveLocal(listener net.Listener) {
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Println(err)
			return
		}
		go s.handleLocalConnection(conn)
	}
}

// Handle new local connections.
func (s *RelayService) handleLocalConnection(conn net.Conn) {
	cur := s.getActiveSession()
	if cur == nil || cur.session.IsClosed() {
		logrus.Warning(relay.Str_SRV_NO_SESSION.Get())
		conn.Close()
		return
	}

	logrus.Println(relay.Str_SRV_NEW_PROXY.Get())

	stream, err := relay.OpenBusinessStream(cur.session)
	if err != nil {
		logrus.Errorf(relay.Str_ERR_OPEN_SESSION.Get()+"\n", err)
		conn.Close()
		return
	}

	logrus.Println(relay.Str_SRV_YAMUX_OK.Get())

	tracked := relay.WrapActivityConn(stream, cur.act)
	go pipe(conn, tracked)
	go pipe(tracked, conn)
}

// Handle new client connections.
// The server stays silent until the peer opens a valid yamux noise stream
// within handshakeTimeout: this prevents arbitrary HTTPS probes from being
// accepted as active sessions (and evicting a real client) and avoids a fixed
// server-first downlink frame immediately after the TLS handshake.
func handleRelayConnection(conn net.Conn) (*yamux.Session, *relay.Activity, error) {
	logrus.WithFields(logrus.Fields{"remoteaddr": conn.RemoteAddr().String()}).Info(relay.Str_SRV_NEW_CONN.Get() + "\n")

	act := relay.NewActivity()
	session, err := yamux.Server(conn, relay.YamuxConfig())
	if err != nil {
		return nil, act, err
	}

	// Serve incoming streams: drain noise streams, close any unexpected
	// peer-initiated business streams.
	business, noiseReady, err := relay.ServeNoiseStreamsWithReady(session, act)
	if err != nil {
		session.Close()
		return nil, act, err
	}

	go func() {
		for unexpected := range business {
			unexpected.Close()
		}
	}()

	done := session.CloseChan()
	readyTimer := time.NewTimer(handshakeTimeout)
	select {
	case <-noiseReady:
		readyTimer.Stop()
	case <-done:
		readyTimer.Stop()
		return nil, act, errors.New("session closed before client noise stream")
	case <-readyTimer.C:
		session.Close()
		return nil, act, errors.New("timed out waiting for client noise stream")
	}

	// Peer verified as a yamux relay client: open server-side noise pump.
	noiseStream, err := relay.OpenNoiseStream(session)
	if err != nil {
		session.Close()
		return nil, act, err
	}
	go relay.PumpNoise(noiseStream, act, done)
	go relay.RunWatchdog(session, act, done)

	return session, act, nil
}

func pipe(src net.Conn, dst net.Conn) {
	_, _ = io.Copy(dst, src)
	dst.Close()
	src.Close()
}
