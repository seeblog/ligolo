package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	relay "github.com/vertexnet/relaykit"

	"github.com/armon/go-socks5"
	"github.com/hashicorp/yamux"
	"github.com/sirupsen/logrus"
	"golang.org/x/net/proxy"
)

const dialTimeout = 15 * time.Second

// activeProfile is chosen once at process start (-profile, default chrome)
// and never changes across reconnects, so the TLS client hello, the
// User-Agent and the SNI stay mutually consistent.
var activeProfile relay.ClientProfile

type ProxyAuth struct {
	Enable   bool
	Username string
	Passwd   string
}

func DialTcpByProxy(proxyStr string, addr string) (c net.Conn, err error) {
	var proxyUrl *url.URL
	if proxyUrl, err = url.Parse(proxyStr); err != nil {
		return
	}

	auth := &ProxyAuth{}
	if proxyUrl.User != nil {
		auth.Enable = true
		auth.Username = proxyUrl.User.Username()
		auth.Passwd, _ = proxyUrl.User.Password()
	}

	switch proxyUrl.Scheme {
	case "http":
		return DialTcpByHttpProxy(proxyUrl.Host, addr, auth)
	case "socks5":
		return DialTcpBySocks5Proxy(proxyUrl.Host, addr, auth)
	default:
		err = fmt.Errorf("%s", fmt.Sprintf(relay.Str_ERR_PROXY_SCHEME.Get(), proxyUrl.Scheme))
		return
	}
}

func DialTcpByHttpProxy(proxyHost string, dstAddr string, auth *ProxyAuth) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyHost, dialTimeout)
	if err != nil {
		return nil, err
	}

	_ = c.SetDeadline(time.Now().Add(dialTimeout))

	req, err := http.NewRequest("CONNECT", "http://"+dstAddr, nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	if auth.Enable {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Passwd)))
	}
	req.Header.Set("User-Agent", activeProfile.UA())
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, err
	}

	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		c.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, fmt.Errorf("%s", fmt.Sprintf(relay.Str_ERR_HTTP_STATUS.Get(), resp.StatusCode))
	}

	_ = c.SetDeadline(time.Time{})

	// Preserve any extra bytes already buffered by bufio.Reader.
	if n := br.Buffered(); n > 0 {
		peeked, err := br.Peek(n)
		if err != nil {
			c.Close()
			return nil, err
		}
		return relay.NewPrefixConn(c, peeked), nil
	}
	return c, nil
}

func DialTcpBySocks5Proxy(proxyHost string, dstAddr string, auth *ProxyAuth) (net.Conn, error) {
	var s5Auth *proxy.Auth
	if auth.Enable {
		s5Auth = &proxy.Auth{
			User:     auth.Username,
			Password: auth.Passwd,
		}
	}

	forward := &net.Dialer{Timeout: dialTimeout}
	dialer, err := proxy.SOCKS5("tcp", proxyHost, s5Auth, forward)
	if err != nil {
		return nil, err
	}

	return dialer.Dial("tcp", dstAddr)
}

func main() {
	relayServer := flag.String("s", "", relay.Str_S_HELP.Get())
	targetServer := flag.String("t", "", relay.Str_T_HELP.Get())
	proxyStr := flag.String("proxy", "", relay.Str_PROXY_HELP.Get())
	fingerprint := flag.String("fingerprint", "", relay.Str_FP_HELP.Get())
	profileName := flag.String("profile", relay.DefaultClientProfileName, relay.Str_PROFILE_HELP.Get())
	flag.Parse()

	if strings.TrimSpace(*relayServer) == "" {
		flag.Usage()
		os.Exit(1)
	}

	activeProfile = relay.GetClientProfile(*profileName)
	if activeProfile.Name != *profileName {
		logrus.Warningf(relay.Str_LOG_UNKNOWN_PROFILE.Get(), *profileName, activeProfile.Name)
	}

	attempt := 0
	for {
		attempt++
		err := StartSession(*relayServer, *targetServer, *proxyStr, *fingerprint)
		if err != nil {
			logrus.Error(err)
		}
		delay := relay.BackoffDelay(attempt)
		logrus.Warningf(relay.Str_LOG_RESTARTING.Get(), delay)
		time.Sleep(delay)
	}
}

// buildTLSConfig constructs the uTLS config for dialTLS.
// Self-signed server certificates are expected, so chain verification is
// skipped; when fingerprint is provided, strict SHA-256 certificate pinning
// (TOFU) is enforced in VerifyPeerCertificate.
func buildTLSConfig(relayServer, fingerprint string) *utls.Config {
	tlsConfig := &utls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
		ServerName:         activeProfile.HostnameForSNI(relayServer),
	}
	if fingerprint != "" {
		want := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
		tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New(relay.Str_ERR_NO_CERT.Get())
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != want {
				return fmt.Errorf("%s", fmt.Sprintf(relay.Str_ERR_FP_MISMATCH.Get(), got))
			}
			return nil
		}
	} else {
		logrus.Warning(relay.Str_LOG_NO_FINGERPRINT.Get())
	}
	return tlsConfig
}

// dialTLS establishes the uTLS connection to the relay server, validating the
// pinned certificate fingerprint (TOFU) when configured. The record shaper is
// applied only AFTER the handshake succeeds.
func dialTLS(relayServer, proxyStr, fingerprint string) (net.Conn, error) {
	tlsConfig := buildTLSConfig(relayServer, fingerprint)

	var rawConn net.Conn
	var err error
	if proxyStr == "" {
		rawConn, err = net.DialTimeout("tcp", relayServer, dialTimeout)
	} else {
		logrus.Infoln(relay.Str_LOG_USING_PROXY.Get())
		rawConn, err = DialTcpByProxy(proxyStr, relayServer)
	}
	if err != nil {
		return nil, err
	}

	tlsConn, err := relay.NewUClient(rawConn, tlsConfig, activeProfile.HelloID)
	if err != nil {
		rawConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Now().Add(dialTimeout))
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})

	return relay.NewRecordShaper(tlsConn), nil
}

func StartSession(relayServer string, targetServer string, proxyStr string, fingerprint string) error {
	logrus.Infoln(relay.Str_LOG_CONNECTING.Get())

	conn, err := dialTLS(relayServer, proxyStr, fingerprint)
	if err != nil {
		return err
	}

	var socks *socks5.Server
	if targetServer == "" {
		socks, err = startSocksProxy()
		if err != nil {
			conn.Close()
			logrus.Error(relay.Str_ERR_SOCKS_START.Get())
			return err
		}
	}

	act := relay.NewActivity()
	session, err := yamux.Client(conn, relay.YamuxConfig())
	if err != nil {
		conn.Close()
		return err
	}
	defer session.Close()

	// Randomized delay before the first frame.
	time.Sleep(relay.RandDuration(200*time.Millisecond, 2*time.Second))

	done := session.CloseChan()

	// Open the noise/heartbeat stream and start pumping randomized noise.
	noiseStream, err := relay.OpenNoiseStream(session)
	if err != nil {
		return err
	}
	go relay.PumpNoise(noiseStream, act, done)
	go relay.RunWatchdog(session, act, done)

	// Accept business streams, draining noise streams transparently.
	business, err := relay.ServeNoiseStreams(session, act)
	if err != nil {
		return err
	}

	logrus.Infoln(relay.Str_LOG_WAITING.Get())

	for stream := range business {
		logrus.WithFields(logrus.Fields{"active_sessions": session.NumStreams()}).Println(relay.Str_LOG_ACCEPTED.Get())
		tracked := relay.WrapActivityConn(stream, act)
		if targetServer == "" {
			go socks.ServeConn(tracked)
		} else {
			go func(s net.Conn) {
				proxyConn, err := net.DialTimeout("tcp", targetServer, dialTimeout)
				if err != nil {
					logrus.Errorf(relay.Str_ERR_PROXY_DIAL.Get()+"\n", err)
					s.Close()
					return
				}
				handleRelay(s, proxyConn)
			}(tracked)
		}
	}

	return nil
}

func startSocksProxy() (*socks5.Server, error) {
	dialer := &net.Dialer{Timeout: dialTimeout}
	conf := &socks5.Config{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	socks, err := socks5.New(conf)
	if err != nil {
		logrus.Error(relay.Str_ERR_SOCKS_START.Get())
		return nil, err
	}
	return socks, nil
}

func handleRelay(src net.Conn, dst net.Conn) {
	stop := make(chan struct{}, 2)

	go pipe(src, dst, stop)
	go pipe(dst, src, stop)

	<-stop
}

func pipe(src net.Conn, dst net.Conn, stop chan struct{}) {
	_, _ = io.Copy(dst, src)
	dst.Close()
	src.Close()
	stop <- struct{}{}
}
