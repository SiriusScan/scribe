package tlsnegcap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

func selfSignedCert(t *testing.T, useRSA bool) tls.Certificate {
	t.Helper()
	var priv, pub any
	if useRSA {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = key, &key.PublicKey
	} else {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = key, &key.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tlsneg-fixture.test"},
		DNSNames:     []string{"tlsneg-fixture.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type tlsTestServer struct {
	addr     string
	ip       string
	port     uint16
	conns    atomic.Int64
	appBytes atomic.Int64
	mu       sync.Mutex
	lastSNI  string
	offered  []uint16
	suites   []uint16
	closeFn  func()
}

func startTLSServer(t *testing.T, minVer, maxVer uint16, cert tls.Certificate) *tlsTestServer {
	t.Helper()
	srv := &tlsTestServer{}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.mu.Lock()
			srv.lastSNI = hello.ServerName
			srv.offered = append([]uint16(nil), hello.SupportedVersions...)
			srv.suites = append([]uint16(nil), hello.CipherSuites...)
			srv.mu.Unlock()
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	portNum, err := strconv.Atoi(portText)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	srv.addr = ln.Addr().String()
	srv.ip = host
	srv.port = uint16(portNum)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 256)
				n, _ := tc.Read(buf)
				if n > 0 {
					srv.appBytes.Add(int64(n))
				}
			}(conn)
		}
	}()
	srv.closeFn = func() {
		_ = ln.Close()
		wg.Wait()
	}
	t.Cleanup(srv.closeFn)
	return srv
}

func TestObserveNegotiatedVersionsSingleOrdinaryHandshake(t *testing.T) {
	fixedClock := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	client, err := New(Options{
		Timeout: 3 * time.Second,
		Now:     func() time.Time { return fixedClock },
	})
	if err != nil {
		t.Fatal(err)
	}
	rsaCert := selfSignedCert(t, true)
	ecdsaCert := selfSignedCert(t, false)

	// Build a set of insecure suite IDs to prove none are forced in ClientHello.
	insecureSuites := make(map[uint16]bool)
	for _, cs := range tls.InsecureCipherSuites() {
		insecureSuites[cs.ID] = true
	}

	cases := []struct {
		name      string
		minVer    uint16
		maxVer    uint16
		cert      tls.Certificate
		wantProto string
		wantCode  int64
	}{
		{"TLS10-RSA", tls.VersionTLS10, tls.VersionTLS10, rsaCert, "TLS 1.0", int64(tls.VersionTLS10)},
		{"TLS11-RSA", tls.VersionTLS11, tls.VersionTLS11, rsaCert, "TLS 1.1", int64(tls.VersionTLS11)},
		{"TLS10-ECDSA", tls.VersionTLS10, tls.VersionTLS10, ecdsaCert, "TLS 1.0", int64(tls.VersionTLS10)},
		{"TLS11-ECDSA", tls.VersionTLS11, tls.VersionTLS11, ecdsaCert, "TLS 1.1", int64(tls.VersionTLS11)},
		{"TLS12-Modern", tls.VersionTLS12, tls.VersionTLS12, rsaCert, "TLS 1.2", int64(tls.VersionTLS12)},
		{"TLS13-Modern", tls.VersionTLS13, tls.VersionTLS13, ecdsaCert, "TLS 1.3", int64(tls.VersionTLS13)},
		{"MultiVersion-SelectsModern", tls.VersionTLS10, tls.VersionTLS13, rsaCert, "TLS 1.3", int64(tls.VersionTLS13)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startTLSServer(t, tc.minVer, tc.maxVer, tc.cert)
			target := scribe.Target{
				Host:     "tlsneg-fixture.test",
				IP:       srv.ip,
				Port:     srv.port,
				Protocol: "tcp",
				State:    "open",
				TLS:      true,
			}
			raw, err := client.Function(context.Background(), target, nil)
			if err != nil {
				t.Fatalf("Function failed: %v", err)
			}
			res, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("expected map result, got %T", raw)
			}
			if res["observation_complete"] != true {
				t.Fatalf("observation_complete = %#v, want true", res["observation_complete"])
			}
			if res["observed_at_unix"] != fixedClock.Unix() {
				t.Fatalf("observed_at_unix = %#v, want %d", res["observed_at_unix"], fixedClock.Unix())
			}
			if res["protocol"] != tc.wantProto || res["tls_version"] != tc.wantProto {
				t.Fatalf("protocol=%#v tls_version=%#v, want %q", res["protocol"], res["tls_version"], tc.wantProto)
			}
			if res["tls_version_code"] != tc.wantCode {
				t.Fatalf("tls_version_code = %#v, want %d", res["tls_version_code"], tc.wantCode)
			}
			if res["suite"] == "" || res["suite"] != res["cipher_suite"] {
				t.Fatalf("suite=%#v cipher_suite=%#v", res["suite"], res["cipher_suite"])
			}
			if res["bulk_cipher"] == "" || res["bulk_cipher"] == "unknown" {
				t.Fatalf("bulk_cipher = %#v", res["bulk_cipher"])
			}
			if bits, ok := res["effective_key_bits"].(int64); !ok || bits < 128 {
				t.Fatalf("effective_key_bits = %#v", res["effective_key_bits"])
			}
			if res["dh_bits"] != int64(0) {
				t.Fatalf("dh_bits = %#v, want 0", res["dh_bits"])
			}
			if res["offered_min_version"] != "TLS 1.0" || res["offered_max_version"] != "TLS 1.3" {
				t.Fatalf("offered range = %v..%v", res["offered_min_version"], res["offered_max_version"])
			}
			if res["sni"] != "tlsneg-fixture.test" {
				t.Fatalf("sni = %#v", res["sni"])
			}
			// Exactly one handshake connection, zero application bytes sent.
			if srv.conns.Load() != 1 {
				t.Fatalf("connection count = %d, want 1", srv.conns.Load())
			}
			if srv.appBytes.Load() != 0 {
				t.Fatalf("application bytes sent = %d, want 0", srv.appBytes.Load())
			}
			// Verify ClientHello offered TLS 1.3 max, TLS 1.0 min, and zero insecure suites.
			srv.mu.Lock()
			offered := append([]uint16(nil), srv.offered...)
			suites := append([]uint16(nil), srv.suites...)
			lastSNI := srv.lastSNI
			srv.mu.Unlock()
			if lastSNI != "tlsneg-fixture.test" {
				t.Fatalf("server saw SNI %q", lastSNI)
			}
			if !slices.Contains(offered, tls.VersionTLS13) || !slices.Contains(offered, tls.VersionTLS10) {
				t.Fatalf("ClientHello supported_versions = %x, want TLS 1.3 and TLS 1.0", offered)
			}
			for _, id := range suites {
				if insecureSuites[id] {
					t.Fatalf("ClientHello offered insecure cipher suite 0x%04x (%s)", id, tls.CipherSuiteName(id))
				}
			}
		})
	}
}

func TestExplicitSNIOverrideAndIPTargetNoSNI(t *testing.T) {
	srv := startTLSServer(t, tls.VersionTLS12, tls.VersionTLS12, selfSignedCert(t, true))
	ipTarget := scribe.Target{Host: srv.ip, IP: srv.ip, Port: srv.port, Protocol: "tcp", State: "open", TLS: true}

	raw, err := Function(context.Background(), ipTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if raw.(map[string]any)["sni"] != "" {
		t.Fatalf("IP target without explicit sni should send empty SNI, got %#v", raw.(map[string]any)["sni"])
	}

	raw, err = Function(context.Background(), ipTarget, []any{map[string]any{"sni": "vhost.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if raw.(map[string]any)["sni"] != "vhost.example.test" {
		t.Fatalf("explicit sni = %#v, want vhost.example.test", raw.(map[string]any)["sni"])
	}
	srv.mu.Lock()
	gotSNI := srv.lastSNI
	srv.mu.Unlock()
	if gotSNI != "vhost.example.test" {
		t.Fatalf("server observed SNI %q, want vhost.example.test", gotSNI)
	}
}

func TestRejectsInvalidTargetsAndForgedOptionsWithoutDialing(t *testing.T) {
	var hits atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portText)
	port := uint16(portNum)

	badTargets := []scribe.Target{
		{Host: host, IP: host, Port: port, Protocol: "tcp", State: "open", TLS: false}, // non-TLS rejected
		{Host: host, IP: host, Port: port, Protocol: "udp", State: "open", TLS: true},  // UDP rejected
		{Host: host, IP: host, Port: 0, Protocol: "tcp", State: "open", TLS: true},     // port 0 rejected
	}
	for _, target := range badTargets {
		if _, err := Function(context.Background(), target, nil); err == nil {
			t.Errorf("target %+v should have been rejected", target)
		}
	}

	validTarget := scribe.Target{Host: host, IP: host, Port: port, Protocol: "tcp", State: "open", TLS: true}
	badArgs := [][]any{
		{"not-a-map"},
		{map[string]any{"sni": "127.0.0.1"}}, // IP literal is not valid DNS SNI
		{map[string]any{"sni": "bad host"}},
		{map[string]any{"protocol": "TLS 1.0"}},
		{map[string]any{"tls_version": "TLS 1.0"}},
		{map[string]any{"min_version": "TLS 1.0"}},
		{map[string]any{"suite": "TLS_RSA_WITH_RC4_128_SHA"}},
		{map[string]any{"observed_at_unix": int64(1700000000)}},
		{map[string]any{"sni": "a.test"}, map[string]any{}},
	}
	for _, args := range badArgs {
		if _, err := Function(context.Background(), validTarget, args); err == nil {
			t.Errorf("args %#v should have been rejected", args)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("rejected calls dialed %d times, want 0", hits.Load())
	}
}

func TestPlaintextAndEOFFailHandshakeCleanly(t *testing.T) {
	// Plaintext HTTP response on a TLS-marked endpoint.
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		for {
			c, err := plainLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}(c)
		}
	}()
	host, portText, _ := net.SplitHostPort(plainLn.Addr().String())
	portNum, _ := strconv.Atoi(portText)
	target := scribe.Target{Host: host, IP: host, Port: uint16(portNum), Protocol: "tcp", State: "open", TLS: true}
	if _, err := Function(context.Background(), target, nil); err == nil {
		t.Fatal("plaintext server must fail TLS handshake")
	}

	// Immediate EOF on a TLS-marked endpoint.
	eofLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer eofLn.Close()
	go func() {
		for {
			c, err := eofLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	host, portText, _ = net.SplitHostPort(eofLn.Addr().String())
	portNum, _ = strconv.Atoi(portText)
	eofTarget := scribe.Target{Host: host, IP: host, Port: uint16(portNum), Protocol: "tcp", State: "open", TLS: true}
	if _, err := Function(context.Background(), eofTarget, nil); err == nil {
		t.Fatal("EOF server must fail TLS handshake")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{Timeout: -1 * time.Second}); err == nil {
		t.Fatal("negative timeout must be rejected")
	}
	if _, err := Function(nil, scribe.Target{}, nil); err == nil { //nolint:staticcheck // intentional nil ctx test
		t.Fatal("nil context must be rejected")
	}
}
