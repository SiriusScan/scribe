package xmppcap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func TestParseStreamFeaturesValidVariants(t *testing.T) {
	t.Run("c2s with starttls and sasl mechanisms", func(t *testing.T) {
		raw := `<?xml version='1.0'?>` +
			`<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.test' id='abc' version='1.0'>` +
			`<stream:features>` +
			`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>` +
			`<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism><mechanism>PLAIN</mechanism><mechanism>PLAIN</mechanism></mechanisms>` +
			`</stream:features>`
		got := ParseStreamFeatures(strings.NewReader(raw), DefaultMaxReadBytes)
		if !got.ProtocolValid || !got.FeaturesComplete || got.Truncated || got.Contradictory || got.BytesRead != int64(len(raw)) {
			t.Fatalf("unexpected status: %+v", got)
		}
		if got.StreamRole != "c2s" || got.StreamVersion != "1.0" {
			t.Fatalf("role/version = %q / %q", got.StreamRole, got.StreamVersion)
		}
		if !got.StartTLSOffered || !got.StartTLSRequired || got.StartTLSOptional {
			t.Fatalf("starttls = %+v", got)
		}
		if !got.SASLMechanismsPresent || !slices.Equal(got.SASLMechanisms, []string{"SCRAM-SHA-256", "PLAIN"}) {
			t.Fatalf("mechanisms = %+v", got.SASLMechanisms)
		}
	})

	t.Run("s2s alternate xml prefix and self-closing features", func(t *testing.T) {
		raw := `<s:stream xmlns='jabber:server' xmlns:s='http://etherx.jabber.org/streams' version='1.0'><s:features/></s:stream>`
		got := ParseStreamFeatures(strings.NewReader(raw), DefaultMaxReadBytes)
		if !got.ProtocolValid || !got.FeaturesComplete || got.StreamRole != "s2s" || got.StartTLSOffered || got.SASLMechanismsPresent || len(got.SASLMechanisms) != 0 {
			t.Fatalf("got = %+v", got)
		}
	})

	t.Run("comments and wrong namespaces ignored", func(t *testing.T) {
		raw := `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>` +
			`<stream:features>` +
			`<!-- <starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/> -->` +
			`<!-- <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms> -->` +
			`<starttls xmlns='http://example.invalid/not-tls'/>` +
			`<mechanisms xmlns='http://example.invalid/not-sasl'><mechanism>PLAIN</mechanism></mechanisms>` +
			`<other><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></other>` +
			`</stream:features>`
		got := ParseStreamFeatures(strings.NewReader(raw), DefaultMaxReadBytes)
		if !got.FeaturesComplete || got.StartTLSOffered || got.SASLMechanismsPresent || len(got.SASLMechanisms) != 0 {
			t.Fatalf("got = %+v", got)
		}
	})
}

func TestParseStreamFeaturesFailuresAndBounds(t *testing.T) {
	cases := []struct {
		name          string
		raw           string
		limit         int64
		wantComplete  bool
		wantTruncated bool
		wantContra    bool
		wantErrCode   string
		wantStreamErr string
	}{
		{
			name:        "empty",
			raw:         "",
			limit:       DefaultMaxReadBytes,
			wantErrCode: "empty_response",
		},
		{
			name:        "http response not xmpp",
			raw:         "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			limit:       DefaultMaxReadBytes,
			wantErrCode: "not_xmpp_stream",
		},
		{
			name:        "doctype external entity rejected",
			raw:         `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:9/ssrf">]><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>&xxe;</mechanism></mechanisms></stream:features>`,
			limit:       DefaultMaxReadBytes,
			wantErrCode: "xml_directive_forbidden",
		},
		{
			name:        "truncated mid features",
			raw:         `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>`,
			limit:       DefaultMaxReadBytes,
			wantErrCode: "truncated_xml",
		},
		{
			name:          "oversized stream hits byte limit",
			raw:           `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><pad>` + strings.Repeat("a", 2048) + `</pad></stream:features>`,
			limit:         1024,
			wantTruncated: true,
			wantErrCode:   "response_exceeds_limit",
		},
		{
			name:          "stream error see-other-host never followed",
			raw:           `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>127.0.0.1:9999</see-other-host></stream:error></stream:stream>`,
			limit:         DefaultMaxReadBytes,
			wantErrCode:   "stream_error",
			wantStreamErr: "see-other-host",
		},
		{
			name:        "stream closed before features",
			raw:         `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'></stream:stream>`,
			limit:       DefaultMaxReadBytes,
			wantErrCode: "stream_closed_before_features",
		},
		{
			name:         "contradictory starttls required and optional",
			raw:          `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/><optional/></starttls></stream:features>`,
			limit:        DefaultMaxReadBytes,
			wantComplete: true,
			wantContra:   true,
		},
		{
			name:         "duplicate mechanisms blocks contradictory",
			raw:          `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>`,
			limit:        DefaultMaxReadBytes,
			wantComplete: true,
			wantContra:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseStreamFeatures(strings.NewReader(tc.raw), tc.limit)
			if got.FeaturesComplete != tc.wantComplete || got.Truncated != tc.wantTruncated ||
				got.Contradictory != tc.wantContra || got.ErrorCode != tc.wantErrCode || got.StreamError != tc.wantStreamErr {
				t.Fatalf("got = %+v", got)
			}
		})
	}
}

func startLoopbackXMPP(t *testing.T, tlsCfg *tls.Config, handler func(conn net.Conn, received string)) (uint16, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	var mu sync.Mutex
	conns := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			mu.Lock()
			conns++
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				handler(c, string(buf[:n]))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() int {
		mu.Lock()
		defer mu.Unlock()
		return conns
	}
}

func testLoopbackTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "xmpp.test"},
		DNSNames:              []string{"xmpp.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	clientCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return serverCfg, clientCfg
}

func TestLoopbackSplitPacketAndKeepOpen(t *testing.T) {
	var seenReq string
	port, hits := startLoopbackXMPP(t, nil, func(conn net.Conn, received string) {
		seenReq = received
		_, _ = io.WriteString(conn, "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
		time.Sleep(15 * time.Millisecond)
		_, _ = io.WriteString(conn, "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
		// Keep socket open like a real XMPP server until client closes.
		_, _ = io.Copy(io.Discard, conn)
	})

	start := time.Now()
	res, err := Function(context.Background(), scribe.Target{Host: "xmpp.test", IP: "127.0.0.1", Port: port, Protocol: "tcp"}, []any{
		map[string]any{"stream_role": "c2s"},
	})
	if err != nil {
		t.Fatalf("Function: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("blocked waiting for EOF: %s", elapsed)
	}
	if hits() != 1 {
		t.Fatalf("hits = %d, want 1", hits())
	}
	if !strings.Contains(seenReq, "xmlns='jabber:client'") || !strings.Contains(seenReq, "to='xmpp.test'") || strings.Contains(seenReq, "<auth") {
		t.Fatalf("unexpected outbound header: %q", seenReq)
	}
	m := res.(map[string]any)
	if m["features_complete"] != true || m["encrypted"] != false || m["starttls_offered"] != false || m["stream_role"] != "c2s" {
		t.Fatalf("unexpected result: %#v", m)
	}
	if !slices.Equal(m["sasl_mechanisms"].([]string), []string{"PLAIN"}) {
		t.Fatalf("mechanisms = %#v", m["sasl_mechanisms"])
	}
}

func TestLoopbackDirectTLSAndVerifiedDefault(t *testing.T) {
	serverTLS, clientTLS := testLoopbackTLS(t)
	port, _ := startLoopbackXMPP(t, serverTLS, func(conn net.Conn, _ string) {
		_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
		_, _ = io.Copy(io.Discard, conn)
	})
	target := scribe.Target{Host: "xmpp.test", IP: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}

	// Default client verifies certificates and rejects the untrusted loopback cert.
	if _, err := Function(context.Background(), target, []any{map[string]any{"stream_role": "c2s"}}); err == nil {
		t.Fatal("expected verified TLS client to reject untrusted loopback cert")
	}

	// Configured client trusting the loopback cert succeeds and reports encrypted=true.
	client, err := New(Options{TLSConfig: clientTLS})
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Function(context.Background(), target, []any{map[string]any{"stream_role": "c2s"}})
	if err != nil {
		t.Fatalf("trusted direct TLS failed: %v", err)
	}
	m := res.(map[string]any)
	if m["encrypted"] != true || m["features_complete"] != true || m["stream_role"] != "c2s" {
		t.Fatalf("unexpected direct TLS result: %#v", m)
	}
}

func TestLuaIntegrationAndArgValidation(t *testing.T) {
	rt, err := lua54.NewNative(lua54.Options{
		Functions: map[string]scribe.Function{"xmpp.features": Function},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Reject forged option keys before any network call.
	task := scribe.Task{
		Target: scribe.Target{Host: "127.0.0.1", Port: 5222, Protocol: "tcp"},
		Script: scribe.Script{
			ID:      "bad-args",
			Dialect: scribe.Sirius,
			Source:  []byte(`return {api_version=1, action=function() sirius.call("xmpp.features", {stream_role="c2s", starttls_offered=false}); return {verdict="unknown"} end}`),
		},
	}
	if _, err := rt.Execute(context.Background(), task); err == nil || !strings.Contains(err.Error(), "unknown xmpp.features option") {
		t.Fatalf("expected unknown option rejection, got %v", err)
	}
}
