package mailcap

import (
	"bufio"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

func startLoopback(t *testing.T, tlsCfg *tls.Config, handler func(net.Conn)) (uint16, *atomic.Int32) {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port), &conns
}

func selfSignedTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "mail.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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
	srvCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	return srvCfg, pool
}

func anyStrings(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.(string)
	}
	return out
}

func TestSMTPCapabilitiesPlaintextAndFragmented(t *testing.T) {
	var cmdMu sync.Mutex
	var sawCommands []string
	port, conns := startLoopback(t, nil, func(c net.Conn) {
		// Multi-line 220 greeting + fragmented EHLO reply + legacy AUTH= syntax
		// + misleading ehlo-greet hostname containing STARTTLS and PLAIN.
		_, _ = io.WriteString(c, "220-mail.example.test ESMTP line 1\r\n220 Ready\r\n")
		r := bufio.NewReader(c)
		cmd, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmdMu.Lock()
		sawCommands = append(sawCommands, strings.TrimSpace(cmd))
		cmdMu.Unlock()
		reply := "250-plain-starttls.example.test Hello\r\n250-AUTH=LOGIN CRAM-MD5\r\n250-AUTH PLAIN PLAIN-CLIENTTOKEN\r\n250 STARTTLS\r\n"
		for i := 0; i < len(reply); i++ {
			_, _ = c.Write([]byte{reply[i]})
		}
		if quit, err := r.ReadString('\n'); err == nil {
			cmdMu.Lock()
			sawCommands = append(sawCommands, strings.TrimSpace(quit))
			cmdMu.Unlock()
			_, _ = io.WriteString(c, "221 Bye\r\n")
		}
	})

	fixed := time.Unix(1770000000, 0).UTC()
	fn, err := New(Options{Now: func() time.Time { return fixed }})
	if err != nil {
		t.Fatal(err)
	}
	target := scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}
	raw, err := fn(context.Background(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := raw.(map[string]any)
	if m["protocol"] != "smtp" || m["encrypted"] != false || m["greeting_ok"] != true ||
		m["capabilities_complete"] != true || m["upgrade_offered"] != true ||
		m["observed_at_unix"] != int64(1770000000) || conns.Load() != 1 {
		t.Fatalf("unexpected result: %#v (conns=%d)", m, conns.Load())
	}
	if got := anyStrings(m["password_mechanisms"]); !slices.Equal(got, []string{"LOGIN", "PLAIN"}) {
		t.Fatalf("password_mechanisms = %v, want [LOGIN PLAIN]", got)
	}
	if got := anyStrings(m["auth_mechanisms"]); !slices.Equal(got, []string{"CRAM-MD5", "LOGIN", "PLAIN", "PLAIN-CLIENTTOKEN"}) {
		t.Fatalf("auth_mechanisms = %v", got)
	}
	cmdMu.Lock()
	cmds := append([]string(nil), sawCommands...)
	cmdMu.Unlock()
	if len(cmds) < 1 || cmds[0] != "EHLO scribe.invalid" {
		t.Fatalf("commands = %v", cmds)
	}
}

func TestSMTPEhloGreetingLineNotParsedAsCapabilities(t *testing.T) {
	port, _ := startLoopback(t, nil, func(c net.Conn) {
		_, _ = io.WriteString(c, "220 mx.example.test ESMTP\r\n")
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		// First line contains AUTH PLAIN STARTTLS in the greeting text; second line has only SIZE.
		_, _ = io.WriteString(c, "250-auth-plain.example.test STARTTLS AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n")
		_, _ = r.ReadString('\n')
	})

	raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := raw.(map[string]any)
	if m["capabilities_complete"] != true || m["upgrade_offered"] != false || len(anyStrings(m["password_mechanisms"])) != 0 {
		t.Fatalf("line 1 leaked into capabilities: %#v", m)
	}
}

func TestIMAPCapabilitiesAndPartialRejection(t *testing.T) {
	t.Run("complete", func(t *testing.T) {
		port, conns := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1] Dovecot ready\r\n")
			r := bufio.NewReader(c)
			cmd, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(cmd) != "A001 CAPABILITY" {
				return
			}
			_, _ = io.WriteString(c, "* OK notice before capability\r\n* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED AUTH=PLAIN AUTH=XOAUTH2 AUTH=LOGIN\r\nA001 OK Capability completed\r\n")
			_, _ = r.ReadString('\n')
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "imap" || m["encrypted"] != false || m["capabilities_complete"] != true ||
			m["upgrade_offered"] != true || m["login_disabled"] != true || conns.Load() != 1 {
			t.Fatalf("unexpected IMAP result: %#v", m)
		}
		if got := anyStrings(m["password_mechanisms"]); !slices.Equal(got, []string{"PLAIN"}) {
			t.Fatalf("password_mechanisms = %v, want [PLAIN]", got)
		}
	})

	t.Run("partial_without_tagged_ok", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK Ready\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "imap" || m["capabilities_complete"] != false || m["failure_reason"] != "capabilities_incomplete" {
			t.Fatalf("partial IMAP should be incomplete: %#v", m)
		}
	})

	t.Run("preauth_greeting", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "* PREAUTH already logged in\r\n")
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "imap" || m["capabilities_complete"] != false || m["failure_reason"] != "greeting_preauth" {
			t.Fatalf("PREAUTH IMAP should be incomplete: %#v", m)
		}
	})
}

func TestPOP3CapabilitiesAndErrors(t *testing.T) {
	t.Run("complete_with_user_and_sasl", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "+OK POP3 ready\r\n")
			r := bufio.NewReader(c)
			cmd, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(cmd) != "CAPA" {
				return
			}
			_, _ = io.WriteString(c, "+OK Capability list follows\r\nTOP\r\nUSER\r\nSASL CRAM-MD5 PLAIN\r\nSTLS\r\n.\r\n")
			_, _ = r.ReadString('\n')
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "pop3" || m["capabilities_complete"] != true || m["upgrade_offered"] != true {
			t.Fatalf("unexpected POP3 result: %#v", m)
		}
		if got := anyStrings(m["password_mechanisms"]); !slices.Equal(got, []string{"PLAIN", "USER"}) {
			t.Fatalf("password_mechanisms = %v, want [PLAIN USER]", got)
		}
	})

	t.Run("capa_rejected_err_fast", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "+OK Legacy POP3\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "-ERR CAPA not supported\r\n")
			_, _ = r.ReadString('\n')
		})
		start := time.Now()
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("POP3 -ERR stalled for %s", time.Since(start))
		}
		m := raw.(map[string]any)
		if m["protocol"] != "pop3" || m["capabilities_complete"] != false || m["failure_reason"] != "capabilities_rejected" {
			t.Fatalf("unexpected POP3 -ERR result: %#v", m)
		}
	})

	t.Run("capa_partial_without_dot", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "+OK POP3\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "+OK\r\nUSER\r\n")
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["capabilities_complete"] != false || m["failure_reason"] != "capabilities_incomplete" {
			t.Fatalf("partial POP3 should be incomplete: %#v", m)
		}
	})
}

func TestNonMailAndFTPAndImplicitTLS(t *testing.T) {
	t.Run("ftp_220_does_not_complete", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "220 (vsFTPd 3.0.5)\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "530 Please login with USER and PASS.\r\n")
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["capabilities_complete"] != false || m["failure_reason"] != "capabilities_rejected" {
			t.Fatalf("FTP should not complete SMTP capabilities: %#v", m)
		}
	})

	t.Run("ssh_banner_unrecognized", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n")
		})
		raw, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "" || m["capabilities_complete"] != false || m["failure_reason"] != "unrecognized_protocol" {
			t.Fatalf("SSH should be unrecognized: %#v", m)
		}
	})

	t.Run("silent_http_greeting_timeout", func(t *testing.T) {
		port, _ := startLoopback(t, nil, func(c net.Conn) {
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
		})
		fn, err := New(Options{Timeout: time.Second, GreetingTimeout: 120 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := fn(context.Background(), scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["capabilities_complete"] != false || m["failure_reason"] != "greeting_timeout" {
			t.Fatalf("silent server should hit greeting_timeout: %#v", m)
		}
	})

	t.Run("implicit_tls_verified_and_untrusted", func(t *testing.T) {
		srvCfg, pool := selfSignedTLS(t)
		port, _ := startLoopback(t, srvCfg, func(c net.Conn) {
			_, _ = io.WriteString(c, "220 smtps.example.test ESMTP\r\n")
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(c, "250-smtps.example.test\r\n250 AUTH PLAIN LOGIN\r\n")
			_, _ = r.ReadString('\n')
		})
		target := scribe.Target{Host: "localhost", IP: "127.0.0.1", Port: port, Protocol: "tcp", TLS: true}

		// Default Function verifies against system roots -> must fail on self-signed cert.
		if _, err := Function(context.Background(), target, nil); err == nil {
			t.Fatal("default mailcap.Function accepted untrusted self-signed cert")
		}

		// Custom RootCAs succeeds and marks encrypted=true, tls_verified=true.
		fn, err := New(Options{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := fn(context.Background(), target, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := raw.(map[string]any)
		if m["protocol"] != "smtp" || m["encrypted"] != true || m["tls_verified"] != true || m["capabilities_complete"] != true {
			t.Fatalf("implicit TLS result = %#v", m)
		}
	})
}

func TestValidationAndCancellation(t *testing.T) {
	target := scribe.Target{Host: "127.0.0.1", Port: 25, Protocol: "tcp"}
	if _, err := Function(context.Background(), target, []any{"unexpected"}); err == nil {
		t.Fatal("expected error for unexpected args")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 25, Protocol: "udp"}, nil); err == nil {
		t.Fatal("expected error for UDP target")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Function(ctx, target, nil); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func BenchmarkObserveSMTP(b *testing.B) {
	payload := "220 mail.example.test ESMTP\r\n250-mail.example.test\r\n250-PIPELINING\r\n250-SIZE 10485760\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN CRAM-MD5\r\n"
	fixed := time.Unix(1770000000, 0).UTC()
	b.ReportAllocs()
	for b.Loop() {
		rw := struct {
			io.Reader
			io.Writer
		}{strings.NewReader(payload), io.Discard}
		obs := Observe(rw, false, fixed)
		if !obs.CapabilitiesComplete || !obs.UpgradeOffered || len(obs.PasswordMechanisms) != 2 {
			b.Fatalf("unexpected obs: %+v", obs)
		}
	}
}
