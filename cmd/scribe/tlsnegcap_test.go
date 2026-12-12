package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

func TestCLIRegistersTLSNegotiationCapability(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
	})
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
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portText)

	script := `return {
		api_version = 1,
		action = function(target, args)
			local neg = sirius.call("tls.negotiation")
			return { verdict = "unknown", data = neg }
		end,
	}`
	var out, errBuf bytes.Buffer
	code := runScripts(context.Background(), []string{
		"--dialect", "sirius",
		"--host", host,
		"--ip", host,
		"--port", strconv.Itoa(portNum),
		"--protocol", "tcp",
		"--state", "open",
		"--tls",
	}, []inlineScript{{ID: "tlsneg-smoke", Source: script}}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit code %d, stderr=%s", code, errBuf.String())
	}
	var result scribe.Result
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v (raw=%s)", err, out.String())
	}
	if result.Status != scribe.Completed {
		t.Fatalf("status=%s error=%s", result.Status, result.Error)
	}
	data, ok := result.Output.Data.(map[string]any)
	if !ok {
		t.Fatalf("data = %T", result.Output.Data)
	}
	if data["protocol"] != "TLS 1.0" || data["tls_version"] != "TLS 1.0" || data["observation_complete"] != true {
		t.Fatalf("unexpected tls.negotiation output: %#v", data)
	}
}
