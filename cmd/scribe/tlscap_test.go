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

func TestCLITLSCertificateChainCapability(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cli-fixture.example.test"},
		DNSNames:     []string{"cli-fixture.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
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
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	path := scriptFile(t, `return {
  api_version = 1,
  action = function(target, args)
    local obs = sirius.call("tls.certificate_chain", { trust_store_mode = "none" })
    return {
      verdict = "unknown",
      data = {
        complete = obs.observation_complete,
        chain_length = obs.chain_length,
        name_matched = obs.name_check.matched,
        self_signed = obs.certificates[1].self_signed,
      },
    }
  end,
}`)
	var out, diag bytes.Buffer
	code := run(context.Background(), []string{
		"--dialect", "sirius", "--script", path,
		"--host", "cli-fixture.example.test", "--ip", host, "--port", portText, "--protocol", "tcp", "--tls",
	}, &out, &diag)
	if code != 0 {
		t.Fatalf("code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	var res scribe.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v (%s)", err, out.String())
	}
	data, _ := res.Output.Data.(map[string]any)
	if res.Status != scribe.Completed || data["complete"] != true || data["chain_length"] != float64(1) || data["name_matched"] != true || data["self_signed"] != true {
		t.Fatalf("unexpected result: %+v", res)
	}
	_ = strconv.Itoa
}
