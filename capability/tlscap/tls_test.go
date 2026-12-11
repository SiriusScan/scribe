package tlscap

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // test RFC 6960 SHA-1 CertID
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

type testPKI struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootPEM  string
	intCert  *x509.Certificate
	intKey   *ecdsa.PrivateKey
}

func newTestPKI(t *testing.T, now time.Time) *testPKI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fixture Root CA", Organization: []string{"Sirius Test"}},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Fixture Issuing CA", Organization: []string{"Sirius Test"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	return &testPKI{rootCert: rootCert, rootKey: rootKey, rootPEM: rootPEM, intCert: intCert, intKey: intKey}
}

func startTLSServer(t *testing.T, cfg *tls.Config) (string, uint16, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port), &conns
}

func makeSignedOCSPStaple(t *testing.T, leaf, issuer *x509.Certificate, signerKey crypto.Signer, responderCert *x509.Certificate, status int, thisUpdate, nextUpdate, revTime time.Time) []byte {
	t.Helper()
	issuerKeyBytes, ok := extractSPKIBitString(issuer.RawSubjectPublicKeyInfo)
	if !ok {
		t.Fatal("extract issuer SPKI")
	}
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash := sha1.Sum(issuerKeyBytes)

	var certStatus asn1.RawValue
	switch status {
	case 0:
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: nil}
	case 1:
		revDER, err := asn1.Marshal(asn1RevokedInfo{RevocationTime: revTime.UTC()})
		if err != nil {
			t.Fatal(err)
		}
		// Unwrap outer SEQUENCE to get inner bytes for IMPLICIT [1] constructed.
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(revDER, &raw); err != nil {
			t.Fatal(err)
		}
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: raw.Bytes}
	case 2:
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: false, Bytes: nil}
	}

	signer := issuer
	if responderCert != nil {
		signer = responderCert
	}
	// ResponderID [1] EXPLICIT Name
	respID := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: signer.RawSubject}
	tbsStruct := asn1ResponseData{
		Version:     0,
		ResponderID: respID,
		ProducedAt:  thisUpdate.UTC(),
		Responses: []asn1SingleResp{
			{
				CertID: asn1CertID{
					HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidHashSHA1},
					IssuerNameHash: nameHash[:],
					IssuerKeyHash:  keyHash[:],
					SerialNumber:   leaf.SerialNumber,
				},
				CertStatus: certStatus,
				ThisUpdate: thisUpdate.UTC(),
				NextUpdate: nextUpdate.UTC(),
			},
		},
	}
	tbsBytes, err := asn1.Marshal(tbsStruct)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbsBytes)
	sig, err := signerKey.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	var certs []asn1.RawValue
	if responderCert != nil {
		certs = []asn1.RawValue{{FullBytes: responderCert.Raw}}
	}
	basic := asn1BasicOCSPResponse{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsBytes},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSigECDSAWithSHA256},
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
		Certs:              certs,
	}
	basicDER, err := asn1.Marshal(basic)
	if err != nil {
		t.Fatal(err)
	}
	resp := asn1OCSPResponse{
		Status: 0,
		Response: asn1OCSPResponseBytes{
			ResponseType: oidOCSPBasicResponse,
			Response:     basicDER,
		},
	}
	out, err := asn1.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestValidTrustedChainAndSNI(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "service.example.test"},
		DNSNames:     []string{"service.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, pki.intCert, &leafKey.PublicKey, pki.intKey)
	if err != nil {
		t.Fatal(err)
	}

	var gotSNI string
	ip, port, conns := startTLSServer(t, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			gotSNI = chi.ServerName
			return nil, nil
		},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, pki.intCert.Raw},
			PrivateKey:  leafKey,
		}},
	})

	client, err := New(Options{Timeout: 2 * time.Second, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	target := scribe.Target{Host: "service.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, []any{map[string]any{
		"trust_store_id":    "fixture-ca-v1",
		"trust_store_mode":  "custom",
		"trust_anchors_pem": pki.rootPEM,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if conns.Load() != 1 {
		t.Fatalf("connections = %d, want 1", conns.Load())
	}
	if gotSNI != "service.example.test" {
		t.Fatalf("SNI = %q, want service.example.test", gotSNI)
	}
	res := raw.(map[string]any)
	if res["observation_complete"] != true || res["observed_at_unix"] != now.Unix() || res["chain_length"] != int64(2) {
		t.Fatalf("unexpected top-level facts: %#v", res)
	}
	trust := res["trust"].(map[string]any)
	if trust["store_id"] != "fixture-ca-v1" || trust["store_available"] != true || trust["verified"] != true || trust["path_trusted"] != true {
		t.Fatalf("unexpected trust: %#v", trust)
	}
	nameCheck := res["name_check"].(map[string]any)
	if nameCheck["evaluated"] != true || nameCheck["matched"] != true {
		t.Fatalf("unexpected name_check: %#v", nameCheck)
	}
	order := res["chain_order"].(map[string]any)
	if order["ordered"] != true {
		t.Fatalf("unexpected chain_order: %#v", order)
	}
	extra := res["extra_certs"].(map[string]any)
	if extra["evaluated"] != true || extra["has_extra"] != false {
		t.Fatalf("unexpected extra_certs: %#v", extra)
	}
	constraints := res["constraints"].(map[string]any)
	if constraints["violated"] != false {
		t.Fatalf("unexpected constraints: %#v", constraints)
	}
}

func TestExpiredSelfSignedSmallRSASHA1EmbeddedNULWrongEKU(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(200),
		Subject:            pkix.Name{CommonName: "safe.example\x00.evil.test"},
		DNSNames:           []string{"other.example.test"},
		NotBefore:          now.Add(-48 * time.Hour),
		NotAfter:           now.Add(-time.Hour),
		KeyUsage:           x509.KeyUsageCRLSign, // incompatible with TLS server
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SignatureAlgorithm: x509.SHA1WithRSA,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}

	ip, port, _ := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: rsaKey}},
	})
	client, _ := New(Options{Timeout: 2 * time.Second, Now: func() time.Time { return now }})
	target := scribe.Target{Host: "intended.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, []any{map[string]any{
		"trust_store_id":    "fixture-ca-v1",
		"trust_store_mode":  "custom",
		"trust_anchors_pem": pki.rootPEM,
	}})
	if err != nil {
		t.Fatal(err)
	}
	res := raw.(map[string]any)
	certs := res["certificates"].([]any)
	leaf := certs[0].(map[string]any)
	if leaf["key_algorithm"] != "RSA" || leaf["key_bits"] != int64(1024) {
		t.Fatalf("RSA key facts = %#v", leaf)
	}
	if leaf["weak_signature_hash"] != "sha1" {
		t.Fatalf("weak_signature_hash = %v, want sha1", leaf["weak_signature_hash"])
	}
	if leaf["self_signed"] != true || leaf["is_trust_anchor"] != false {
		t.Fatalf("self_signed facts = %#v", leaf)
	}
	if leaf["embedded_nul_in_cn"] != true {
		t.Fatal("expected embedded_nul_in_cn=true")
	}
	if leaf["has_eku"] != true || leaf["eku_allows_server_auth"] != false {
		t.Fatalf("EKU facts = %#v", leaf)
	}
	trust := res["trust"].(map[string]any)
	if trust["path_trusted"] != false || trust["untrusted_reason"] != "self_signed_untrusted" {
		t.Fatalf("trust = %#v", trust)
	}
	nameCheck := res["name_check"].(map[string]any)
	if nameCheck["evaluated"] != true || nameCheck["matched"] != false {
		t.Fatalf("name_check = %#v", nameCheck)
	}
	constraints := res["constraints"].(map[string]any)
	if constraints["violated"] != true {
		t.Fatalf("constraints = %#v", constraints)
	}
}

func TestOCSPStaplingAndMustStaple(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	mustStapleDER, err := asn1.Marshal([]int{5})
	if err != nil {
		t.Fatal(err)
	}

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(300),
		Subject:      pkix.Name{CommonName: "staple.example.test"},
		DNSNames:     []string{"staple.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:    oidExtTLSFeature,
			Value: mustStapleDER,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, pki.intCert, &leafKey.PublicKey, pki.intKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	// Delegated OCSP responder cert signed by intCert.
	respKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	respTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(301),
		Subject:      pkix.Name{CommonName: "Fixture OCSP Responder"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	}
	respDER, err := x509.CreateCertificate(rand.Reader, respTmpl, pki.intCert, &respKey.PublicKey, pki.intKey)
	if err != nil {
		t.Fatal(err)
	}
	respCert, _ := x509.ParseCertificate(respDER)

	revTime := now.Add(-10 * time.Minute)
	goodStaple := makeSignedOCSPStaple(t, leafCert, pki.intCert, pki.intKey, nil, 0, now.Add(-time.Minute), now.Add(time.Hour), time.Time{})
	revokedStaple := makeSignedOCSPStaple(t, leafCert, pki.intCert, respKey, respCert, 1, now.Add(-time.Minute), now.Add(time.Hour), revTime)
	staleStaple := makeSignedOCSPStaple(t, leafCert, pki.intCert, pki.intKey, nil, 0, now.Add(-2*time.Hour), now.Add(-time.Minute), time.Time{})
	forgedKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forgedStaple := makeSignedOCSPStaple(t, leafCert, pki.intCert, forgedKey, nil, 1, now.Add(-time.Minute), now.Add(time.Hour), revTime)

	cases := []struct {
		name           string
		staple         []byte
		wantPresent    bool
		wantVerified   bool
		wantFresh      bool
		wantStatus     string
		wantRevUnixSet bool
	}{
		{"missing_staple", nil, false, false, false, "none", false},
		{"good_staple", goodStaple, true, true, true, "good", false},
		{"revoked_delegated_staple", revokedStaple, true, true, true, "revoked", true},
		{"stale_staple", staleStaple, true, false, false, "stale", false},
		{"forged_staple", forgedStaple, true, false, false, "unverified", false},
	}

	client, _ := New(Options{Timeout: 2 * time.Second, Now: func() time.Time { return now }})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, port, _ := startTLSServer(t, &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{leafDER, pki.intCert.Raw},
					PrivateKey:  leafKey,
					OCSPStaple:  tc.staple,
				}},
			})
			target := scribe.Target{Host: "staple.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
			raw, err := client.Function(context.Background(), target, []any{map[string]any{
				"trust_store_mode":  "custom",
				"trust_anchors_pem": pki.rootPEM,
			}})
			if err != nil {
				t.Fatal(err)
			}
			ocsp := raw.(map[string]any)["ocsp"].(map[string]any)
			if ocsp["must_staple_required"] != true ||
				ocsp["staple_present"] != tc.wantPresent ||
				ocsp["staple_verified"] != tc.wantVerified ||
				ocsp["staple_fresh"] != tc.wantFresh ||
				ocsp["staple_status"] != tc.wantStatus {
				t.Fatalf("ocsp = %#v", ocsp)
			}
			if tc.wantRevUnixSet && ocsp["revocation_time_unix"] != revTime.Unix() {
				t.Fatalf("revocation_time_unix = %v, want %d", ocsp["revocation_time_unix"], revTime.Unix())
			}
		})
	}
}

func TestChainOrderAndExtraCertificates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(400),
		Subject:      pkix.Name{CommonName: "order.example.test"},
		DNSNames:     []string{"order.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, pki.intCert, &leafKey.PublicKey, pki.intKey)

	extraKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	extraTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(401),
		Subject:      pkix.Name{CommonName: "Unrelated Extra Cert"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	extraDER, _ := x509.CreateCertificate(rand.Reader, extraTmpl, extraTmpl, &extraKey.PublicKey, extraKey)

	// Send out of order: [leaf, extra, int]
	ip, port, _ := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, extraDER, pki.intCert.Raw},
			PrivateKey:  leafKey,
		}},
	})
	client, _ := New(Options{Timeout: 2 * time.Second, Now: func() time.Time { return now }})
	target := scribe.Target{Host: "order.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, []any{map[string]any{
		"trust_store_mode":  "custom",
		"trust_anchors_pem": pki.rootPEM,
	}})
	if err != nil {
		t.Fatal(err)
	}
	res := raw.(map[string]any)
	order := res["chain_order"].(map[string]any)
	if order["ordered"] != false || order["first_bad_position"] != int64(1) {
		t.Fatalf("chain_order = %#v", order)
	}
	extra := res["extra_certs"].(map[string]any)
	if extra["evaluated"] != true || extra["has_extra"] != true || extra["first_extra_position"] != int64(1) || extra["extra_count"] != int64(1) {
		t.Fatalf("extra_certs = %#v", extra)
	}
}

func TestROCAFingerprintExactSubgroups(t *testing.T) {
	// Verify selected published crocs-muni/roca bitmasks (11 -> 1026, 17 -> 107286).
	maskFor := func(p uint64) uint64 {
		for _, test := range rocaTests {
			if test.prime.Uint64() == p {
				var mask uint64
				for r, ok := range test.allowed {
					if ok {
						mask |= 1 << r
					}
				}
				return mask
			}
		}
		t.Fatalf("prime %d not found", p)
		return 0
	}
	if got := maskFor(11); got != 1026 {
		t.Fatalf("prime 11 mask = %d, want 1026", got)
	}
	if got := maskFor(17); got != 107286 {
		t.Fatalf("prime 17 mask = %d, want 107286", got)
	}

	// Construct a synthetic 1024-bit ROCA-structured modulus N = (k*M' + 65537^a mod M') * (l*M' + 65537^b mod M').
	mPrime := big.NewInt(2)
	for _, p := range rocaPrimes {
		mPrime.Mul(mPrime, new(big.Int).SetUint64(p))
	}
	e := big.NewInt(65537)
	k := new(big.Int).Lsh(big.NewInt(7), 300)
	l := new(big.Int).Lsh(big.NewInt(11), 300)
	p := new(big.Int).Exp(e, big.NewInt(13), mPrime)
	p.Add(p, new(big.Int).Mul(k, mPrime))
	q := new(big.Int).Exp(e, big.NewInt(29), mPrime)
	q.Add(q, new(big.Int).Mul(l, mPrime))
	rocaMod := new(big.Int).Mul(p, q)
	if !isROCAVulnerable(rocaMod) {
		t.Fatal("expected ROCA-structured modulus to match fingerprint")
	}

	// Standard RSA key must not match ROCA fingerprint.
	normalKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if isROCAVulnerable(normalKey.N) {
		t.Fatal("standard RSA key matched ROCA fingerprint")
	}
}

func TestValidationRejectsUnsupportedAndForgedInputsBeforeDialing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	target := scribe.Target{Host: host, IP: host, Port: uint16(port), Protocol: "tcp", State: "open"}
	client, _ := New(Options{Timeout: time.Second})

	badOptions := []map[string]any{
		{"certificate": map[string]any{"not_after_unix": 1}},
		{"observed_at_unix": 1700000000},
		{"sni": "127.0.0.1"},
		{"trust_store_mode": "invalid"},
		{"trust_store_mode": "custom"},
		{"trust_anchors_pem": "not-a-pem"},
		{"trust_store_id": "bad id with spaces"},
	}
	for _, opt := range badOptions {
		if _, err := client.Function(context.Background(), target, []any{opt}); err == nil {
			t.Errorf("option %#v was accepted", opt)
		}
	}
	if _, err := client.Function(context.Background(), scribe.Target{Host: host, IP: host, Port: uint16(port), Protocol: "udp"}, nil); err == nil {
		t.Error("UDP target accepted")
	}
	if conns.Load() != 0 {
		t.Fatalf("connections = %d, want 0", conns.Load())
	}

	// Plaintext server must fail handshake cleanly, never returning synthetic cert facts.
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		c, err := plainLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}()
	pHost, pPortText, _ := net.SplitHostPort(plainLn.Addr().String())
	pPort, _ := strconv.Atoi(pPortText)
	_, err = client.Function(context.Background(), scribe.Target{Host: pHost, IP: pHost, Port: uint16(pPort), Protocol: "tcp"}, nil)
	if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("expected TLS handshake error on plaintext server, got %v", err)
	}
}

func TestHostInjectedTrustRootsAndStoreID(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(500),
		Subject:      pkix.Name{CommonName: "injected.example.test"},
		DNSNames:     []string{"injected.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, pki.intCert, &leafKey.PublicKey, pki.intKey)
	if err != nil {
		t.Fatal(err)
	}
	ip, port, _ := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, pki.intCert.Raw}, PrivateKey: leafKey}},
	})
	client, err := New(Options{
		Timeout:      2 * time.Second,
		Now:          func() time.Time { return now },
		TrustStoreID: "corp-roots-2026",
		RootCerts:    []*x509.Certificate{pki.rootCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := scribe.Target{Host: "injected.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := raw.(map[string]any)["trust"].(map[string]any)
	if trust["store_id"] != "corp-roots-2026" || trust["path_trusted"] != true || trust["verified"] != true {
		t.Fatalf("injected trust = %#v", trust)
	}
	// trust_store_mode="none" still disables evaluation cleanly.
	rawNone, err := client.Function(context.Background(), target, []any{map[string]any{"trust_store_mode": "none"}})
	if err != nil {
		t.Fatal(err)
	}
	trustNone := rawNone.(map[string]any)["trust"].(map[string]any)
	if trustNone["store_available"] != false || trustNone["evaluated"] != false {
		t.Fatalf("trust_store_mode=none = %#v", trustNone)
	}
}

func TestHostOwnedKnownSharedKeyRecordsLeafOnlyAndInventedRecordRejected(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(600),
		Subject:      pkix.Name{CommonName: "shared-key.example.test"},
		DNSNames:     []string{"shared-key.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, pki.intCert, &leafKey.PublicKey, pki.intKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	ip, port, _ := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, pki.intCert.Raw}, PrivateKey: leafKey}},
	})
	target := scribe.Target{Host: "shared-key.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}

	// 1. Default client without host KnownSharedKeys -> no_trusted_records.
	defaultClient, _ := New(Options{Timeout: 2 * time.Second, Now: func() time.Time { return now }})
	raw, err := defaultClient.Function(context.Background(), target, []any{map[string]any{
		"trust_store_mode":           "none",
		"known_shared_key_record_id": "invented-record",
	}})
	if err != nil {
		t.Fatal(err)
	}
	ksk := raw.(map[string]any)["known_shared_key"].(map[string]any)
	if ksk["evaluated"] != false || ksk["matched"] != false || ksk["status"] != "no_trusted_records" {
		t.Fatalf("empty known_shared_key = %#v", ksk)
	}

	// 2. Host configures two trusted records: one bound to the intermediate CA (pos 1),
	//    and one bound to the leaf SPKI (pos 0).
	leafSPKI := sha256Hex(leafCert.RawSubjectPublicKeyInfo)
	intCertSHA := sha256Hex(pki.intCert.Raw)
	intSPKI := sha256Hex(pki.intCert.RawSubjectPublicKeyInfo)
	trustedClient, err := New(Options{
		Timeout: 2 * time.Second,
		Now:     func() time.Time { return now },
		KnownSharedKeys: []SharedKeyRecord{
			{
				RecordID:     "int-ca-only-record",
				Source:       "vendor-advisory-int",
				ListRevision: "curated-2026-01",
				CertSHA256:   intCertSHA,
				SPKISHA256:   intSPKI,
			},
			{
				RecordID:     "leaf-spki-record",
				Source:       "vendor-advisory-leaf",
				ListRevision: "curated-2026-01",
				SPKISHA256:   leafSPKI,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Selecting the intermediate CA record must NOT match because only the leaf (pos 0) represents this endpoint's key.
	rawInt, err := trustedClient.Function(context.Background(), target, []any{map[string]any{
		"trust_store_mode":           "none",
		"known_shared_key_record_id": "int-ca-only-record",
	}})
	if err != nil {
		t.Fatal(err)
	}
	kskInt := rawInt.(map[string]any)["known_shared_key"].(map[string]any)
	if kskInt["evaluated"] != true || kskInt["matched"] != false || kskInt["status"] != "not_matched" {
		t.Fatalf("intermediate CA record unexpectedly matched: %#v", kskInt)
	}

	// Invented record ID must return record_not_found and never match.
	rawInv, err := trustedClient.Function(context.Background(), target, []any{map[string]any{
		"trust_store_mode":           "none",
		"known_shared_key_record_id": "made-up-advisory",
	}})
	if err != nil {
		t.Fatal(err)
	}
	kskInv := rawInv.(map[string]any)["known_shared_key"].(map[string]any)
	if kskInv["evaluated"] != false || kskInv["matched"] != false || kskInv["status"] != "record_not_found" {
		t.Fatalf("invented record_id = %#v", kskInv)
	}

	// Selecting the exact leaf record matches with its bound provenance source and revision.
	rawLeaf, err := trustedClient.Function(context.Background(), target, []any{map[string]any{
		"trust_store_mode":           "none",
		"known_shared_key_record_id": "leaf-spki-record",
	}})
	if err != nil {
		t.Fatal(err)
	}
	kskLeaf := rawLeaf.(map[string]any)["known_shared_key"].(map[string]any)
	if kskLeaf["evaluated"] != true || kskLeaf["matched"] != true || kskLeaf["status"] != "matched" ||
		kskLeaf["record_id"] != "leaf-spki-record" ||
		kskLeaf["provenance_source"] != "vendor-advisory-leaf" ||
		kskLeaf["list_revision"] != "curated-2026-01" ||
		kskLeaf["matched_digest"] != leafSPKI ||
		kskLeaf["match_target"] != "leaf_spki_sha256" {
		t.Fatalf("leaf shared key match = %#v", kskLeaf)
	}

	// Malformed host records must fail New().
	if _, err := New(Options{KnownSharedKeys: []SharedKeyRecord{{RecordID: "bad", Source: "s", ListRevision: "r"}}}); err == nil {
		t.Fatal("record without digest accepted")
	}
}

func TestVerifiedPathsAlternateRootsAndPresentedIssuerPath(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Two distinct roots: RootA and RootB.
	makeRoot := func(cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert, k
	}
	rootA, rootAKey := makeRoot("Cross-Sign Root A", 10)
	rootB, rootBKey := makeRoot("Cross-Sign Root B", 11)
	unrelatedCA, _ := makeRoot("Unrelated Extra Distrusted CA", 12)

	// Same intermediate key cross-signed by BOTH RootA and RootB!
	intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	makeInt := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, serial int64) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: "Cross-Signed Issuing CA"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(180 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &intKey.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
	intA := makeInt(rootA, rootAKey, 20)
	intB := makeInt(rootB, rootBKey, 21)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(30),
		Subject:      pkix.Name{CommonName: "cross-signed.example.test"},
		DNSNames:     []string{"cross-signed.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intA, &leafKey.PublicKey, intKey)
	if err != nil {
		t.Fatal(err)
	}

	// Serve [leaf, intA, intB, unrelatedCA]
	ip, port, _ := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, intA.Raw, intB.Raw, unrelatedCA.Raw},
			PrivateKey:  leafKey,
		}},
	})
	client, err := New(Options{
		Timeout:      2 * time.Second,
		Now:          func() time.Time { return now },
		TrustStoreID: "dual-roots",
		RootCerts:    []*x509.Certificate{rootA, rootB},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := scribe.Target{Host: "cross-signed.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := raw.(map[string]any)["trust"].(map[string]any)
	paths := trust["verified_paths"].([]any)
	if len(paths) != 2 {
		t.Fatalf("expected 2 verified alternate paths, got %d: %#v", len(paths), paths)
	}
	unrelatedSHA := sha256Hex(unrelatedCA.Raw)
	anchors := map[string]bool{}
	for _, p := range paths {
		pm := p.(map[string]any)
		a := pm["anchor_sha256"].(string)
		anchors[a] = true
		if a == unrelatedSHA {
			t.Fatal("unrelated extra CA appeared as verified path anchor")
		}
	}
	if !anchors[sha256Hex(rootA.Raw)] || !anchors[sha256Hex(rootB.Raw)] {
		t.Fatalf("expected both rootA and rootB in verified_paths, got %v", anchors)
	}
	// Presented issuer path has 2 distinct signing intermediates (intA & intB) -> ambiguous!
	if trust["presented_path_ambiguous"] != true {
		t.Fatalf("expected presented_path_ambiguous=true for dual cross-signed intermediates, got %#v", trust)
	}
}
