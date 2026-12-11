package tdscap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/SiriusScan/scribe"
)

func buildPreloginPacket(opts []struct {
	token uint8
	data  []byte
}) []byte {
	payload := buildPreloginPayload(opts)
	pkt := make([]byte, packetHeaderLen+len(payload))
	pkt[0] = packetTypeTableResponse
	pkt[1] = statusEOM
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 1
	copy(pkt[packetHeaderLen:], payload)
	return pkt
}

func buildPreloginPayload(opts []struct {
	token uint8
	data  []byte
}) []byte {
	dirLen := len(opts)*5 + 1
	offset := dirLen
	var dir, data []byte
	for _, opt := range opts {
		dir = append(dir, opt.token)
		dir = binary.BigEndian.AppendUint16(dir, uint16(offset))
		dir = binary.BigEndian.AppendUint16(dir, uint16(len(opt.data)))
		data = append(data, opt.data...)
		offset += len(opt.data)
	}
	dir = append(dir, tokenTerminator)
	return append(dir, data...)
}

func versionData(major, minor uint8, build, subbuild uint16) []byte {
	b := make([]byte, 6)
	b[0] = major
	b[1] = minor
	binary.BigEndian.PutUint16(b[2:4], build)
	binary.LittleEndian.PutUint16(b[4:6], subbuild)
	return b
}

func TestParseCapturedWireResponses(t *testing.T) {
	// Real SQL Server 2014 SP3 (12.0.6024) PRELOGIN response capture.
	sql2014Hex := "0401002b0000010000001a00060100200001020021000103002200000400220001ff0c0017880000000000"
	raw2014, err := hex.DecodeString(sql2014Hex)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ReadPreloginResponse(iotest.OneByteReader(bytes.NewReader(raw2014)))
	if err != nil {
		t.Fatalf("SQL Server 2014 capture failed: %v", err)
	}
	if resp.Major != 12 || resp.Minor != 0 || resp.Build != 6024 || resp.Subbuild != 0 ||
		resp.Version != "12.0.6024" || !resp.HasEncryption || resp.EncryptionMode != "encrypt_off" ||
		!resp.HasInstanceValidity || resp.InstanceValidity != 0 || !resp.HasMARS || resp.MARS != 0 ||
		resp.PacketLength != len(raw2014) || resp.PacketCount != 1 {
		t.Fatalf("unexpected 2014 parsed response: %+v", resp)
	}

	// Real SQL Server 2000 SP3 (8.0.760) PRELOGIN response capture (no MARS).
	sql2000Hex := "0401002500000100000015000601001b000102001c000103001d0000ff080002f800000100"
	raw2000, err := hex.DecodeString(sql2000Hex)
	if err != nil {
		t.Fatal(err)
	}
	resp2000, err := ReadPreloginResponse(bytes.NewReader(raw2000))
	if err != nil {
		t.Fatalf("SQL Server 2000 capture failed: %v", err)
	}
	if resp2000.Version != "8.0.760" || resp2000.EncryptionMode != "encrypt_on" || resp2000.HasMARS {
		t.Fatalf("unexpected 2000 parsed response: %+v", resp2000)
	}
}

func TestReadMultiPacketAndOptionalTokens(t *testing.T) {
	payload := buildPreloginPayload([]struct {
		token uint8
		data  []byte
	}{
		{tokenVersion, versionData(13, 0, 6500, 7)},
		{tokenEncryption, []byte{0x03}},
		{tokenInstOpt, []byte{0x00}},
		{tokenFedAuthRequired, []byte{0x01}},
		{tokenNonceOpt, bytes.Repeat([]byte{0xAB}, 32)},
		{0x42, []byte{0x99}},
	})
	split := len(payload) / 2
	var wire bytes.Buffer
	p1 := make([]byte, packetHeaderLen+split)
	p1[0] = packetTypeTableResponse
	p1[1] = statusNormal
	binary.BigEndian.PutUint16(p1[2:4], uint16(len(p1)))
	copy(p1[packetHeaderLen:], payload[:split])
	p2 := make([]byte, packetHeaderLen+len(payload)-split)
	p2[0] = packetTypeTableResponse
	p2[1] = statusEOM
	binary.BigEndian.PutUint16(p2[2:4], uint16(len(p2)))
	copy(p2[packetHeaderLen:], payload[split:])
	wire.Write(p1)
	wire.Write(p2)

	resp, err := ReadPreloginResponse(iotest.OneByteReader(&wire))
	if err != nil {
		t.Fatalf("multi-packet read failed: %v", err)
	}
	if resp.Version != "13.0.6500" || resp.Subbuild != 7 || resp.EncryptionMode != "encrypt_req" ||
		!resp.HasFedAuthRequired || resp.FedAuthRequired != 1 || !resp.HasNonce ||
		len(resp.UnknownTokens) != 1 || resp.UnknownTokens[0] != 0x42 || resp.PacketCount != 2 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestReadPreloginRejectsMalformedAndNonTDS(t *testing.T) {
	valid := buildPreloginPacket([]struct {
		token uint8
		data  []byte
	}{
		{tokenVersion, versionData(13, 0, 6500, 0)},
		{tokenEncryption, []byte{0x00}},
	})

	cases := []struct {
		name string
		wire []byte
	}{
		{"empty", nil},
		{"short header", []byte{0x04, 0x01, 0x00}},
		{"HTTP response", []byte("HTTP/1.1 200 OK\r\n\r\n")},
		{"SSH banner", []byte("SSH-2.0-OpenSSH_9.9\r\n")},
		{"TLS record", []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0}},
		{"invalid status", func() []byte { b := append([]byte(nil), valid...); b[1] = 0x03; return b }()},
		{"nonzero window", func() []byte { b := append([]byte(nil), valid...); b[7] = 0x01; return b }()},
		{"length smaller than header", []byte{0x04, 0x01, 0x00, 0x07, 0x00, 0x00, 0x01, 0x00}},
		{"oversized packet", []byte{0x04, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01, 0x00}},
		{"truncated payload", valid[:len(valid)-1]},
		{"missing terminator", []byte{0x04, 0x01, 0x00, 0x14, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x0d, 0x00, 0x19, 0x64, 0x00, 0x00}},
		{"VERSION not first", buildPreloginPacket([]struct {
			token uint8
			data  []byte
		}{{tokenEncryption, []byte{0x00}}, {tokenVersion, versionData(13, 0, 6500, 0)}})},
		{"wrong VERSION length", buildPreloginPacket([]struct {
			token uint8
			data  []byte
		}{{tokenVersion, []byte{13, 0, 0, 1}}})},
		{"duplicate option", buildPreloginPacket([]struct {
			token uint8
			data  []byte
		}{{tokenVersion, versionData(13, 0, 6500, 0)}, {tokenEncryption, []byte{0x00}}, {tokenEncryption, []byte{0x01}}})},
		{"bad MARS value", buildPreloginPacket([]struct {
			token uint8
			data  []byte
		}{{tokenVersion, versionData(13, 0, 6500, 0)}, {tokenMARS, []byte{0x02}}})},
		{"trailing unreferenced byte", func() []byte {
			b := append([]byte(nil), valid...)
			b = append(b, 0x99)
			binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
			return b
		}()},
		{"overlapping option data", func() []byte {
			p := []byte{
				0x04, 0x01, 0x00, 0x19, 0x00, 0x00, 0x01, 0x00,
				tokenVersion, 0x00, 0x0B, 0x00, 0x06,
				tokenEncryption, 0x00, 0x0B, 0x00, 0x01,
				tokenTerminator,
				13, 0, 0x19, 0x64, 0, 0,
			}
			return p
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if resp, err := ReadPreloginResponse(bytes.NewReader(tc.wire)); err == nil {
				t.Fatalf("expected error, got %+v", resp)
			}
		})
	}
}

func TestFunctionLoopbackPlaintextStopsBeforeLogin7(t *testing.T) {
	reply := buildPreloginPacket([]struct {
		token uint8
		data  []byte
	}{
		{tokenVersion, versionData(13, 0, 6500, 0)},
		{tokenEncryption, []byte{0x03}}, // ENCRYPT_REQ: client must still close without TLS or Login7.
		{tokenInstOpt, []byte{0x00}},
		{tokenThreadID, nil},
		{tokenMARS, []byte{0x00}},
	})

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var connections atomic.Int64
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			serverErr <- err
			return
		}
		connections.Add(1)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		got := make([]byte, len(canonicalPreloginRequest))
		if _, err := io.ReadFull(conn, got); err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(got, PreloginRequest()) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		if _, err := conn.Write(reply); err != nil {
			serverErr <- err
			return
		}
		var trailing [1]byte
		n, err := conn.Read(trailing[:])
		if n != 0 || err != io.EOF {
			serverErr <- io.ErrShortBuffer
			return
		}
		serverErr <- nil
	}()

	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	target := scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open", Service: "ms-sql-s"}
	raw, err := Function(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Function failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server assertion failed: %v", err)
	}
	if connections.Load() != 1 {
		t.Fatalf("connections = %d, want 1", connections.Load())
	}
	res := raw.(map[string]any)
	if res["observation_complete"] != true || res["transport_encrypted"] != false ||
		res["version"] != "13.0.6500" || res["major"] != int64(13) || res["minor"] != int64(0) ||
		res["build"] != int64(6500) || res["subbuild"] != int64(0) ||
		res["encryption_mode"] != "encrypt_req" || res["encryption_code"] != int64(3) ||
		res["instance_validity"] != int64(0) || res["mars"] != false ||
		res["request_bytes"] != int64(47) || res["packet_count"] != int64(1) {
		t.Fatalf("unexpected result: %#v", res)
	}
	if _, err := time.Parse(time.RFC3339, res["observed_at"].(string)); err != nil {
		t.Fatalf("invalid observed_at: %v", err)
	}
}

func TestClientLoopbackTDS8TLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	reply := buildPreloginPacket([]struct {
		token uint8
		data  []byte
	}{
		{tokenVersion, versionData(16, 0, 4335, 0)},
		{tokenEncryption, []byte{0x01}},
		{tokenInstOpt, []byte{0x00}},
	})

	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := make([]byte, len(canonicalPreloginRequest))
		if _, err := io.ReadFull(conn, req); err != nil {
			done <- err
			return
		}
		if _, err := conn.Write(reply); err != nil {
			done <- err
			return
		}
		var b [1]byte
		n, err := conn.Read(b[:])
		if n != 0 || err != io.EOF {
			done <- io.ErrShortBuffer
			return
		}
		done <- nil
	}()

	client, err := New(Options{
		Timeout: 2 * time.Second,
		TLSConfig: func(string) *tls.Config {
			return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	target := scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open", TLS: true}
	raw, err := client.Function(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("TDS 8.0 TLS Function failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server error: %v", err)
	}
	res := raw.(map[string]any)
	if res["transport_encrypted"] != true || res["version"] != "16.0.4335" {
		t.Fatalf("unexpected TLS result: %#v", res)
	}
}

func TestFunctionValidation(t *testing.T) {
	if _, err := New(Options{Timeout: -time.Second}); err == nil {
		t.Fatal("negative timeout accepted")
	}
	valid := scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 1433, Protocol: "tcp"}
	if _, err := Function(nil, valid, nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := Function(context.Background(), valid, []any{"extra"}); err == nil {
		t.Fatal("unexpected argument accepted")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 1433, Protocol: "udp"}, nil); err == nil {
		t.Fatal("UDP target accepted")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 0, Protocol: "tcp"}, nil); err == nil {
		t.Fatal("port 0 target accepted")
	}
}
