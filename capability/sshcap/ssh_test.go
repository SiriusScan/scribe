package sshcap

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
	"golang.org/x/crypto/ssh"
)

func startSSHServer(t *testing.T, cfg *ssh.ServerConfig) (string, uint16, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sc, _, _, err := ssh.NewServerConn(conn, cfg)
				if err == nil && sc != nil {
					_ = sc.Close()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), &conns
}

func startRawServer(t *testing.T, handler func(net.Conn)) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func buildSSHPacket(payload []byte) []byte {
	// RFC 4253 section 6: total length = 4 + 1 + len(payload) + padLen, multiple of 8, padLen >= 4.
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[0:4], pktLen)
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	return buf
}

func readSSHPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := int(hdr[4])
	if pktLen < 2 || pktLen > maxPacketBytes {
		return nil, errors.New("invalid packet length")
	}
	rest := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	payloadLen := int(pktLen) - 1 - padLen
	if payloadLen <= 0 {
		return nil, errors.New("invalid payload length")
	}
	return rest[:payloadLen], nil
}

func readLine(r io.Reader) ([]byte, error) {
	var out []byte
	var b [1]byte
	for len(out) < 512 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return bytes.TrimSuffix(out, []byte{'\r'}), nil
		}
		out = append(out, b[0])
	}
	return nil, errors.New("line too long")
}

func buildKexInitPayload(kex, hostKey, c2sCipher, s2cCipher, c2sMAC, s2cMAC []string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(msgKexInit)
	buf.Write(make([]byte, 16)) // cookie
	writeList := func(items []string) {
		var joined bytes.Buffer
		for i, item := range items {
			if i > 0 {
				joined.WriteByte(',')
			}
			joined.WriteString(item)
		}
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(joined.Len()))
		buf.Write(l[:])
		buf.Write(joined.Bytes())
	}
	writeList(kex)
	writeList(hostKey)
	writeList(c2sCipher)
	writeList(s2cCipher)
	writeList(c2sMAC)
	writeList(s2cMAC)
	writeList([]string{"none"})
	writeList([]string{"none"})
	writeList(nil)
	writeList(nil)
	buf.WriteByte(0)             // first_kex_packet_follows
	buf.Write([]byte{0, 0, 0, 0}) // reserved
	return buf.Bytes()
}

func appendSSHString(b []byte, s []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	b = append(b, l[:]...)
	return append(b, s...)
}

func appendSSHMPInt(b []byte, v []byte) []byte {
	n := new(big.Int).SetBytes(v)
	raw := n.Bytes()
	if len(raw) > 0 && raw[0]&0x80 != 0 {
		raw = append([]byte{0}, raw...)
	}
	return appendSSHString(b, raw)
}

// serveCurve25519NoStrictKEX runs a real RFC 4253 SSHv2 server handshake with
// custom banner/KEXINIT (allowing strict KEX omission) and real curve25519-sha256
// KEX + signed host key reply so golang.org/x/crypto/ssh completes verification.
func serveCurve25519NoStrictKEX(conn net.Conn, serverBanner string, kexPayload []byte, signer ssh.AlgorithmSigner, sigAlgo string, preKexIgnore bool) {
	_, _ = conn.Write([]byte(serverBanner + "\r\n"))
	clientBanner, err := readLine(conn)
	if err != nil {
		return
	}
	if preKexIgnore {
		_, _ = conn.Write(buildSSHPacket([]byte{msgIgnore, 0, 0, 0, 0}))
	}
	_, _ = conn.Write(buildSSHPacket(kexPayload))

	clientKexInit, err := readSSHPacket(conn)
	if err != nil || len(clientKexInit) == 0 || clientKexInit[0] != msgKexInit {
		return
	}
	ecdhInit, err := readSSHPacket(conn)
	if err != nil || len(ecdhInit) < 5 || ecdhInit[0] != 30 { // SSH_MSG_KEX_ECDH_INIT
		return
	}
	qLen := int(binary.BigEndian.Uint32(ecdhInit[1:5]))
	if 5+qLen > len(ecdhInit) {
		return
	}
	clientPubBytes := ecdhInit[5 : 5+qLen]
	clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
	if err != nil {
		return
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	sharedSecret, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return
	}
	serverPubBytes := serverPriv.PublicKey().Bytes()
	hostKeyBlob := signer.PublicKey().Marshal()

	// Exchange hash H per RFC 8731 / RFC 5656.
	var hashInput []byte
	hashInput = appendSSHString(hashInput, clientBanner)
	hashInput = appendSSHString(hashInput, []byte(serverBanner))
	hashInput = appendSSHString(hashInput, clientKexInit)
	hashInput = appendSSHString(hashInput, kexPayload)
	hashInput = appendSSHString(hashInput, hostKeyBlob)
	hashInput = appendSSHString(hashInput, clientPubBytes)
	hashInput = appendSSHString(hashInput, serverPubBytes)
	hashInput = appendSSHMPInt(hashInput, sharedSecret)
	digest := sha256.Sum256(hashInput)

	sig, err := signer.SignWithAlgorithm(rand.Reader, digest[:], sigAlgo)
	if err != nil {
		return
	}
	sigBlob := ssh.Marshal(sig)

	reply := []byte{31} // SSH_MSG_KEX_ECDH_REPLY
	reply = appendSSHString(reply, hostKeyBlob)
	reply = appendSSHString(reply, serverPubBytes)
	reply = appendSSHString(reply, sigBlob)
	_, _ = conn.Write(buildSSHPacket(reply))
	_, _ = conn.Write(buildSSHPacket([]byte{21})) // SSH_MSG_NEWKEYS
}

func anySliceToStrings(t *testing.T, v any) []string {
	t.Helper()
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%#v)", v, v)
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string at %d, got %T", i, item)
		}
		out[i] = s
	}
	return out
}

func TestHardenedRSA2048AndZeroAuth(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	baseSigner, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	// Advertise RSA/SHA-2 ONLY (not ssh-rsa SHA-1).
	rsaSHA2Signer, err := ssh.NewSignerWithAlgorithms(baseSigner.(ssh.AlgorithmSigner), []string{
		ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
	})
	if err != nil {
		t.Fatal(err)
	}

	var authCalls atomic.Int32
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{"curve25519-sha256"},
			Ciphers:      []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com"},
		},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			authCalls.Add(1)
			return nil, errors.New("auth forbidden")
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			authCalls.Add(1)
			return nil, errors.New("auth forbidden")
		},
	}
	cfg.AddHostKey(rsaSHA2Signer)

	ip, port, conns := startSSHServer(t, cfg)
	raw, err := Function(context.Background(), scribe.Target{Host: "ssh.example.test", IP: ip, Port: port, Protocol: "tcp"}, nil)
	if err != nil {
		t.Fatalf("Function error: %v", err)
	}
	if authCalls.Load() != 0 {
		t.Fatalf("auth callbacks invoked %d times, want 0", authCalls.Load())
	}
	if conns.Load() != 1 {
		t.Fatalf("connections = %d, want 1", conns.Load())
	}

	obs := raw.(map[string]any)
	if obs["banner_observed"] != true || obs["protocol_version"] != "2.0" {
		t.Fatalf("banner = %#v", obs)
	}
	if obs["kexinit_complete"] != true || obs["kex_completed"] != true {
		t.Fatalf("kex state = %#v", obs)
	}
	strict := obs["strict_kex"].(map[string]any)
	if strict["negotiated"] != true || strict["server_offered"] != true || strict["client_offered"] != true {
		t.Fatalf("strict_kex = %#v", strict)
	}
	offer := obs["server_offer"].(map[string]any)
	hostAlgos := anySliceToStrings(t, offer["server_host_key_algorithms"])
	if slices.Contains(hostAlgos, "ssh-rsa") {
		t.Fatalf("server_host_key_algorithms unexpectedly contains ssh-rsa: %v", hostAlgos)
	}
	if !slices.Contains(hostAlgos, "rsa-sha2-256") {
		t.Fatalf("server_host_key_algorithms missing rsa-sha2-256: %v", hostAlgos)
	}
	neg := obs["negotiated"].(map[string]any)
	if neg["cipher_c2s"] != "chacha20-poly1305@openssh.com" || neg["host_key_algorithm"] != "rsa-sha2-256" {
		t.Fatalf("negotiated = %#v", neg)
	}
	if _, hasMAC := neg["mac_c2s"]; hasMAC {
		t.Fatalf("AEAD cipher should omit negotiated mac_c2s: %#v", neg)
	}
	hk := obs["host_key"].(map[string]any)
	if hk["exchanged"] != true || hk["key_type"] != "ssh-rsa" || hk["signature_algorithm"] != "rsa-sha2-256" || hk["key_bits"] != int64(2048) {
		t.Fatalf("host_key = %#v", hk)
	}
}

func TestShortRSA1024AndKeyTypes(t *testing.T) {
	t.Run("rsa-1024", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		ip, port, _ := startSSHServer(t, cfg)
		raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hk := raw.(map[string]any)["host_key"].(map[string]any)
		if hk["key_type"] != "ssh-rsa" || hk["key_bits"] != int64(1024) {
			t.Fatalf("host_key = %#v", hk)
		}
	})

	t.Run("ed25519", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		ip, port, _ := startSSHServer(t, cfg)
		raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hk := raw.(map[string]any)["host_key"].(map[string]any)
		if hk["key_type"] != "ssh-ed25519" || hk["key_bits"] != int64(256) {
			t.Fatalf("host_key = %#v", hk)
		}
	})

	t.Run("ecdsa-p256", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		ip, port, _ := startSSHServer(t, cfg)
		raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hk := raw.(map[string]any)["host_key"].(map[string]any)
		if hk["key_type"] != "ecdsa-sha2-nistp256" || hk["key_bits"] != int64(256) {
			t.Fatalf("host_key = %#v", hk)
		}
	})
}

func TestTerrapinUnmitigatedAndPreKexIgnore(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	algSigner := signer.(ssh.AlgorithmSigner)

	t.Run("no-strict-kex-chacha20", func(t *testing.T) {
		kexPayload := buildKexInitPayload(
			[]string{"curve25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
			[]string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
			[]string{"hmac-sha2-256"},
			[]string{"hmac-sha2-256"},
		)
		ip, port := startRawServer(t, func(c net.Conn) {
			serveCurve25519NoStrictKEX(c, "SSH-2.0-LabSSH_1.0", kexPayload, algSigner, ssh.KeyAlgoED25519, false)
		})
		raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		obs := raw.(map[string]any)
		if obs["kexinit_complete"] != true || obs["kex_completed"] != true {
			t.Fatalf("obs = %#v", obs)
		}
		strict := obs["strict_kex"].(map[string]any)
		if strict["server_offered"] != false || strict["negotiated"] != false {
			t.Fatalf("strict_kex = %#v", strict)
		}
		neg := obs["negotiated"].(map[string]any)
		if neg["cipher_c2s"] != "chacha20-poly1305@openssh.com" {
			t.Fatalf("negotiated = %#v", neg)
		}
	})

	t.Run("ignore-before-kexinit-disables-strict-kex", func(t *testing.T) {
		kexPayload := buildKexInitPayload(
			[]string{"curve25519-sha256", kexStrictServer},
			[]string{"ssh-ed25519"},
			[]string{"chacha20-poly1305@openssh.com"},
			[]string{"chacha20-poly1305@openssh.com"},
			[]string{"hmac-sha2-256"},
			[]string{"hmac-sha2-256"},
		)
		ip, port := startRawServer(t, func(c net.Conn) {
			serveCurve25519NoStrictKEX(c, "SSH-2.0-LabSSH_1.0", kexPayload, algSigner, ssh.KeyAlgoED25519, true)
		})
		raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		obs := raw.(map[string]any)
		if obs["first_packet_kexinit"] != false {
			t.Fatalf("expected first_packet_kexinit=false, got %#v", obs)
		}
		strict := obs["strict_kex"].(map[string]any)
		if strict["server_offered"] != true || strict["negotiated"] != false {
			t.Fatalf("expected server_offered=true negotiated=false, got %#v", strict)
		}
	})
}

func TestLegacyUnnegotiableOfferStillCaptured(t *testing.T) {
	kexPayload := buildKexInitPayload(
		[]string{"diffie-hellman-group1-sha1"},
		[]string{"ssh-dss"},
		[]string{"arcfour", "none"},
		[]string{"aes128-cbc"},
		[]string{"hmac-md5"},
		[]string{"hmac-sha1-96"},
	)
	ip, port := startRawServer(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-1.99-LegacySSH_1.0\r\n"))
		_, _ = readLine(c)
		_, _ = c.Write(buildSSHPacket(kexPayload))
		_, _ = readSSHPacket(c)
	})
	raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obs := raw.(map[string]any)
	if obs["protocol_version"] != "1.99" || obs["dual_version_hint"] != true {
		t.Fatalf("version = %#v", obs)
	}
	if obs["kexinit_complete"] != true || obs["kex_completed"] != false {
		t.Fatalf("kex state = %#v", obs)
	}
	if _, hasNeg := obs["negotiated"]; hasNeg {
		t.Fatalf("expected no negotiated map when no common cipher exists: %#v", obs["negotiated"])
	}
	if _, hasKey := obs["host_key"]; hasKey {
		t.Fatalf("expected no host_key when KEX failed: %#v", obs["host_key"])
	}
	offer := obs["server_offer"].(map[string]any)
	if !slices.Equal(anySliceToStrings(t, offer["encryption_c2s"]), []string{"arcfour", "none"}) {
		t.Fatalf("encryption_c2s = %#v", offer["encryption_c2s"])
	}
	if !slices.Equal(anySliceToStrings(t, offer["encryption_s2c"]), []string{"aes128-cbc"}) {
		t.Fatalf("encryption_s2c = %#v", offer["encryption_s2c"])
	}
	if !slices.Equal(anySliceToStrings(t, offer["mac_c2s"]), []string{"hmac-md5"}) {
		t.Fatalf("mac_c2s = %#v", offer["mac_c2s"])
	}
	if !slices.Equal(anySliceToStrings(t, offer["mac_s2c"]), []string{"hmac-sha1-96"}) {
		t.Fatalf("mac_s2c = %#v", offer["mac_s2c"])
	}
	if !slices.Equal(anySliceToStrings(t, offer["server_host_key_algorithms"]), []string{"ssh-dss"}) {
		t.Fatalf("host keys = %#v", offer["server_host_key_algorithms"])
	}
}

func TestMalformedAndNonSSHResponses(t *testing.T) {
	cases := []struct {
		name      string
		payload   []byte
		wantCode  string
		wantProto string
	}{
		{
			name:     "http-not-ssh",
			payload:  []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
			wantCode: "not_ssh",
		},
		{
			name:      "ssh1-only-banner",
			payload:   []byte("SSH-1.5-OldSSH_1.2\r\n"),
			wantCode:  "unsupported_protocol_version",
			wantProto: "1.5",
		},
		{
			name:      "truncated-kexinit",
			payload:   append([]byte("SSH-2.0-Truncated\r\n"), []byte{0, 0, 0, 100, 6, msgKexInit, 1, 2, 3}...),
			wantCode:  "incomplete_kexinit",
			wantProto: "2.0",
		},
		{
			name:      "malformed-kexinit-trailing",
			payload:   append([]byte("SSH-2.0-Malformed\r\n"), buildSSHPacket(append(buildKexInitPayload([]string{"curve25519-sha256"}, []string{"ssh-ed25519"}, []string{"aes128-ctr"}, []string{"aes128-ctr"}, []string{"hmac-sha2-256"}, []string{"hmac-sha2-256"}), 0x42))...),
			wantCode:  "malformed_kexinit",
			wantProto: "2.0",
		},
		{
			name:      "malformed-kexinit-empty-ciphers",
			payload:   append([]byte("SSH-2.0-EmptyCiphers\r\n"), buildSSHPacket(buildKexInitPayload([]string{"curve25519-sha256"}, []string{"ssh-ed25519"}, nil, nil, []string{"hmac-sha2-256"}, []string{"hmac-sha2-256"}))...),
			wantCode:  "malformed_kexinit",
			wantProto: "2.0",
		},
		{
			name:     "immediate-eof",
			payload:  nil,
			wantCode: "eof",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, port := startRawServer(t, func(c net.Conn) {
				if len(tc.payload) > 0 {
					_, _ = c.Write(tc.payload)
				}
				if tcpConn, ok := c.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(c, 4096))
			})
			raw, err := Function(context.Background(), scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, nil)
			if err != nil {
				t.Fatalf("unexpected transport error: %v", err)
			}
			obs := raw.(map[string]any)
			if obs["kexinit_complete"] != false || obs["kex_completed"] != false {
				t.Fatalf("expected incomplete observation, got %#v", obs)
			}
			if obs["error_code"] != tc.wantCode {
				t.Fatalf("error_code = %v, want %q (obs=%#v)", obs["error_code"], tc.wantCode, obs)
			}
			if tc.wantProto != "" && obs["protocol_version"] != tc.wantProto {
				t.Fatalf("protocol_version = %v, want %q", obs["protocol_version"], tc.wantProto)
			}
		})
	}
}

func TestValidationAndLuaIntegration(t *testing.T) {
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 22, Protocol: "udp"}, nil); err == nil {
		t.Fatal("expected UDP target error")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 22, Protocol: "tcp", TLS: true}, nil); err == nil {
		t.Fatal("expected TLS target error")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 22, Protocol: "tcp"}, []any{"unexpected"}); err == nil {
		t.Fatal("expected argument rejection error")
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ip, port, _ := startSSHServer(t, cfg)

	rt, err := lua54.NewNative(lua54.Options{
		Functions: map[string]scribe.Function{"ssh.handshake": Function},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := scribe.New(scribe.Options{ScriptTimeout: 5 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := scribe.Task{
		Target:       scribe.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"},
		Capabilities: []string{"ssh.handshake"},
		Script: scribe.Script{
			ID:      "ssh-cap-test",
			Dialect: scribe.Sirius,
			Source: []byte(`return {
				api_version = 1,
				action = function()
					local obs = sirius.call("ssh.handshake")
					return {
						verdict = "unknown",
						data = {
							proto = obs.protocol_version,
							kexinit = obs.kexinit_complete,
							completed = obs.kex_completed,
							key_type = obs.host_key.key_type,
							key_bits = obs.host_key.key_bits,
							strict = obs.strict_kex.negotiated,
						},
					}
				end,
			}`),
		},
	}
	var got scribe.Result
	if err := engine.Run(context.Background(), []scribe.Task{task}, func(r scribe.Result) error {
		got = r
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got.Status != scribe.Completed {
		t.Fatalf("status=%v err=%q", got.Status, got.Error)
	}
	data := got.Output.Data.(map[string]any)
	if data["proto"] != "2.0" || data["kexinit"] != true || data["completed"] != true || data["key_type"] != "ssh-ed25519" || data["key_bits"] != int64(256) || data["strict"] != true {
		t.Fatalf("lua data = %#v", data)
	}
}
