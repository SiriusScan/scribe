package smbcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type smbRespOpts struct {
	dialect      uint16
	securityMode uint16
	capabilities uint32
	status       uint32
	secBuf       []byte
	contexts     []rawNegCtx
}

type rawNegCtx struct {
	ctxType uint16
	data    []byte
}

func buildTestNegotiatePayload(opts smbRespOpts) []byte {
	var body bytes.Buffer
	hdr := make([]byte, smb2HeaderLen)
	copy(hdr[0:4], smb2Magic)
	binary.LittleEndian.PutUint16(hdr[4:6], smb2HeaderStructSize)
	binary.LittleEndian.PutUint32(hdr[8:12], opts.status)
	binary.LittleEndian.PutUint16(hdr[12:14], smb2CommandNegotiate)
	binary.LittleEndian.PutUint16(hdr[14:16], 1)
	binary.LittleEndian.PutUint32(hdr[16:20], smb2FlagsServerToRedir)
	binary.LittleEndian.PutUint64(hdr[24:32], 0)

	if opts.status != 0 {
		// MS-SMB2 2.2.2 ERROR response (9 bytes)
		errBody := make([]byte, 9)
		binary.LittleEndian.PutUint16(errBody[0:2], 9)
		body.Write(hdr)
		body.Write(errBody)
		return body.Bytes()
	}

	fixed := make([]byte, 64)
	binary.LittleEndian.PutUint16(fixed[0:2], smb2NegRespStructSize)
	binary.LittleEndian.PutUint16(fixed[2:4], opts.securityMode)
	binary.LittleEndian.PutUint16(fixed[4:6], opts.dialect)
	binary.LittleEndian.PutUint16(fixed[6:8], uint16(len(opts.contexts)))
	binary.LittleEndian.PutUint32(fixed[24:28], opts.capabilities)
	binary.LittleEndian.PutUint32(fixed[28:32], 8388608) // MaxTransactSize
	binary.LittleEndian.PutUint32(fixed[32:36], 8388608) // MaxReadSize
	binary.LittleEndian.PutUint32(fixed[36:40], 8388608) // MaxWriteSize

	secBufOffset := uint16(0)
	if len(opts.secBuf) > 0 {
		secBufOffset = smb2NegRespMinLen
	}
	binary.LittleEndian.PutUint16(fixed[56:58], secBufOffset)
	binary.LittleEndian.PutUint16(fixed[58:60], uint16(len(opts.secBuf)))

	var ctxBuf bytes.Buffer
	ctxOffset := uint32(0)
	if len(opts.contexts) > 0 {
		cur := smb2NegRespMinLen + len(opts.secBuf)
		pad := 0
		if rem := cur % 8; rem != 0 {
			pad = 8 - rem
		}
		ctxOffset = uint32(cur + pad)
		for i, c := range opts.contexts {
			ch := make([]byte, 8)
			binary.LittleEndian.PutUint16(ch[0:2], c.ctxType)
			binary.LittleEndian.PutUint16(ch[2:4], uint16(len(c.data)))
			ctxBuf.Write(ch)
			ctxBuf.Write(c.data)
			if i+1 < len(opts.contexts) {
				if rem := ctxBuf.Len() % 8; rem != 0 {
					ctxBuf.Write(make([]byte, 8-rem))
				}
			}
		}
	}
	binary.LittleEndian.PutUint32(fixed[60:64], ctxOffset)

	body.Write(hdr)
	body.Write(fixed)
	body.Write(opts.secBuf)
	if len(opts.contexts) > 0 {
		if rem := body.Len() % 8; rem != 0 {
			body.Write(make([]byte, 8-rem))
		}
		body.Write(ctxBuf.Bytes())
	}
	return body.Bytes()
}

func frameNetBIOS(payload []byte) []byte {
	out := make([]byte, netbiosHeaderLen+len(payload))
	out[0] = 0x00
	out[1] = byte(len(payload) >> 16)
	out[2] = byte(len(payload) >> 8)
	out[3] = byte(len(payload))
	copy(out[netbiosHeaderLen:], payload)
	return out
}

func preauthCtx(hashAlg uint16) rawNegCtx {
	data := make([]byte, 6+32)
	binary.LittleEndian.PutUint16(data[0:2], 1)
	binary.LittleEndian.PutUint16(data[2:4], 32)
	binary.LittleEndian.PutUint16(data[4:6], hashAlg)
	return rawNegCtx{ctxType: ctxPreauthInteg, data: data}
}

func encCtx(cipherID uint16) rawNegCtx {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint16(data[0:2], 1)
	binary.LittleEndian.PutUint16(data[2:4], cipherID)
	return rawNegCtx{ctxType: ctxEncryptionCaps, data: data}
}

func signCtx(algID uint16) rawNegCtx {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint16(data[0:2], 1)
	binary.LittleEndian.PutUint16(data[2:4], algID)
	return rawNegCtx{ctxType: ctxSigningCaps, data: data}
}

func startLoopbackResponder(t *testing.T, handler func(conn net.Conn, req []byte)) (uint16, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				handler(conn, buf[:n])
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() int { return int(hits.Load()) }
}

func TestLoopbackPreSessionSMB23NegotiateOnly(t *testing.T) {
	var mu sync.Mutex
	var firstReq []byte
	var extraBytes int

	port, hits := startLoopbackResponder(t, func(conn net.Conn, req []byte) {
		mu.Lock()
		firstReq = append([]byte(nil), req...)
		mu.Unlock()
		resp := frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{
			dialect:      dialectSMB311,
			securityMode: smb2SigningEnabled,
			secBuf:       []byte{0x60, 0x04, 0x06, 0x02, 0x2b, 0x06},
			contexts: []rawNegCtx{
				preauthCtx(preauthHashSHA512),
				encCtx(cipherAES128GCM),
				signCtx(signAlgAESGMAC),
			},
		}))
		// Split across two writes to verify framing does not depend on single Read().
		_, _ = conn.Write(resp[:17])
		time.Sleep(10 * time.Millisecond)
		_, _ = conn.Write(resp[17:])
		// Confirm client closes without sending SESSION_SETUP or any second frame.
		tail, _ := io.ReadAll(conn)
		mu.Lock()
		extraBytes = len(tail)
		mu.Unlock()
	})

	target := scribe.Target{Host: "smb.local", IP: "127.0.0.1", Port: port, Protocol: "tcp", State: "open"}
	val, err := Function(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Function: %v", err)
	}
	if hits() != 1 {
		t.Fatalf("hits = %d, want 1", hits())
	}

	// Verify wire request is pure SMB2/3 NEGOTIATE (no SMB1, no SessionSetup).
	mu.Lock()
	req := firstReq
	trailing := extraBytes
	mu.Unlock()
	if trailing != 0 {
		t.Fatalf("client sent %d extra bytes after NEGOTIATE response; want 0", trailing)
	}
	if len(req) < netbiosHeaderLen+smb2HeaderLen+36 || req[0] != 0x00 || !bytes.Equal(req[4:8], smb2Magic) {
		t.Fatalf("request is not Direct TCP SMB2: len=%d prefix=%x", len(req), req[:min(8, len(req))])
	}
	if cmd := binary.LittleEndian.Uint16(req[4+12 : 4+14]); cmd != smb2CommandNegotiate {
		t.Fatalf("request command = 0x%04x, want SMB2_NEGOTIATE (0x0000)", cmd)
	}
	if secMode := binary.LittleEndian.Uint16(req[4+68 : 4+70]); secMode != smb2SigningEnabled {
		t.Fatalf("request securityMode = 0x%04x, want 0x0001", secMode)
	}

	m := val.(map[string]any)
	if m["protocol_valid"] != true || m["observation_complete"] != true || m["truncated"] != false {
		t.Fatalf("unexpected status flags: %#v", m)
	}
	if m["dialect"] != "3.1.1" || m["dialect_revision"] != "0x0311" {
		t.Fatalf("unexpected dialect: %#v", m)
	}
	if m["signing_enabled"] != true || m["signing_required"] != false || m["encryption_capable"] != true {
		t.Fatalf("unexpected signing/encryption: %#v", m)
	}
	if m["preauth_integrity_hash"] != "SHA-512" || m["encryption_cipher"] != "AES-128-GCM" || m["signing_algorithm"] != "AES-GMAC" {
		t.Fatalf("unexpected SMB 3.1.1 context fields: %#v", m)
	}
	if !slices.Equal(m["offered_dialects"].([]string), offeredDialectNames) {
		t.Fatalf("offered_dialects = %#v", m["offered_dialects"])
	}
	if !slices.Equal(m["offered_encryption_ciphers"].([]string), offeredCipherNames) {
		t.Fatalf("offered_encryption_ciphers = %#v", m["offered_encryption_ciphers"])
	}
	if m["encryption_context_present"] != true {
		t.Fatalf("encryption_context_present = %#v", m["encryption_context_present"])
	}
	// Verify full SMB2/3 dialect offer and SMB 3.1.1 encryption context on wire.
	pkt := req[netbiosHeaderLen:]
	if dCount := binary.LittleEndian.Uint16(pkt[66:68]); dCount != uint16(len(offeredDialectCodes)) {
		t.Fatalf("DialectCount = %d, want %d", dCount, len(offeredDialectCodes))
	}
	for i, wantD := range offeredDialectCodes {
		if gotD := binary.LittleEndian.Uint16(pkt[100+2*i : 102+2*i]); gotD != wantD {
			t.Fatalf("dialect[%d] = 0x%04x, want 0x%04x", i, gotD, wantD)
		}
	}
	if caps := binary.LittleEndian.Uint32(pkt[72:76]); caps&smb2GlobalCapEncryption == 0 {
		t.Fatalf("client Capabilities 0x%08x omitted SMB2_GLOBAL_CAP_ENCRYPTION", caps)
	}
	if ctxCount := binary.LittleEndian.Uint16(pkt[96:98]); ctxCount != 2 {
		t.Fatalf("NegotiateContextCount = %d, want 2", ctxCount)
	}
	if ctxType := binary.LittleEndian.Uint16(pkt[160:162]); ctxType != ctxEncryptionCaps {
		t.Fatalf("context[1] type = 0x%04x, want 0x0002", ctxType)
	}
	if cCount := binary.LittleEndian.Uint16(pkt[168:170]); cCount != 4 {
		t.Fatalf("offered CipherCount = %d, want 4", cCount)
	}
}

func TestDialectsAndSigningModes(t *testing.T) {
	cases := []struct {
		name            string
		opts            smbRespOpts
		wantDialect     string
		wantEnabled     bool
		wantRequired    bool
		wantEncCapable  bool
		wantCipher      string
	}{
		{
			name:           "SMB 3.1.1 signing required + enabled",
			opts:           smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled | smb2SigningRequired, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512), encCtx(cipherAES256GCM)}},
			wantDialect:    "3.1.1",
			wantEnabled:    true,
			wantRequired:   true,
			wantEncCapable: true,
			wantCipher:     "AES-256-GCM",
		},
		{
			name:           "SMB 3.1.1 signing required bit alone with CipherId 0",
			opts:           smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningRequired, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512), encCtx(cipherNone)}},
			wantDialect:    "3.1.1",
			wantEnabled:    false,
			wantRequired:   true,
			wantEncCapable: false,
		},
		{
			name:           "SMB 3.1.1 omits encryption context even with GlobalCapEncryption set",
			opts:           smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, capabilities: smb2GlobalCapEncryption, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512)}},
			wantDialect:    "3.1.1",
			wantEnabled:    true,
			wantRequired:   false,
			wantEncCapable: false,
		},
		{
			name:           "SMB 3.0.2 signing optional encryption capable",
			opts:           smbRespOpts{dialect: dialectSMB302, securityMode: smb2SigningEnabled, capabilities: smb2GlobalCapEncryption},
			wantDialect:    "3.0.2",
			wantEnabled:    true,
			wantRequired:   false,
			wantEncCapable: true,
		},
		{
			name:           "SMB 3.0 signing disabled no encryption",
			opts:           smbRespOpts{dialect: dialectSMB300, securityMode: 0, capabilities: 0},
			wantDialect:    "3.0",
			wantEnabled:    false,
			wantRequired:   false,
			wantEncCapable: false,
		},
		{
			name:           "SMB 2.1 signing optional",
			opts:           smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled, capabilities: smb2GlobalCapEncryption},
			wantDialect:    "2.1",
			wantEnabled:    true,
			wantRequired:   false,
			wantEncCapable: false, // SMB 2.1 has no SMB encryption even if capability bit is set
		},
		{
			name:           "SMB 2.0.2 signing required",
			opts:           smbRespOpts{dialect: dialectSMB202, securityMode: smb2SigningEnabled | smb2SigningRequired},
			wantDialect:    "2.0.2",
			wantEnabled:    true,
			wantRequired:   true,
			wantEncCapable: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := DecodeNegotiateResponse(buildTestNegotiatePayload(tc.opts))
			if !res.ProtocolValid || !res.ObservationComplete || res.ErrorCode != "" {
				t.Fatalf("unexpected decode failure: %+v", res)
			}
			if res.Dialect != tc.wantDialect || res.SigningEnabled != tc.wantEnabled || res.SigningRequired != tc.wantRequired || res.EncryptionCapable != tc.wantEncCapable || res.EncryptionCipher != tc.wantCipher {
				t.Fatalf("got %+v", res)
			}
		})
	}
}

func TestMalformedPartialAndNonSMBResponses(t *testing.T) {
	wireCases := []struct {
		name      string
		wire      []byte
		wantCode  string
		wantTrunc bool
		wantProto bool
	}{
		{name: "empty EOF", wire: nil, wantCode: "empty_response"},
		{name: "truncated NetBIOS header", wire: []byte{0x00, 0x00}, wantCode: "truncated_netbios_header", wantTrunc: true},
		{name: "HTTP banner", wire: []byte("HTTP/1.1 200 OK\r\n\r\n"), wantCode: "invalid_netbios_header"},
		{name: "SSH banner", wire: []byte("SSH-2.0-OpenSSH_9.6\r\n"), wantCode: "invalid_netbios_header"},
		{name: "empty frame length", wire: []byte{0x00, 0x00, 0x00, 0x00}, wantCode: "empty_frame"},
		{name: "oversized frame", wire: []byte{0x00, 0x02, 0x00, 0x00}, wantCode: "frame_too_large", wantTrunc: true},
		{name: "truncated body", wire: frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled}))[:70], wantCode: "truncated_response", wantTrunc: true},
		{name: "unexpected SMB1 response", wire: frameNetBIOS(append([]byte{0xFF, 'S', 'M', 'B'}, make([]byte, 64)...)), wantCode: "unexpected_smb1_response"},
		{name: "non-SMB payload in NetBIOS frame", wire: frameNetBIOS([]byte("NOT_SMB_PAYLOAD_AT_ALL_12345")), wantCode: "not_smb2_protocol"},
		{name: "SMB2 error status", wire: frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{status: 0xC00000BB})), wantCode: "smb2_error_status", wantProto: true},
		{name: "SMB 3.1.1 missing preauth context", wire: frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, contexts: []rawNegCtx{encCtx(cipherAES128GCM)}})), wantCode: "missing_preauth_integrity_context", wantProto: true},
		{name: "wildcard 0x02FF dialect rejected", wire: frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB2Wild, securityMode: smb2SigningEnabled})), wantCode: "unexpected_wildcard_dialect", wantProto: true},
		{name: "undefined SecurityMode bits rejected", wire: frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: 0x0004})), wantCode: "invalid_security_mode", wantProto: true},
	}

	for _, tc := range wireCases {
		t.Run(tc.name, func(t *testing.T) {
			port, _ := startLoopbackResponder(t, func(conn net.Conn, _ []byte) {
				if len(tc.wire) > 0 {
					_, _ = conn.Write(tc.wire)
				}
			})
			val, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp"}, nil)
			if err != nil {
				t.Fatalf("unexpected transport error: %v", err)
			}
			m := val.(map[string]any)
			if m["observation_complete"] != false || m["error_code"] != tc.wantCode || m["truncated"] != tc.wantTrunc || m["protocol_valid"] != tc.wantProto {
				t.Fatalf("got %#v, want code=%q trunc=%v proto=%v", m, tc.wantCode, tc.wantTrunc, tc.wantProto)
			}
		})
	}
}

func TestDecodeEdgeCases(t *testing.T) {
	// Security buffer pointing past payload end
	p := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled, secBuf: []byte{1, 2, 3, 4}})
	if res := DecodeNegotiateResponse(p[:len(p)-2]); res.ObservationComplete || !res.Truncated || res.ErrorCode != "truncated_security_buffer" {
		t.Fatalf("truncated secBuf = %+v", res)
	}

	// Wrong StructureSize in body
	badStruct := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled})
	binary.LittleEndian.PutUint16(badStruct[64:66], 64)
	if res := DecodeNegotiateResponse(badStruct); res.ObservationComplete || res.ErrorCode != "invalid_negotiate_structure_size" {
		t.Fatalf("bad struct size = %+v", res)
	}

	// Missing SMB2_FLAGS_SERVER_TO_REDIR
	noRespFlag := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled})
	binary.LittleEndian.PutUint32(noRespFlag[16:20], 0)
	if res := DecodeNegotiateResponse(noRespFlag); res.ObservationComplete || res.ErrorCode != "missing_response_flag" {
		t.Fatalf("missing response flag = %+v", res)
	}

	// Mismatched MessageId
	badMsgID := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB210, securityMode: smb2SigningEnabled})
	binary.LittleEndian.PutUint64(badMsgID[24:32], 7)
	if res := DecodeNegotiateResponse(badMsgID); res.ObservationComplete || res.ErrorCode != "message_id_mismatch" {
		t.Fatalf("bad msg id = %+v", res)
	}

	// Truncated SMB 3.1.1 context
	p311 := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512)}})
	if res := DecodeNegotiateResponse(p311[:len(p311)-5]); res.ObservationComplete || !res.Truncated || res.ErrorCode != "truncated_negotiate_context" {
		t.Fatalf("truncated 3.1.1 ctx = %+v", res)
	}

	// Distinguish SMB 3.1.1 CipherId=0 (context present) vs omitted encryption context
	pNone := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512), encCtx(cipherNone)}})
	if res := DecodeNegotiateResponse(pNone); !res.ObservationComplete || res.EncryptionCapable || !res.EncryptionContextPresent {
		t.Fatalf("3.1.1 cipherNone = %+v", res)
	}
	pOmitted := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, capabilities: smb2GlobalCapEncryption, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512)}})
	if res := DecodeNegotiateResponse(pOmitted); !res.ObservationComplete || res.EncryptionCapable || res.EncryptionContextPresent {
		t.Fatalf("3.1.1 omitted enc ctx = %+v", res)
	}

	// Trailing bytes in SMB 3.1.1 encryption context rejected
	badEnc := rawNegCtx{ctxType: ctxEncryptionCaps, data: []byte{1, 0, 2, 0, 0, 0}}
	pBadEnc := buildTestNegotiatePayload(smbRespOpts{dialect: dialectSMB311, securityMode: smb2SigningEnabled, contexts: []rawNegCtx{preauthCtx(preauthHashSHA512), badEnc}})
	if res := DecodeNegotiateResponse(pBadEnc); res.ObservationComplete || res.ErrorCode != "invalid_encryption_context" {
		t.Fatalf("bad enc ctx = %+v", res)
	}
}

func TestInputValidationAndLuaIntegration(t *testing.T) {
	if _, err := New(Options{Timeout: -time.Second}); err == nil {
		t.Fatal("negative timeout accepted")
	}
	if _, err := New(Options{MaxReadBytes: 64}); err == nil {
		t.Fatal("too-small max read bytes accepted")
	}
	if _, err := New(Options{MaxReadBytes: MaxReadBytesLimit + 1}); err == nil {
		t.Fatal("too-large max read bytes accepted")
	}

	baseTarget := scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 445, Protocol: "tcp"}
	if _, err := Function(context.Background(), baseTarget, []any{"unexpected"}); err == nil {
		t.Fatal("arguments accepted")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 445, Protocol: "udp"}, nil); err == nil {
		t.Fatal("UDP target accepted")
	}
	if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 445, Protocol: "tcp", TLS: true}, nil); err == nil {
		t.Fatal("TLS target accepted")
	}

	port, _ := startLoopbackResponder(t, func(conn net.Conn, _ []byte) {
		_, _ = conn.Write(frameNetBIOS(buildTestNegotiatePayload(smbRespOpts{
			dialect:      dialectSMB311,
			securityMode: smb2SigningEnabled,
			contexts:     []rawNegCtx{preauthCtx(preauthHashSHA512), encCtx(cipherAES128GCM)},
		})))
	})

	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 5_000_000, Memory: 16 << 20, Timeout: 5 * time.Second},
		Functions: map[string]scribe.Function{"smb.negotiate": Function},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.Execute(context.Background(), scribe.Task{
		Script: scribe.Script{
			ID:      "smb-test",
			Dialect: scribe.Sirius,
			Source: []byte(`return {
				api_version = 1,
				action = function()
					local r = sirius.call("smb.negotiate")
					return {
						verdict = "vulnerable",
						data = {
							dialect = r.dialect,
							signing_required = r.signing_required,
							encryption_capable = r.encryption_capable,
							observation_complete = r.observation_complete,
						},
					}
				end,
			}`),
		},
		Target:       scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: "tcp"},
		Capabilities: []string{"smb.negotiate"},
	})
	if err != nil {
		t.Fatalf("lua execute: %v", err)
	}
	data := out.Data.(map[string]any)
	if data["dialect"] != "3.1.1" || data["signing_required"] != false || data["encryption_capable"] != true || data["observation_complete"] != true {
		t.Fatalf("lua data = %#v", data)
	}
}
