// Package smbcap provides bounded, zero-authentication SMB2/3 pre-session
// NEGOTIATE acquisition and strict MS-SMB2 response decoding.
package smbcap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	// DefaultTimeout bounds one SMB2/3 pre-session NEGOTIATE exchange.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxReadBytes caps the Direct TCP NetBIOS frame payload size.
	DefaultMaxReadBytes int64 = 64 << 10
	// MaxReadBytesLimit is the hard upper bound for Options.MaxReadBytes.
	MaxReadBytesLimit int64 = 256 << 10

	minReadBytes       int64 = 256
	netbiosHeaderLen         = 4
	smb2HeaderLen            = 64
	smb2NegRespMinLen        = smb2HeaderLen + 64
	maxNegotiateCtxs         = 32

	smb2HeaderStructSize  uint16 = 64
	smb2NegReqStructSize  uint16 = 36
	smb2NegRespStructSize uint16 = 65

	smb2CommandNegotiate uint16 = 0x0000

	smb2FlagsServerToRedir uint32 = 0x00000001
	smb2FlagsAsyncCommand  uint32 = 0x00000002

	smb2SigningEnabled  uint16 = 0x0001
	smb2SigningRequired uint16 = 0x0002
	smb2SecurityMask    uint16 = smb2SigningEnabled | smb2SigningRequired

	smb2GlobalCapEncryption uint32 = 0x00000040
	// Standard SMB 3.x client capability flags offered in NEGOTIATE:
	// DFS | LEASING | LARGE_MTU | MULTI_CHANNEL | PERSISTENT_HANDLES | DIRECTORY_LEASING | ENCRYPTION.
	smb2ClientCapabilities uint32 = 0x0000007F

	dialectSMB202      uint16 = 0x0202
	dialectSMB210      uint16 = 0x0210
	dialectSMB300      uint16 = 0x0300
	dialectSMB302      uint16 = 0x0302
	dialectSMB311      uint16 = 0x0311
	dialectSMB2Wild    uint16 = 0x02FF
	ctxPreauthInteg    uint16 = 0x0001
	ctxEncryptionCaps  uint16 = 0x0002
	ctxSigningCaps     uint16 = 0x0008
	preauthHashSHA512  uint16 = 0x0001
	cipherNone         uint16 = 0x0000
	cipherAES128CCM    uint16 = 0x0001
	cipherAES128GCM    uint16 = 0x0002
	cipherAES256CCM    uint16 = 0x0003
	cipherAES256GCM    uint16 = 0x0004
	signAlgHMACSHA256  uint16 = 0x0000
	signAlgAESCMAC     uint16 = 0x0001
	signAlgAESGMAC     uint16 = 0x0002
)

var (
	smb1Magic = []byte{0xFF, 'S', 'M', 'B'}
	smb2Magic = []byte{0xFE, 'S', 'M', 'B'}

	offeredDialectCodes = []uint16{
		dialectSMB202,
		dialectSMB210,
		dialectSMB300,
		dialectSMB302,
		dialectSMB311,
	}

	offeredDialectNames = []string{
		"2.0.2",
		"2.1",
		"3.0",
		"3.0.2",
		"3.1.1",
	}

	offeredCipherNames = []string{
		"AES-128-GCM",
		"AES-128-CCM",
		"AES-256-GCM",
		"AES-256-CCM",
	}
)

// Options configures bounded SMB2/3 pre-session NEGOTIATE acquisition. Zero
// fields use finite defaults.
type Options struct {
	// Timeout bounds the complete exchange; zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxReadBytes caps the Direct TCP frame payload; zero uses DefaultMaxReadBytes.
	MaxReadBytes int64
}

// Client performs one pre-session SMB2/3 NEGOTIATE exchange against the task's
// explicitly selected plaintext TCP endpoint and immediately closes the
// connection. It never sends SMB1 probes, SESSION_SETUP, credentials,
// TREE_CONNECT, or secondary requests.
type Client struct {
	timeout      time.Duration
	maxReadBytes int64
}

// New creates a Client with validated finite limits.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("SMB timeout must be positive")
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.MaxReadBytes < 0 || (options.MaxReadBytes > 0 && (options.MaxReadBytes < minReadBytes || options.MaxReadBytes > MaxReadBytesLimit)) {
		return nil, fmt.Errorf("SMB max read bytes must be between %d and %d", minReadBytes, MaxReadBytesLimit)
	}
	if options.MaxReadBytes == 0 {
		options.MaxReadBytes = DefaultMaxReadBytes
	}
	return &Client{
		timeout:      options.Timeout,
		maxReadBytes: options.MaxReadBytes,
	}, nil
}

// Result summarizes a decoded MS-SMB2 pre-session NEGOTIATE response.
type Result struct {
	ProtocolValid            bool
	ObservationComplete      bool
	Truncated                bool
	Dialect                  string
	DialectRevision          string
	SigningEnabled           bool
	SigningRequired          bool
	EncryptionCapable        bool
	EncryptionContextPresent bool
	PreauthIntegrityHash     string
	EncryptionCipher         string
	SigningAlgorithm         string
	StatusCode               uint32
	OfferedDialects          []string
	OfferedEncryptionCiphers []string
	ErrorCode                string
	BytesRead                int64
}

var defaultClient = &Client{
	timeout:      DefaultTimeout,
	maxReadBytes: DefaultMaxReadBytes,
}

// Function implements scribe.Function for the "smb.negotiate" capability using
// default finite limits. It accepts no arguments.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	return defaultClient.Function(ctx, target, args)
}

// Function dials the explicitly selected plaintext TCP endpoint, sends one
// ordinary pre-session SMB2/3 NEGOTIATE request, strictly decodes the single
// response frame, and closes the socket before any session setup.
func (c *Client) Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("explicit TCP endpoint required")
	}
	if target.TLS {
		return nil, fmt.Errorf("smb.negotiate requires a plaintext Direct TCP endpoint")
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("smb.negotiate accepts no arguments")
	}

	frame, err := buildNegotiateFrame()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	dialHost := target.Host
	if target.IP != "" {
		dialHost = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	if err := writeAll(conn, frame); err != nil {
		return nil, err
	}

	var nbHeader [netbiosHeaderLen]byte
	n, err := io.ReadFull(conn, nbHeader[:])
	if err != nil {
		if errors.Is(err, io.EOF) {
			return resultToMap(Result{
				OfferedDialects:          offeredDialectsCopy(),
				OfferedEncryptionCiphers: offeredCiphersCopy(),
				ErrorCode:                "empty_response",
				BytesRead:                int64(n),
			}), nil
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return resultToMap(Result{
				Truncated:                true,
				OfferedDialects:          offeredDialectsCopy(),
				OfferedEncryptionCiphers: offeredCiphersCopy(),
				ErrorCode:                "truncated_netbios_header",
				BytesRead:                int64(n),
			}), nil
		}
		return nil, err
	}
	if nbHeader[0] != 0x00 {
		return resultToMap(Result{
			OfferedDialects:          offeredDialectsCopy(),
			OfferedEncryptionCiphers: offeredCiphersCopy(),
			ErrorCode:                "invalid_netbios_header",
			BytesRead:                int64(netbiosHeaderLen),
		}), nil
	}
	frameLen := int(nbHeader[1])<<16 | int(nbHeader[2])<<8 | int(nbHeader[3])
	if frameLen == 0 {
		return resultToMap(Result{
			OfferedDialects:          offeredDialectsCopy(),
			OfferedEncryptionCiphers: offeredCiphersCopy(),
			ErrorCode:                "empty_frame",
			BytesRead:                int64(netbiosHeaderLen),
		}), nil
	}
	if int64(frameLen) > c.maxReadBytes {
		return resultToMap(Result{
			Truncated:                true,
			OfferedDialects:          offeredDialectsCopy(),
			OfferedEncryptionCiphers: offeredCiphersCopy(),
			ErrorCode:                "frame_too_large",
			BytesRead:                int64(netbiosHeaderLen),
		}), nil
	}

	payload := make([]byte, frameLen)
	n, err = io.ReadFull(conn, payload)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return resultToMap(Result{
				Truncated:                true,
				OfferedDialects:          offeredDialectsCopy(),
				OfferedEncryptionCiphers: offeredCiphersCopy(),
				ErrorCode:                "truncated_response",
				BytesRead:                int64(netbiosHeaderLen + n),
			}), nil
		}
		return nil, err
	}

	res := DecodeNegotiateResponse(payload)
	res.BytesRead = int64(netbiosHeaderLen + frameLen)
	return resultToMap(res), nil
}

// DecodeNegotiateResponse strictly decodes a single SMB2/3 NEGOTIATE response
// payload (excluding the 4-byte Direct TCP NetBIOS Session Service header).
func DecodeNegotiateResponse(payload []byte) Result {
	res := Result{
		OfferedDialects:          offeredDialectsCopy(),
		OfferedEncryptionCiphers: offeredCiphersCopy(),
		BytesRead:                int64(len(payload)),
	}
	if len(payload) < 4 {
		res.Truncated = true
		res.ErrorCode = "truncated_smb2_header"
		return res
	}
	if bytes.Equal(payload[:4], smb1Magic) {
		res.ErrorCode = "unexpected_smb1_response"
		return res
	}
	if !bytes.Equal(payload[:4], smb2Magic) {
		res.ErrorCode = "not_smb2_protocol"
		return res
	}
	if len(payload) < smb2HeaderLen {
		res.Truncated = true
		res.ErrorCode = "truncated_smb2_header"
		return res
	}

	headerStructSize := binary.LittleEndian.Uint16(payload[4:6])
	if headerStructSize != smb2HeaderStructSize {
		res.ErrorCode = "invalid_smb2_header"
		return res
	}
	status := binary.LittleEndian.Uint32(payload[8:12])
	command := binary.LittleEndian.Uint16(payload[12:14])
	flags := binary.LittleEndian.Uint32(payload[16:20])
	nextCommand := binary.LittleEndian.Uint32(payload[20:24])
	messageID := binary.LittleEndian.Uint64(payload[24:32])

	if command != smb2CommandNegotiate {
		res.ErrorCode = "unexpected_smb2_command"
		return res
	}
	if flags&smb2FlagsServerToRedir == 0 {
		res.ErrorCode = "missing_response_flag"
		return res
	}
	if flags&smb2FlagsAsyncCommand != 0 {
		res.ErrorCode = "unexpected_async_header"
		return res
	}
	if nextCommand != 0 {
		res.ErrorCode = "unexpected_chained_command"
		return res
	}
	if messageID != 0 {
		res.ErrorCode = "message_id_mismatch"
		return res
	}

	res.ProtocolValid = true
	res.StatusCode = status
	if status != 0 {
		res.ErrorCode = "smb2_error_status"
		return res
	}

	if len(payload) < smb2NegRespMinLen {
		res.Truncated = true
		res.ErrorCode = "truncated_negotiate_body"
		return res
	}

	bodyStructSize := binary.LittleEndian.Uint16(payload[64:66])
	if bodyStructSize != smb2NegRespStructSize {
		res.ErrorCode = "invalid_negotiate_structure_size"
		return res
	}

	securityMode := binary.LittleEndian.Uint16(payload[66:68])
	if securityMode&^smb2SecurityMask != 0 {
		res.ErrorCode = "invalid_security_mode"
		return res
	}

	dialectRev := binary.LittleEndian.Uint16(payload[68:70])
	dialectName, ok := dialectRevisionName(dialectRev)
	if !ok {
		if dialectRev == dialectSMB2Wild {
			res.ErrorCode = "unexpected_wildcard_dialect"
		} else {
			res.ErrorCode = "unexpected_dialect"
		}
		return res
	}

	negContextCount := binary.LittleEndian.Uint16(payload[70:72])
	capabilities := binary.LittleEndian.Uint32(payload[88:92])
	secBufOffset := binary.LittleEndian.Uint16(payload[120:122])
	secBufLen := binary.LittleEndian.Uint16(payload[122:124])
	negContextOffset := binary.LittleEndian.Uint32(payload[124:128])

	if secBufLen > 0 {
		if int(secBufOffset) < smb2NegRespMinLen {
			res.ErrorCode = "invalid_security_buffer"
			return res
		}
		if int(secBufOffset)+int(secBufLen) > len(payload) {
			res.Truncated = true
			res.ErrorCode = "truncated_security_buffer"
			return res
		}
	}

	res.Dialect = dialectName
	res.DialectRevision = fmt.Sprintf("0x%04x", dialectRev)
	res.SigningEnabled = (securityMode & smb2SigningEnabled) != 0
	res.SigningRequired = (securityMode & smb2SigningRequired) != 0

	switch dialectRev {
	case dialectSMB311:
		if errCode, truncated := parseSMB311Contexts(payload, negContextOffset, negContextCount, secBufOffset, secBufLen, &res); errCode != "" {
			res.Truncated = truncated
			res.ErrorCode = errCode
			return res
		}
	case dialectSMB300, dialectSMB302:
		res.EncryptionCapable = (capabilities & smb2GlobalCapEncryption) != 0
	case dialectSMB202, dialectSMB210:
		res.EncryptionCapable = false
	}

	res.ObservationComplete = true
	return res
}

func parseSMB311Contexts(payload []byte, ctxOffset uint32, ctxCount uint16, secBufOffset, secBufLen uint16, res *Result) (string, bool) {
	if ctxCount == 0 || ctxCount > maxNegotiateCtxs {
		return "invalid_negotiate_contexts", false
	}
	if ctxOffset < smb2NegRespMinLen || ctxOffset%8 != 0 || int(ctxOffset) >= len(payload) {
		return "invalid_negotiate_contexts", false
	}
	if secBufLen > 0 && int(ctxOffset) < int(secBufOffset)+int(secBufLen) {
		return "invalid_negotiate_contexts", false
	}

	offset := int(ctxOffset)
	sawPreauth := false
	sawEncryption := false
	sawSigning := false

	for i := 0; i < int(ctxCount); i++ {
		if offset+8 > len(payload) {
			return "truncated_negotiate_context", true
		}
		ctxType := binary.LittleEndian.Uint16(payload[offset : offset+2])
		dataLen := int(binary.LittleEndian.Uint16(payload[offset+2 : offset+4]))
		dataStart := offset + 8
		dataEnd := dataStart + dataLen
		if dataEnd > len(payload) {
			return "truncated_negotiate_context", true
		}
		ctxData := payload[dataStart:dataEnd]

		switch ctxType {
		case ctxPreauthInteg:
			if sawPreauth {
				return "invalid_negotiate_contexts", false
			}
			if len(ctxData) < 6 {
				return "invalid_preauth_integrity_context", false
			}
			hashCount := binary.LittleEndian.Uint16(ctxData[0:2])
			saltLen := int(binary.LittleEndian.Uint16(ctxData[2:4]))
			if hashCount != 1 || 4+2+saltLen != len(ctxData) {
				return "invalid_preauth_integrity_context", false
			}
			hashAlg := binary.LittleEndian.Uint16(ctxData[4:6])
			if hashAlg != preauthHashSHA512 {
				return "unsupported_preauth_hash", false
			}
			res.PreauthIntegrityHash = "SHA-512"
			sawPreauth = true

		case ctxEncryptionCaps:
			if sawEncryption {
				return "invalid_negotiate_contexts", false
			}
			if len(ctxData) != 4 {
				return "invalid_encryption_context", false
			}
			cipherCount := binary.LittleEndian.Uint16(ctxData[0:2])
			if cipherCount != 1 {
				return "invalid_encryption_context", false
			}
			res.EncryptionContextPresent = true
			cipherID := binary.LittleEndian.Uint16(ctxData[2:4])
			switch cipherID {
			case cipherNone:
				res.EncryptionCapable = false
			case cipherAES128CCM:
				res.EncryptionCapable = true
				res.EncryptionCipher = "AES-128-CCM"
			case cipherAES128GCM:
				res.EncryptionCapable = true
				res.EncryptionCipher = "AES-128-GCM"
			case cipherAES256CCM:
				res.EncryptionCapable = true
				res.EncryptionCipher = "AES-256-CCM"
			case cipherAES256GCM:
				res.EncryptionCapable = true
				res.EncryptionCipher = "AES-256-GCM"
			default:
				return "unknown_encryption_cipher", false
			}
			sawEncryption = true

		case ctxSigningCaps:
			if sawSigning {
				return "invalid_negotiate_contexts", false
			}
			if len(ctxData) != 4 {
				return "invalid_signing_context", false
			}
			algCount := binary.LittleEndian.Uint16(ctxData[0:2])
			if algCount != 1 {
				return "invalid_signing_context", false
			}
			algID := binary.LittleEndian.Uint16(ctxData[2:4])
			switch algID {
			case signAlgHMACSHA256:
				res.SigningAlgorithm = "HMAC-SHA256"
			case signAlgAESCMAC:
				res.SigningAlgorithm = "AES-CMAC"
			case signAlgAESGMAC:
				res.SigningAlgorithm = "AES-GMAC"
			}
			sawSigning = true
		}

		offset = dataEnd
		if i+1 < int(ctxCount) {
			if rem := offset % 8; rem != 0 {
				offset += 8 - rem
			}
		}
	}

	if !sawPreauth {
		return "missing_preauth_integrity_context", false
	}
	return "", false
}

func dialectRevisionName(rev uint16) (string, bool) {
	switch rev {
	case dialectSMB202:
		return "2.0.2", true
	case dialectSMB210:
		return "2.1", true
	case dialectSMB300:
		return "3.0", true
	case dialectSMB302:
		return "3.0.2", true
	case dialectSMB311:
		return "3.1.1", true
	default:
		return "", false
	}
}

func offeredDialectsCopy() []string {
	out := make([]string, len(offeredDialectNames))
	copy(out, offeredDialectNames)
	return out
}

func offeredCiphersCopy() []string {
	out := make([]string, len(offeredCipherNames))
	copy(out, offeredCipherNames)
	return out
}

// buildNegotiateFrame constructs a Direct TCP NetBIOS-framed MS-SMB2 2.2.3
// pre-session NEGOTIATE request offering SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1
// with SMB 3.1.1 PreauthIntegrity and Encryption negotiate contexts.
func buildNegotiateFrame() ([]byte, error) {
	var clientGUID [16]byte
	if _, err := rand.Read(clientGUID[:]); err != nil {
		return nil, fmt.Errorf("generate SMB client GUID: %w", err)
	}
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, fmt.Errorf("generate SMB preauth salt: %w", err)
	}

	// Layout of SMB2 message (excluding 4-byte NetBIOS Direct TCP header):
	//   [0..63]    SMB2 SYNC Header (64 bytes)
	//   [64..99]   NEGOTIATE Request fixed body (36 bytes)
	//   [100..109] Dialects (5 * 2 = 10 bytes)
	//   [110..111] 2 bytes padding to 8-byte boundary (offset 112)
	//   [112..157] Context 1: PreauthIntegrity (8 header + 38 data = 46 bytes)
	//   [158..159] 2 bytes padding to 8-byte boundary (offset 160)
	//   [160..177] Context 2: EncryptionCapabilities (8 header + 10 data = 18 bytes)
	// Total SMB2 payload = 178 bytes; total wire frame = 182 bytes.
	const (
		smb2PayloadLen = 178
		negCtxOffset   = 112
	)
	frame := make([]byte, netbiosHeaderLen+smb2PayloadLen)
	frame[0] = 0x00
	frame[1] = byte(smb2PayloadLen >> 16)
	frame[2] = byte(smb2PayloadLen >> 8)
	frame[3] = byte(smb2PayloadLen)

	pkt := frame[netbiosHeaderLen:]

	// SMB2 Header
	copy(pkt[0:4], smb2Magic)
	binary.LittleEndian.PutUint16(pkt[4:6], smb2HeaderStructSize)
	binary.LittleEndian.PutUint16(pkt[6:8], 0)                       // CreditCharge
	binary.LittleEndian.PutUint32(pkt[8:12], 0)                      // Status
	binary.LittleEndian.PutUint16(pkt[12:14], smb2CommandNegotiate)  // Command
	binary.LittleEndian.PutUint16(pkt[14:16], 1)                     // CreditRequest
	binary.LittleEndian.PutUint32(pkt[16:20], 0)                     // Flags
	binary.LittleEndian.PutUint32(pkt[20:24], 0)                     // NextCommand
	binary.LittleEndian.PutUint64(pkt[24:32], 0)                     // MessageId

	// SMB2 NEGOTIATE Request fixed body (starts at offset 64)
	binary.LittleEndian.PutUint16(pkt[64:66], smb2NegReqStructSize)
	binary.LittleEndian.PutUint16(pkt[66:68], uint16(len(offeredDialectCodes)))
	binary.LittleEndian.PutUint16(pkt[68:70], smb2SigningEnabled)
	binary.LittleEndian.PutUint16(pkt[70:72], 0) // Reserved
	binary.LittleEndian.PutUint32(pkt[72:76], smb2ClientCapabilities)
	copy(pkt[76:92], clientGUID[:])
	binary.LittleEndian.PutUint32(pkt[92:96], negCtxOffset)
	binary.LittleEndian.PutUint16(pkt[96:98], 2) // NegotiateContextCount
	binary.LittleEndian.PutUint16(pkt[98:100], 0)

	// Dialects at offset 100..109
	for i, d := range offeredDialectCodes {
		binary.LittleEndian.PutUint16(pkt[100+2*i:102+2*i], d)
	}

	// Context 1: SMB2_PREAUTH_INTEGRITY_CAPABILITIES at offset 112
	binary.LittleEndian.PutUint16(pkt[112:114], ctxPreauthInteg)
	binary.LittleEndian.PutUint16(pkt[114:116], 38) // DataLength = 2 + 2 + 2 + 32
	binary.LittleEndian.PutUint32(pkt[116:120], 0)  // Reserved
	binary.LittleEndian.PutUint16(pkt[120:122], 1)  // HashAlgorithmCount
	binary.LittleEndian.PutUint16(pkt[122:124], 32) // SaltLength
	binary.LittleEndian.PutUint16(pkt[124:126], preauthHashSHA512)
	copy(pkt[126:158], salt[:])

	// Context 2: SMB2_ENCRYPTION_CAPABILITIES at offset 160
	binary.LittleEndian.PutUint16(pkt[160:162], ctxEncryptionCaps)
	binary.LittleEndian.PutUint16(pkt[162:164], 10) // DataLength = 2 + 4*2
	binary.LittleEndian.PutUint32(pkt[164:168], 0)  // Reserved
	binary.LittleEndian.PutUint16(pkt[168:170], 4)  // CipherCount
	binary.LittleEndian.PutUint16(pkt[170:172], cipherAES128GCM)
	binary.LittleEndian.PutUint16(pkt[172:174], cipherAES128CCM)
	binary.LittleEndian.PutUint16(pkt[174:176], cipherAES256GCM)
	binary.LittleEndian.PutUint16(pkt[176:178], cipherAES256CCM)

	return frame, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func resultToMap(r Result) map[string]any {
	out := map[string]any{
		"protocol_valid":             r.ProtocolValid,
		"observation_complete":       r.ObservationComplete,
		"truncated":                  r.Truncated,
		"dialect":                    r.Dialect,
		"dialect_revision":           r.DialectRevision,
		"signing_enabled":            r.SigningEnabled,
		"signing_required":           r.SigningRequired,
		"encryption_capable":         r.EncryptionCapable,
		"encryption_context_present": r.EncryptionContextPresent,
		"status_code":                int64(r.StatusCode),
		"offered_dialects":           r.OfferedDialects,
		"offered_encryption_ciphers": r.OfferedEncryptionCiphers,
		"bytes_read":                 r.BytesRead,
	}
	if r.PreauthIntegrityHash != "" {
		out["preauth_integrity_hash"] = r.PreauthIntegrityHash
	}
	if r.EncryptionCipher != "" {
		out["encryption_cipher"] = r.EncryptionCipher
	}
	if r.SigningAlgorithm != "" {
		out["signing_algorithm"] = r.SigningAlgorithm
	}
	if r.ErrorCode != "" {
		out["error_code"] = r.ErrorCode
	}
	return out
}
