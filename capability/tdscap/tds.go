// Package tdscap observes the initial MS-TDS PRELOGIN exchange without
// performing Login7 or authentication.
package tdscap

import (
	"context"
	"crypto/tls"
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
	// DefaultTimeout bounds one PRELOGIN connection and exchange when no
	// tighter context deadline is set.
	DefaultTimeout = 5 * time.Second
	// MaxResponseBytes caps the total wire bytes read across a PRELOGIN
	// Table Response message.
	MaxResponseBytes = 4096
	// MaxResponsePackets caps how many TDS packets may compose one PRELOGIN
	// Table Response message.
	MaxResponsePackets = 4

	packetHeaderLen         = 8
	packetTypeTableResponse = 0x04
	packetTypePrelogin      = 0x12
	statusNormal            = 0x00
	statusEOM               = 0x01

	tokenVersion         = 0x00
	tokenEncryption      = 0x01
	tokenInstOpt         = 0x02
	tokenThreadID        = 0x03
	tokenMARS            = 0x04
	tokenTraceID         = 0x05
	tokenFedAuthRequired = 0x06
	tokenNonceOpt        = 0x07
	tokenTerminator      = 0xFF

	maxPreloginOptions = 16
)

// canonicalPreloginRequest is an ordinary MS-TDS Section 2.2.6.5 / 4.1
// PRELOGIN request declaring VERSION, ENCRYPTION=ENCRYPT_OFF, empty INSTOPT,
// zero THREADID, and MARS=0.
var canonicalPreloginRequest = [...]byte{
	// TDS Packet Header: Type=0x12 (PRELOGIN), Status=0x01 (EOM), Length=47 (0x002F),
	// SPID=0x0000, PacketID=0x01, Window=0x00.
	packetTypePrelogin, statusEOM, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00,
	// Option directory (5 options * 5 bytes + 1-byte terminator = 26 bytes, 0x001A).
	tokenVersion, 0x00, 0x1A, 0x00, 0x06,
	tokenEncryption, 0x00, 0x20, 0x00, 0x01,
	tokenInstOpt, 0x00, 0x21, 0x00, 0x01,
	tokenThreadID, 0x00, 0x22, 0x00, 0x04,
	tokenMARS, 0x00, 0x26, 0x00, 0x01,
	tokenTerminator,
	// Option data (13 bytes).
	0x09, 0x00, 0x00, 0x00, 0x00, 0x00, // Client UL_VERSION (9.0.0) + US_SUBBUILD (0)
	0x00,                   // ENCRYPT_OFF
	0x00,                   // Empty NUL-terminated instance name
	0x00, 0x00, 0x00, 0x00, // THREADID = 0
	0x00, // MARS = Off
}

// PreloginRequest returns a fresh copy of the canonical 47-byte MS-TDS
// PRELOGIN request packet.
func PreloginRequest() []byte {
	req := make([]byte, len(canonicalPreloginRequest))
	copy(req, canonicalPreloginRequest[:])
	return req
}

// Options configures a reusable TDS PRELOGIN capability client.
type Options struct {
	// Timeout bounds one PRELOGIN exchange. Zero uses DefaultTimeout.
	Timeout time.Duration
	// TLSConfig builds the client TLS configuration used only when Target.TLS
	// is true (TDS 8.0 direct TLS). Nil uses verified TLS 1.2+.
	TLSConfig func(serverName string) *tls.Config
}

// Client performs bounded single-connection MS-TDS PRELOGIN exchanges.
type Client struct {
	timeout   time.Duration
	tlsConfig func(serverName string) *tls.Config
}

// New creates a TDS PRELOGIN client with validated options.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, errors.New("TDS prelogin timeout must not be negative")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	return &Client{
		timeout:   timeout,
		tlsConfig: options.TLSConfig,
	}, nil
}

// PreloginResponse holds the validated, typed fields parsed from one MS-TDS
// PRELOGIN response payload.
type PreloginResponse struct {
	Major               uint8
	Minor               uint8
	Build               uint16
	Subbuild            uint16
	Version             string
	HasEncryption       bool
	EncryptionCode      uint8
	EncryptionMode      string
	HasInstanceValidity bool
	InstanceValidity    uint8
	HasMARS             bool
	MARS                uint8
	HasFedAuthRequired  bool
	FedAuthRequired     uint8
	HasNonce            bool
	UnknownTokens       []uint8
	PacketLength        int
	PacketCount         int
}

var defaultClient = &Client{timeout: DefaultTimeout}

// Function implements the "tds.prelogin" capability with default options.
// It accepts no arguments, sends one ordinary MS-TDS PRELOGIN packet to the
// selected TCP endpoint, reads one bounded Table Response containing PRELOGIN
// options, and closes the connection immediately before any TLS-over-TDS or
// Login7 authentication exchange.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	return defaultClient.Function(ctx, target, args)
}

// Function executes one bounded MS-TDS PRELOGIN observation against target.
func (c *Client) Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, errors.New("context required")
	}
	if len(args) != 0 {
		return nil, errors.New("tds.prelogin accepts no arguments")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, errors.New("explicit TCP endpoint required")
	}

	timeout := c.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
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

	var stream net.Conn = conn
	if target.TLS {
		var tlsCfg *tls.Config
		if c.tlsConfig != nil {
			tlsCfg = c.tlsConfig(target.Host)
		}
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
			if target.Host != "" && net.ParseIP(target.Host) == nil {
				tlsCfg.ServerName = target.Host
			}
		}
		secure := tls.Client(conn, tlsCfg)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		stream = secure
	}

	resp, err := Exchange(stream)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := map[string]any{
		"observation_complete": true,
		"transport_encrypted":  target.TLS,
		"observed_at":          time.Now().UTC().Format(time.RFC3339),
		"major":                int64(resp.Major),
		"minor":                int64(resp.Minor),
		"build":                int64(resp.Build),
		"subbuild":             int64(resp.Subbuild),
		"version":              resp.Version,
		"packet_bytes":         int64(resp.PacketLength),
		"packet_count":         int64(resp.PacketCount),
		"request_bytes":        int64(len(canonicalPreloginRequest)),
	}
	if resp.HasEncryption {
		out["encryption_code"] = int64(resp.EncryptionCode)
		out["encryption_mode"] = resp.EncryptionMode
	}
	if resp.HasInstanceValidity {
		out["instance_validity"] = int64(resp.InstanceValidity)
	}
	if resp.HasMARS {
		out["mars"] = resp.MARS == 1
	}
	if resp.HasFedAuthRequired {
		out["fedauth_token_present"] = true
		out["fedauth_required"] = resp.FedAuthRequired == 1
	}
	if resp.HasNonce {
		out["nonce_present"] = true
	}
	if len(resp.UnknownTokens) > 0 {
		out["unknown_token_count"] = int64(len(resp.UnknownTokens))
	}
	return out, nil
}

// Exchange sends the canonical MS-TDS PRELOGIN request on stream and reads and
// validates one bounded Table Response containing PRELOGIN options.
func Exchange(stream io.ReadWriter) (PreloginResponse, error) {
	if stream == nil {
		return PreloginResponse{}, errors.New("stream required")
	}
	req := canonicalPreloginRequest[:]
	for len(req) > 0 {
		n, err := stream.Write(req)
		if err != nil {
			return PreloginResponse{}, err
		}
		if n == 0 {
			return PreloginResponse{}, io.ErrShortWrite
		}
		req = req[n:]
	}
	return ReadPreloginResponse(stream)
}

// ReadPreloginResponse reads 1..MaxResponsePackets bounded MS-TDS Table
// Response packets (type 0x04) until EOM (status 0x01) and parses the
// reassembled PRELOGIN payload.
func ReadPreloginResponse(r io.Reader) (PreloginResponse, error) {
	if r == nil {
		return PreloginResponse{}, errors.New("reader required")
	}
	var payload []byte
	totalWire := 0
	packets := 0
	for packets < MaxResponsePackets {
		var hdr [packetHeaderLen]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return PreloginResponse{}, fmt.Errorf("read TDS header: %w", err)
		}
		if hdr[0] != packetTypeTableResponse {
			return PreloginResponse{}, fmt.Errorf("unexpected TDS packet type 0x%02x", hdr[0])
		}
		status := hdr[1]
		if status != statusNormal && status != statusEOM {
			return PreloginResponse{}, fmt.Errorf("unexpected TDS packet status 0x%02x", status)
		}
		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if pktLen < packetHeaderLen || pktLen > MaxResponseBytes {
			return PreloginResponse{}, fmt.Errorf("invalid TDS packet length %d", pktLen)
		}
		if hdr[7] != 0 {
			return PreloginResponse{}, fmt.Errorf("non-zero TDS header window 0x%02x", hdr[7])
		}
		if totalWire+pktLen > MaxResponseBytes {
			return PreloginResponse{}, fmt.Errorf("TDS PRELOGIN response exceeds %d bytes", MaxResponseBytes)
		}
		dataLen := pktLen - packetHeaderLen
		part := make([]byte, dataLen)
		if dataLen > 0 {
			if _, err := io.ReadFull(r, part); err != nil {
				return PreloginResponse{}, fmt.Errorf("read TDS payload: %w", err)
			}
		}
		payload = append(payload, part...)
		totalWire += pktLen
		packets++
		if status == statusEOM {
			parsed, err := ParsePreloginResponse(payload)
			if err != nil {
				return PreloginResponse{}, err
			}
			parsed.PacketLength = totalWire
			parsed.PacketCount = packets
			return parsed, nil
		}
	}
	return PreloginResponse{}, fmt.Errorf("TDS PRELOGIN response exceeded %d packets without EOM", MaxResponsePackets)
}

type preloginOption struct {
	token  uint8
	offset uint16
	length uint16
}

// ParsePreloginResponse strictly validates and decodes one MS-TDS Section
// 2.2.6.5 PRELOGIN option payload (without the 8-byte TDS packet header).
func ParsePreloginResponse(payload []byte) (PreloginResponse, error) {
	// Minimum valid payload: 5-byte VERSION header + 1-byte terminator + 6-byte VERSION data.
	if len(payload) < 12 || len(payload) > MaxResponseBytes {
		return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN payload length %d", len(payload))
	}

	var opts []preloginOption
	seen := make(map[uint8]bool, 8)
	pos := 0
	terminated := false
	for pos < len(payload) {
		tok := payload[pos]
		if tok == tokenTerminator {
			pos++
			terminated = true
			break
		}
		if len(opts) >= maxPreloginOptions {
			return PreloginResponse{}, errors.New("too many TDS PRELOGIN options")
		}
		if pos+5 > len(payload) {
			return PreloginResponse{}, errors.New("truncated TDS PRELOGIN option header")
		}
		if seen[tok] {
			return PreloginResponse{}, fmt.Errorf("duplicate TDS PRELOGIN option token 0x%02x", tok)
		}
		seen[tok] = true
		opts = append(opts, preloginOption{
			token:  tok,
			offset: binary.BigEndian.Uint16(payload[pos+1 : pos+3]),
			length: binary.BigEndian.Uint16(payload[pos+3 : pos+5]),
		})
		pos += 5
	}
	if !terminated {
		return PreloginResponse{}, errors.New("missing TDS PRELOGIN terminator")
	}
	if len(opts) == 0 || opts[0].token != tokenVersion {
		return PreloginResponse{}, errors.New("TDS PRELOGIN must begin with VERSION option")
	}

	dataStart := pos
	type span struct{ start, end int }
	spans := make([]span, 0, len(opts))
	usedBytes := 0
	for _, opt := range opts {
		start := int(opt.offset)
		end := start + int(opt.length)
		if start < dataStart || end > len(payload) {
			return PreloginResponse{}, fmt.Errorf("TDS PRELOGIN option 0x%02x data out of bounds", opt.token)
		}
		if opt.length == 0 {
			continue
		}
		for _, prev := range spans {
			if start < prev.end && prev.start < end {
				return PreloginResponse{}, fmt.Errorf("overlapping TDS PRELOGIN option 0x%02x data", opt.token)
			}
		}
		spans = append(spans, span{start: start, end: end})
		usedBytes += int(opt.length)
	}
	if dataStart+usedBytes != len(payload) {
		return PreloginResponse{}, errors.New("TDS PRELOGIN contains unreferenced option data bytes")
	}

	var resp PreloginResponse
	for _, opt := range opts {
		data := payload[opt.offset : int(opt.offset)+int(opt.length)]
		switch opt.token {
		case tokenVersion:
			if len(data) != 6 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN VERSION length %d", len(data))
			}
			resp.Major = data[0]
			resp.Minor = data[1]
			resp.Build = binary.BigEndian.Uint16(data[2:4])
			resp.Subbuild = binary.LittleEndian.Uint16(data[4:6])
			resp.Version = fmt.Sprintf("%d.%d.%d", resp.Major, resp.Minor, resp.Build)
		case tokenEncryption:
			if len(data) != 1 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN ENCRYPTION length %d", len(data))
			}
			resp.HasEncryption = true
			resp.EncryptionCode = data[0]
			resp.EncryptionMode = encryptionModeName(data[0])
		case tokenInstOpt:
			if len(data) != 1 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN INSTOPT length %d", len(data))
			}
			resp.HasInstanceValidity = true
			resp.InstanceValidity = data[0]
		case tokenThreadID:
			if len(data) != 0 && len(data) != 4 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN THREADID length %d", len(data))
			}
		case tokenMARS:
			if len(data) != 1 || data[0] > 1 {
				return PreloginResponse{}, errors.New("invalid TDS PRELOGIN MARS option")
			}
			resp.HasMARS = true
			resp.MARS = data[0]
		case tokenTraceID:
			if len(data) != 0 && len(data) != 36 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN TRACEID length %d", len(data))
			}
		case tokenFedAuthRequired:
			if len(data) != 1 || data[0] > 1 {
				return PreloginResponse{}, errors.New("invalid TDS PRELOGIN FEDAUTHREQUIRED option")
			}
			resp.HasFedAuthRequired = true
			resp.FedAuthRequired = data[0]
		case tokenNonceOpt:
			if len(data) != 32 {
				return PreloginResponse{}, fmt.Errorf("invalid TDS PRELOGIN NONCEOPT length %d", len(data))
			}
			resp.HasNonce = true
		default:
			resp.UnknownTokens = append(resp.UnknownTokens, opt.token)
		}
	}
	return resp, nil
}

func encryptionModeName(code uint8) string {
	switch code {
	case 0x00:
		return "encrypt_off"
	case 0x01:
		return "encrypt_on"
	case 0x02:
		return "encrypt_not_sup"
	case 0x03:
		return "encrypt_req"
	default:
		return "unknown"
	}
}
