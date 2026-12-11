// Package tlsnegcap provides a thin, bounded, read-only TLS protocol
// negotiation observation capability using Go's standard library crypto/tls.
//
// Each invocation performs at most one ordinary standard-library TLS handshake
// advertising a modern maximum (TLS 1.3) and an explicit minimum (TLS 1.0)
// using default standard-library cipher suites, closes the connection without
// sending application data, and returns only the bounded negotiated protocol
// and suite facts actually selected by the peer.
package tlsnegcap

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	// Name is the registered capability name for single-handshake TLS negotiation observation.
	Name = "tls.negotiation"

	defaultTimeout   = 5 * time.Second
	maxHostNameBytes = 253
)

// Options bounds one TLS negotiation observation. Zero fields use finite defaults.
type Options struct {
	// Timeout bounds TCP dial and the single TLS handshake; zero uses five seconds.
	Timeout time.Duration
	// Now supplies the observation clock; nil uses time.Now.
	Now func() time.Time
}

// Client observes the negotiated TLS protocol version and suite of an explicitly
// selected TLS TCP endpoint using one ordinary standard-library handshake.
type Client struct {
	timeout time.Duration
	now     func() time.Time
}

// New creates a bounded TLS negotiation capability client.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("TLS negotiation timeout must be positive")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		timeout: timeout,
		now:     now,
	}, nil
}

// Function implements scribe.Function with default finite options.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	c, _ := New(Options{})
	return c.Function(ctx, target, args)
}

type callOptions struct {
	sni string
}

// Function dials the explicitly selected TLS TCP endpoint, performs one
// ordinary standard-library TLS handshake offering TLS 1.0 through TLS 1.3
// with default standard-library cipher suites, closes immediately without
// sending application data, and returns bounded negotiated-protocol facts.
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
	if !target.TLS {
		return nil, fmt.Errorf("explicit TLS endpoint required")
	}
	opts, err := parseCallOptions(args)
	if err != nil {
		return nil, err
	}

	sni := resolveSNI(target, opts)

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	dialHost := target.Host
	if target.IP != "" {
		dialHost = target.IP
	}
	conn, err := (&net.Dialer{Timeout: c.timeout}).DialContext(dialCtx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, fmt.Errorf("dial TCP endpoint: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := dialCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	// One ordinary standard-library TLS handshake advertising a modern maximum
	// (TLS 1.3) and an explicit minimum (TLS 1.0) so a legacy server can be
	// observed without fallback enumeration or forced weak cipher suites.
	// InsecureSkipVerify prevents certificate trust failures from masking the
	// negotiated protocol; X.509 validation is owned by certificate-chain.
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // observes negotiated protocol version; trust is evaluated separately
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
	}
	secure := tls.Client(conn, tlsCfg)
	if err := secure.HandshakeContext(dialCtx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	observedAt := c.now().UTC()
	state := secure.ConnectionState()
	_ = secure.Close()

	if !state.HandshakeComplete {
		return nil, fmt.Errorf("TLS handshake did not complete")
	}
	versionName, knownVersion := tlsVersionName(state.Version)
	if !knownVersion {
		return nil, fmt.Errorf("unrecognized negotiated TLS version 0x%04x", state.Version)
	}
	suiteName := tls.CipherSuiteName(state.CipherSuite)
	bulkCipher, blockBits, effectiveKeyBits, dhBits := classifyCipherSuite(state.CipherSuite)

	return map[string]any{
		"observation_complete": true,
		"observed_at_unix":     observedAt.Unix(),
		"protocol":             versionName,
		"tls_version":          versionName,
		"tls_version_code":     int64(state.Version),
		"suite":                suiteName,
		"cipher_suite":         suiteName,
		"cipher_suite_code":    int64(state.CipherSuite),
		"bulk_cipher":          bulkCipher,
		"block_bits":           int64(blockBits),
		"effective_key_bits":   int64(effectiveKeyBits),
		"dh_bits":              int64(dhBits),
		"offered_min_version":  "TLS 1.0",
		"offered_max_version":  "TLS 1.3",
		"sni":                  sni,
	}, nil
}

func parseCallOptions(args []any) (callOptions, error) {
	var opts callOptions
	if len(args) == 0 {
		return opts, nil
	}
	if len(args) > 1 {
		return opts, fmt.Errorf("%s accepts at most one options table", Name)
	}
	rawMap, ok := args[0].(map[string]any)
	if !ok {
		return opts, fmt.Errorf("%s options must be an object", Name)
	}
	for k, v := range rawMap {
		switch k {
		case "sni":
			s, ok := v.(string)
			if !ok || !isValidDNSName(s) {
				return opts, fmt.Errorf("invalid sni option")
			}
			opts.sni = s
		default:
			return opts, fmt.Errorf("unsupported %s option %q", Name, k)
		}
	}
	return opts, nil
}

func resolveSNI(target scribe.Target, opts callOptions) string {
	if opts.sni != "" {
		return opts.sni
	}
	if target.Host != "" && net.ParseIP(target.Host) == nil {
		return target.Host
	}
	return ""
}

func isValidDNSName(name string) bool {
	if len(name) == 0 || len(name) > maxHostNameBytes || net.ParseIP(name) != nil {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		if r <= 32 || r >= 127 || strings.ContainsRune("/?#@\\[]%", r) {
			return false
		}
	}
	return true
}

func tlsVersionName(v uint16) (string, bool) {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3", true
	case tls.VersionTLS12:
		return "TLS 1.2", true
	case tls.VersionTLS11:
		return "TLS 1.1", true
	case tls.VersionTLS10:
		return "TLS 1.0", true
	default:
		return "", false
	}
}

func classifyCipherSuite(id uint16) (bulkCipher string, blockBits, effectiveKeyBits, dhBits int) {
	switch id {
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256:
		return "AES-128-GCM", 128, 128, 0
	case tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		return "AES-256-GCM", 128, 256, 0
	case tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		return "CHACHA20-POLY1305", 0, 256, 0
	case tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256:
		return "AES-128-CBC", 128, 128, 0
	case tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA:
		return "AES-256-CBC", 128, 256, 0
	case tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		return "3DES-EDE-CBC", 64, 112, 0
	default:
		return "unknown", 0, 0, 0
	}
}

var _ scribe.Function = Function
