// Package xmppcap provides bounded, credential-free XMPP pre-authentication
// stream feature acquisition using Go's standard streaming XML parser.
package xmppcap

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	// DefaultTimeout bounds one XMPP pre-authentication stream features exchange.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxReadBytes caps bytes read from the server stream.
	DefaultMaxReadBytes int64 = 64 << 10
	// MaxReadBytesLimit is the hard upper bound for Options.MaxReadBytes.
	MaxReadBytesLimit int64 = 256 << 10

	minReadBytes      int64 = 1024
	maxTokens               = 4096
	maxDepth                = 16
	maxMechanisms           = 32
	maxMechanismBytes       = 64
	maxDomainBytes          = 253
	maxVersionBytes         = 32

	nsStreams      = "http://etherx.jabber.org/streams"
	nsClient       = "jabber:client"
	nsServer       = "jabber:server"
	nsTLS          = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL         = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsStreamErrors = "urn:ietf:params:xml:ns:xmpp-streams"
)

// Options configures bounded XMPP stream-feature acquisition. Zero fields use
// finite defaults.
type Options struct {
	// Timeout bounds the complete exchange; zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxReadBytes caps bytes read from the stream; zero uses DefaultMaxReadBytes.
	MaxReadBytes int64
	// TLSConfig configures direct-TLS endpoints (target.TLS == true). Nil uses
	// verified TLS 1.2+ with ServerName derived from target.Host when it is a
	// hostname. Non-nil configs are cloned per dial.
	TLSConfig *tls.Config
}

// Client acquires pre-authentication XMPP stream features only from the task's
// selected TCP endpoint. It never sends credentials, authenticates, follows
// external identifiers, or resolves external XML entities.
type Client struct {
	timeout      time.Duration
	maxReadBytes int64
	tlsConfig    *tls.Config
}

// New creates a Client with validated finite limits.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("XMPP timeout must be positive")
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.MaxReadBytes < 0 || (options.MaxReadBytes > 0 && (options.MaxReadBytes < minReadBytes || options.MaxReadBytes > MaxReadBytesLimit)) {
		return nil, fmt.Errorf("XMPP max read bytes must be between %d and %d", minReadBytes, MaxReadBytesLimit)
	}
	if options.MaxReadBytes == 0 {
		options.MaxReadBytes = DefaultMaxReadBytes
	}
	var tlsCfg *tls.Config
	if options.TLSConfig != nil {
		tlsCfg = options.TLSConfig.Clone()
	}
	return &Client{
		timeout:      options.Timeout,
		maxReadBytes: options.MaxReadBytes,
		tlsConfig:    tlsCfg,
	}, nil
}

// Features summarizes a bounded parse of an XMPP server's initial stream header
// and pre-authentication <stream:features> element (RFC 6120).
type Features struct {
	ProtocolValid         bool
	FeaturesComplete      bool
	Truncated             bool
	Contradictory         bool
	StreamRole            string
	StreamVersion         string
	StartTLSOffered       bool
	StartTLSRequired      bool
	StartTLSOptional      bool
	SASLMechanismsPresent bool
	SASLMechanisms        []string
	StreamError           string
	ErrorCode             string
	BytesRead             int64
}

var defaultClient = &Client{
	timeout:      DefaultTimeout,
	maxReadBytes: DefaultMaxReadBytes,
}

// Function implements scribe.Function for the "xmpp.features" capability using
// default finite limits and verified TLS 1.2+ on direct-TLS endpoints.
//
// Argument: one map containing required "stream_role" ("c2s" or "s2s") and
// optional "domain" (ASCII stream 'to' attribute; defaults to target.Host).
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	return defaultClient.Function(ctx, target, args)
}

// Function connects to the selected TCP endpoint, sends one RFC 6120 opening
// <stream:stream> header for the requested role, parses pre-authentication
// stream features with Go's standard XML decoder, and closes the connection.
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
	role, domain, err := parseArgs(args, target.Host)
	if err != nil {
		return nil, err
	}
	header, err := buildStreamHeader(role, domain)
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

	var stream net.Conn = conn
	encrypted := false
	if target.TLS {
		tlsCfg := c.dialTLSConfig(target.Host)
		secure := tls.Client(conn, tlsCfg)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		encrypted = true
		stream = secure
	}

	if err := writeAll(stream, header); err != nil {
		return nil, err
	}

	features := ParseStreamFeatures(stream, c.maxReadBytes)
	// Polite best-effort stream close; never wait for a server reply.
	_, _ = io.WriteString(stream, "</stream:stream>")

	if err := ctx.Err(); err != nil && !features.FeaturesComplete && features.StreamError == "" {
		return nil, err
	}

	mechs := make([]string, len(features.SASLMechanisms))
	copy(mechs, features.SASLMechanisms)

	return map[string]any{
		"requested_stream_role":   role,
		"stream_role":             features.StreamRole,
		"stream_version":          features.StreamVersion,
		"encrypted":               encrypted,
		"protocol_valid":          features.ProtocolValid,
		"features_complete":       features.FeaturesComplete,
		"truncated":               features.Truncated,
		"contradictory":           features.Contradictory,
		"starttls_offered":        features.StartTLSOffered,
		"starttls_required":       features.StartTLSRequired,
		"starttls_optional":       features.StartTLSOptional,
		"sasl_mechanisms_present": features.SASLMechanismsPresent,
		"sasl_mechanisms":         mechs,
		"stream_error":            features.StreamError,
		"error_code":              features.ErrorCode,
		"bytes_read":              features.BytesRead,
	}, nil
}

func (c *Client) dialTLSConfig(host string) *tls.Config {
	var cfg *tls.Config
	if c.tlsConfig != nil {
		cfg = c.tlsConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.ServerName == "" && host != "" && net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	return cfg
}

func parseArgs(args []any, defaultDomain string) (role, domain string, err error) {
	if len(args) != 1 {
		return "", "", fmt.Errorf("xmpp.features requires one options object with stream_role")
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return "", "", fmt.Errorf("xmpp.features options must be an object")
	}
	for k := range opts {
		if k != "stream_role" && k != "domain" {
			return "", "", fmt.Errorf("unknown xmpp.features option %q", k)
		}
	}
	rawRole, ok := opts["stream_role"].(string)
	if !ok || (rawRole != "c2s" && rawRole != "s2s") {
		return "", "", fmt.Errorf("xmpp.features stream_role must be 'c2s' or 's2s'")
	}
	domain = defaultDomain
	if rawDomain, present := opts["domain"]; present && rawDomain != nil {
		d, ok := rawDomain.(string)
		if !ok {
			return "", "", fmt.Errorf("xmpp.features domain must be a string")
		}
		if d != "" {
			domain = d
		}
	}
	if !isValidDomain(domain) {
		return "", "", fmt.Errorf("invalid XMPP stream domain")
	}
	return rawRole, domain, nil
}

func isValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > maxDomainBytes {
		return false
	}
	for i := 0; i < len(domain); i++ {
		b := domain[i]
		if b <= 32 || b >= 127 {
			return false
		}
		switch b {
		case '<', '>', '&', '\'', '"', '\\', '/', '?', '#', '@':
			return false
		}
	}
	return true
}

func buildStreamHeader(role, domain string) (string, error) {
	xmlns := nsClient
	if role == "s2s" {
		xmlns = nsServer
	} else if role != "c2s" {
		return "", fmt.Errorf("unsupported XMPP stream role %q", role)
	}
	var escaped bytes.Buffer
	if err := xml.EscapeText(&escaped, []byte(domain)); err != nil {
		return "", err
	}
	return "<?xml version='1.0'?><stream:stream to='" + escaped.String() +
		"' xmlns='" + xmlns +
		"' xmlns:stream='" + nsStreams +
		"' version='1.0'>", nil
}

func writeAll(w io.Writer, data string) error {
	for len(data) > 0 {
		n, err := io.WriteString(w, data)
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

type countingLimitReader struct {
	r        io.Reader
	limit    int64
	read     int64
	overflow bool
}

func (l *countingLimitReader) Read(p []byte) (int, error) {
	rem := (l.limit + 1) - l.read
	if rem <= 0 {
		l.overflow = true
		return 0, io.EOF
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.overflow = true
		excess := l.read - l.limit
		n -= int(excess)
		l.read = l.limit
		if n < 0 {
			n = 0
		}
		return n, io.EOF
	}
	return n, err
}

// ParseStreamFeatures parses an XMPP server stream header and its initial
// <stream:features> (or <stream:error>) element using Go's standard streaming
// encoding/xml decoder. It caps bytes, tokens, depth, and mechanism entries,
// rejects DTD/entity directives and non-xml processing instructions, never
// resolves external references, and stops immediately once </stream:features>
// or </stream:error> closes.
func ParseStreamFeatures(r io.Reader, maxReadBytes int64) (out Features) {
	if maxReadBytes <= 0 {
		maxReadBytes = DefaultMaxReadBytes
	}
	if maxReadBytes > MaxReadBytesLimit {
		maxReadBytes = MaxReadBytesLimit
	}
	lr := &countingLimitReader{r: r, limit: maxReadBytes}
	dec := xml.NewDecoder(lr)
	dec.Strict = true
	dec.AutoClose = nil
	dec.Entity = nil

	defer func() {
		out.BytesRead = lr.read
	}()

	depth := 0
	tokens := 0
	xmlDeclSeen := false
	inFeatures := false
	inError := false
	inStartTLS := false
	inMechanisms := false
	inMechanism := false
	starttlsCount := 0
	mechanismsCount := 0
	seenMechs := make(map[string]bool)
	var mechBuf strings.Builder

	for {
		tok, err := dec.Token()
		if err != nil {
			if lr.overflow {
				out.Truncated = true
				out.FeaturesComplete = false
				out.ErrorCode = "response_exceeds_limit"
				return out
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				out.FeaturesComplete = false
				out.ErrorCode = "read_timeout"
				return out
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				out.FeaturesComplete = false
				if !out.ProtocolValid {
					if lr.read == 0 {
						out.ErrorCode = "empty_response"
					} else {
						out.ErrorCode = "not_xmpp_stream"
					}
				} else {
					out.ErrorCode = "truncated_xml"
				}
				return out
			}
			out.FeaturesComplete = false
			var synErr *xml.SyntaxError
			if errors.As(err, &synErr) {
				if !out.ProtocolValid {
					out.ErrorCode = "not_xmpp_stream"
				} else if strings.Contains(synErr.Msg, "unexpected EOF") {
					out.ErrorCode = "truncated_xml"
				} else {
					out.ErrorCode = "malformed_xml"
				}
				return out
			}
			out.ErrorCode = "read_error"
			return out
		}

		tokens++
		if tokens > maxTokens {
			out.Truncated = true
			out.FeaturesComplete = false
			out.ErrorCode = "token_limit_exceeded"
			return out
		}

		switch t := tok.(type) {
		case xml.Directive:
			// RFC 6120 Section 11.1 forbids DTD/entity declarations.
			out.FeaturesComplete = false
			out.ErrorCode = "xml_directive_forbidden"
			return out

		case xml.ProcInst:
			if depth == 0 && !xmlDeclSeen && t.Target == "xml" {
				xmlDeclSeen = true
				continue
			}
			out.FeaturesComplete = false
			out.ErrorCode = "xml_procinst_forbidden"
			return out

		case xml.Comment:
			continue

		case xml.CharData:
			if inMechanism && depth == 4 {
				if mechBuf.Len()+len(t) > maxMechanismBytes {
					out.Contradictory = true
				} else {
					mechBuf.Write(t)
				}
				continue
			}
			if depth == 0 && !isXMLWhitespace(t) {
				out.FeaturesComplete = false
				out.ErrorCode = "not_xmpp_stream"
				return out
			}

		case xml.StartElement:
			depth++
			if depth > maxDepth {
				out.Truncated = true
				out.FeaturesComplete = false
				out.ErrorCode = "depth_limit_exceeded"
				return out
			}

			if depth == 1 {
				if t.Name.Space != nsStreams || t.Name.Local != "stream" {
					out.FeaturesComplete = false
					out.ErrorCode = "not_xmpp_stream"
					return out
				}
				out.ProtocolValid = true
				for _, attr := range t.Attr {
					if attr.Name.Space == "" && attr.Name.Local == "xmlns" {
						switch attr.Value {
						case nsClient:
							out.StreamRole = "c2s"
						case nsServer:
							out.StreamRole = "s2s"
						}
					} else if attr.Name.Space == "" && attr.Name.Local == "version" {
						if isValidVersion(attr.Value) {
							out.StreamVersion = attr.Value
						}
					}
				}
				continue
			}

			if depth == 2 && !inFeatures && !inError {
				if t.Name.Space == nsStreams && t.Name.Local == "features" {
					inFeatures = true
					continue
				}
				if t.Name.Space == nsStreams && t.Name.Local == "error" {
					inError = true
					continue
				}
				out.FeaturesComplete = false
				out.ErrorCode = "unexpected_stream_element"
				return out
			}

			if inError {
				if depth == 3 && t.Name.Space == nsStreamErrors && t.Name.Local != "text" && out.StreamError == "" {
					if isValidConditionName(t.Name.Local) {
						out.StreamError = t.Name.Local
					}
				}
				continue
			}

			if inFeatures {
				switch depth {
				case 3:
					if t.Name.Space == nsTLS && t.Name.Local == "starttls" {
						starttlsCount++
						if starttlsCount > 1 {
							out.Contradictory = true
						}
						out.StartTLSOffered = true
						inStartTLS = true
					} else if t.Name.Space == nsSASL && t.Name.Local == "mechanisms" {
						mechanismsCount++
						if mechanismsCount > 1 {
							out.Contradictory = true
						}
						out.SASLMechanismsPresent = true
						inMechanisms = true
					}
				case 4:
					if inStartTLS && t.Name.Space == nsTLS {
						switch t.Name.Local {
						case "required":
							out.StartTLSRequired = true
						case "optional":
							out.StartTLSOptional = true
						}
						if out.StartTLSRequired && out.StartTLSOptional {
							out.Contradictory = true
						}
					} else if inMechanisms && t.Name.Space == nsSASL && t.Name.Local == "mechanism" {
						inMechanism = true
						mechBuf.Reset()
					}
				default:
					if inMechanism {
						// Nested element inside <mechanism> is invalid.
						out.Contradictory = true
					}
				}
			}

		case xml.EndElement:
			if inMechanism && depth == 4 {
				inMechanism = false
				mech := mechBuf.String()
				mechBuf.Reset()
				if !isValidMechanism(mech) {
					out.Contradictory = true
				} else if !seenMechs[mech] {
					if len(out.SASLMechanisms) >= maxMechanisms {
						out.Truncated = true
						out.FeaturesComplete = false
						out.ErrorCode = "mechanisms_limit_exceeded"
						return out
					}
					seenMechs[mech] = true
					out.SASLMechanisms = append(out.SASLMechanisms, mech)
				}
			} else if inStartTLS && depth == 3 {
				inStartTLS = false
			} else if inMechanisms && depth == 3 {
				inMechanisms = false
			}

			depth--
			if inFeatures && depth == 1 {
				out.FeaturesComplete = true
				return out
			}
			if inError && depth == 1 {
				out.FeaturesComplete = false
				out.ErrorCode = "stream_error"
				return out
			}
			if depth == 0 {
				out.FeaturesComplete = false
				out.ErrorCode = "stream_closed_before_features"
				return out
			}
		}
	}
}

func isXMLWhitespace(b []byte) bool {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

func isValidVersion(v string) bool {
	if len(v) == 0 || len(v) > maxVersionBytes {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}

func isValidConditionName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func isValidMechanism(mech string) bool {
	if len(mech) == 0 || len(mech) > maxMechanismBytes {
		return false
	}
	for i := 0; i < len(mech); i++ {
		c := mech[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

var _ scribe.Function = (*Client)(nil).Function
