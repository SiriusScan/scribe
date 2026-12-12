// Package mailcap provides bounded, single-connection SMTP, IMAP, and POP3
// capability observation without authentication or message submission.
package mailcap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	defaultTimeout         = 5 * time.Second
	defaultGreetingTimeout = 3 * time.Second
	maxLineBytes           = 4096
	maxReplyLines          = 128
	maxTotalBytes          = 32768
	maxAuthMechanisms      = 16
	ehloDomain             = "scribe.invalid"
	imapTag                = "A001"
	imapLogoutTag          = "A002"
)

var (
	errInvalidFraming = errors.New("invalid mail framing")
	errLineTooLong    = errors.New("mail response line exceeds limit")
	errReplyTooLarge  = errors.New("mail response exceeds byte limit")
	errTruncatedLine  = errors.New("truncated mail response line")
)

// Options configures mail capability acquisition. Zero fields select finite defaults.
type Options struct {
	// Timeout bounds the complete exchange; zero uses five seconds.
	Timeout time.Duration
	// GreetingTimeout bounds the initial banner read; zero uses min(Timeout, 3s).
	GreetingTimeout time.Duration
	// TLSConfig overrides TLS client settings when Target.TLS is true.
	// Nil uses verified TLS 1.2+ with Target.Host as ServerName.
	TLSConfig *tls.Config
	// Now provides the observation clock; nil uses time.Now.
	Now func() time.Time
}

// Observation is the structured, sanitized result of a single mail capability exchange.
type Observation struct {
	Protocol             string
	Encrypted            bool
	GreetingOK           bool
	CapabilitiesComplete bool
	UpgradeOffered       bool
	LoginDisabled        bool
	PasswordMechanisms   []string
	AuthMechanisms       []string
	CapabilityCount      int
	ReplyCode            int
	FailureReason        string
	BytesReceived        int64
	ObservedAtUnix       int64
	TLSVerified          *bool
	TLSVersion           int
}

// Map converts an Observation into the bounded Lua/JSON-compatible return table.
func (o Observation) Map() map[string]any {
	pw := make([]any, len(o.PasswordMechanisms))
	for i, m := range o.PasswordMechanisms {
		pw[i] = m
	}
	auth := make([]any, len(o.AuthMechanisms))
	for i, m := range o.AuthMechanisms {
		auth[i] = m
	}
	out := map[string]any{
		"protocol":              o.Protocol,
		"encrypted":             o.Encrypted,
		"greeting_ok":           o.GreetingOK,
		"capabilities_complete": o.CapabilitiesComplete,
		"upgrade_offered":       o.UpgradeOffered,
		"login_disabled":        o.LoginDisabled,
		"password_mechanisms":   pw,
		"auth_mechanisms":       auth,
		"capability_count":      int64(o.CapabilityCount),
		"bytes_received":        o.BytesReceived,
		"observed_at_unix":      o.ObservedAtUnix,
	}
	if o.ReplyCode > 0 {
		out["reply_code"] = int64(o.ReplyCode)
	}
	if o.FailureReason != "" {
		out["failure_reason"] = o.FailureReason
	}
	if o.TLSVerified != nil {
		out["tls_verified"] = *o.TLSVerified
	}
	if o.TLSVersion > 0 {
		out["tls_version"] = int64(o.TLSVersion)
	}
	return out
}

// Function executes mail.capabilities with default verified TLS and finite bounds.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	fn, err := New(Options{})
	if err != nil {
		return nil, err
	}
	return fn(ctx, target, args)
}

// New constructs a mail.capabilities scribe.Function with validated options.
func New(options Options) (scribe.Function, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("mail capability timeout must be positive")
	}
	if options.GreetingTimeout < 0 {
		return nil, fmt.Errorf("mail greeting timeout must be positive")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	greetingTimeout := options.GreetingTimeout
	if greetingTimeout == 0 {
		greetingTimeout = min(timeout, defaultGreetingTimeout)
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var baseTLS *tls.Config
	if options.TLSConfig != nil {
		baseTLS = options.TLSConfig.Clone()
	}

	return func(ctx context.Context, target scribe.Target, args []any) (any, error) {
		if ctx == nil {
			return nil, fmt.Errorf("context required")
		}
		if err := target.Validate(); err != nil {
			return nil, err
		}
		if target.Protocol != "tcp" || target.Port == 0 {
			return nil, fmt.Errorf("explicit TCP endpoint required")
		}
		if len(args) != 0 {
			return nil, fmt.Errorf("mail.capabilities accepts no arguments")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		callCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		host := target.Host
		if target.IP != "" {
			host = target.IP
		}
		conn, err := (&net.Dialer{}).DialContext(callCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(callCtx, func() { _ = conn.Close() })
		defer stop()

		deadline, _ := callCtx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}

		var stream net.Conn = conn
		encrypted := false
		var tlsVerified *bool
		tlsVersion := 0
		if target.TLS {
			var cfg *tls.Config
			if baseTLS != nil {
				cfg = baseTLS.Clone()
			} else {
				cfg = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			if cfg.ServerName == "" && net.ParseIP(target.Host) == nil {
				cfg.ServerName = target.Host
			}
			secure := tls.Client(conn, cfg)
			if err := secure.HandshakeContext(callCtx); err != nil {
				return nil, err
			}
			state := secure.ConnectionState()
			encrypted = true
			verified := !cfg.InsecureSkipVerify
			tlsVerified = &verified
			tlsVersion = int(state.Version)
			stream = secure
		}

		// Bound the initial greeting read so silent non-mail listeners return promptly.
		greetDeadline := time.Now().Add(greetingTimeout)
		if greetDeadline.After(deadline) {
			greetDeadline = deadline
		}
		_ = stream.SetReadDeadline(greetDeadline)

		obs := observeConn(stream, deadline, encrypted, nowFn().UTC())
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		obs.TLSVerified = tlsVerified
		obs.TLSVersion = tlsVersion
		return obs.Map(), nil
	}, nil
}

// Observe runs the pure SMTP/IMAP/POP3 capability exchange over stream without dialing.
func Observe(stream io.ReadWriter, encrypted bool, observedAt time.Time) Observation {
	return observeStream(stream, nil, encrypted, observedAt)
}

func observeConn(conn net.Conn, overallDeadline time.Time, encrypted bool, observedAt time.Time) Observation {
	restoreDeadline := func() {
		_ = conn.SetDeadline(overallDeadline)
	}
	return observeStream(conn, restoreDeadline, encrypted, observedAt)
}

type boundedReader struct {
	r     *bufio.Reader
	total int64
}

func newBoundedReader(r io.Reader) *boundedReader {
	return &boundedReader{r: bufio.NewReaderSize(r, 4096)}
}

func (b *boundedReader) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := b.r.ReadSlice('\n')
		b.total += int64(len(frag))
		if b.total > maxTotalBytes {
			return "", errReplyTooLarge
		}
		if len(buf)+len(frag) > maxLineBytes {
			return "", errLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return "", io.EOF
			}
			return "", errTruncatedLine
		}
		return "", err
	}
	for _, c := range buf {
		if c == 0 {
			return "", errInvalidFraming
		}
	}
	line := string(buf)
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, nil
}

func observeStream(stream io.ReadWriter, afterGreeting func(), encrypted bool, observedAt time.Time) Observation {
	obs := Observation{
		Encrypted:      encrypted,
		ObservedAtUnix: observedAt.Unix(),
	}
	br := newBoundedReader(stream)

	firstLine, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		if errors.Is(err, io.EOF) {
			obs.FailureReason = "greeting_eof"
		} else if isTimeout(err) {
			obs.FailureReason = "greeting_timeout"
		} else {
			obs.FailureReason = "greeting_incomplete"
		}
		return obs
	}
	if afterGreeting != nil {
		afterGreeting()
	}

	// SMTP greeting: 220 (ready) or 421/554 (service unavailable/rejected).
	if code, sep, _, ok := parseSMTPLine(firstLine); ok && (code == 220 || code == 421 || code == 554) {
		return observeSMTP(stream, br, code, sep, obs)
	}

	// IMAP greeting: "* OK", "* PREAUTH", "* BYE".
	if strings.HasPrefix(firstLine, "* ") {
		fields := splitASCIISpace(firstLine[2:])
		if len(fields) > 0 {
			status := strings.ToUpper(fields[0])
			if status == "OK" || status == "PREAUTH" || status == "BYE" {
				return observeIMAP(stream, br, status, obs)
			}
		}
	}

	// POP3 greeting: "+OK" or "-ERR".
	if isPOP3Status(firstLine, "+OK") || isPOP3Status(firstLine, "-ERR") {
		return observePOP3(stream, br, isPOP3Status(firstLine, "+OK"), obs)
	}

	obs.FailureReason = "unrecognized_protocol"
	return obs
}

func observeSMTP(stream io.Writer, br *boundedReader, greetCode int, greetSep byte, obs Observation) Observation {
	obs.Protocol = "smtp"
	obs.ReplyCode = greetCode
	if greetSep == '-' {
		if err := drainSMTPContinuation(br, greetCode); err != nil {
			obs.BytesReceived = br.total
			obs.FailureReason = "greeting_incomplete"
			return obs
		}
	}
	obs.BytesReceived = br.total
	if greetCode != 220 {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeAll(stream, "EHLO "+ehloDomain+"\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	firstReply, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	code, sep, _, ok := parseSMTPLine(firstReply)
	if !ok {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	obs.ReplyCode = code
	if code != 250 {
		if sep == '-' {
			_ = drainSMTPContinuation(br, code)
			obs.BytesReceived = br.total
		}
		_ = writeAll(stream, "QUIT\r\n")
		obs.FailureReason = "capabilities_rejected"
		return obs
	}

	// Per RFC 5321 §4.1.1.1, line 1 of a 250 EHLO reply is ehlo-greet (domain),
	// never an ESMTP capability keyword. Only lines 2..N carry extensions.
	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}
	if sep == '-' {
		lines := 1
		for {
			lines++
			if lines > maxReplyLines {
				obs.BytesReceived = br.total
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			line, err := br.readLine()
			obs.BytesReceived = br.total
			if err != nil {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			lCode, lSep, rest, lOK := parseSMTPLine(line)
			if !lOK || lCode != 250 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			parseSMTPCapabilityLine(rest, capSeen, authSeen, pwSeen, &obs.UpgradeOffered)
			if lSep != '-' {
				break
			}
		}
	}

	_ = writeAll(stream, "QUIT\r\n")
	obs.CapabilitiesComplete = true
	obs.CapabilityCount = len(capSeen)
	obs.AuthMechanisms = sortedBoundedKeys(authSeen, maxAuthMechanisms)
	obs.PasswordMechanisms = sortedBoundedKeys(pwSeen, maxAuthMechanisms)
	return obs
}

func drainSMTPContinuation(br *boundedReader, expectedCode int) error {
	for lines := 1; lines < maxReplyLines; lines++ {
		line, err := br.readLine()
		if err != nil {
			return err
		}
		code, sep, _, ok := parseSMTPLine(line)
		if !ok || code != expectedCode {
			return errInvalidFraming
		}
		if sep != '-' {
			return nil
		}
	}
	return errReplyTooLarge
}

func parseSMTPCapabilityLine(rest string, capSeen, authSeen, pwSeen map[string]struct{}, upgradeOffered *bool) {
	fields := splitASCIISpace(rest)
	if len(fields) == 0 {
		return
	}
	kw := strings.ToUpper(fields[0])
	switch {
	case kw == "STARTTLS":
		capSeen["STARTTLS"] = struct{}{}
		*upgradeOffered = true
	case kw == "AUTH":
		capSeen["AUTH"] = struct{}{}
		recordSMTPAuthMechanisms(fields[1:], authSeen, pwSeen)
	case strings.HasPrefix(kw, "AUTH="):
		// Legacy RFC 4954 §3 syntax: AUTH=PLAIN LOGIN
		capSeen["AUTH"] = struct{}{}
		mechs := make([]string, 0, len(fields))
		if first := strings.TrimPrefix(kw, "AUTH="); first != "" {
			mechs = append(mechs, first)
		}
		mechs = append(mechs, fields[1:]...)
		recordSMTPAuthMechanisms(mechs, authSeen, pwSeen)
	default:
		if isSASLToken(kw) {
			capSeen[kw] = struct{}{}
		}
	}
}

func recordSMTPAuthMechanisms(tokens []string, authSeen, pwSeen map[string]struct{}) {
	for _, raw := range tokens {
		m := strings.ToUpper(raw)
		if !isSASLToken(m) {
			continue
		}
		authSeen[m] = struct{}{}
		if m == "PLAIN" || m == "LOGIN" {
			pwSeen[m] = struct{}{}
		}
	}
}

func observeIMAP(stream io.Writer, br *boundedReader, greetStatus string, obs Observation) Observation {
	obs.Protocol = "imap"
	if greetStatus == "PREAUTH" {
		_ = writeAll(stream, imapTag+" LOGOUT\r\n")
		obs.FailureReason = "greeting_preauth"
		return obs
	}
	if greetStatus != "OK" {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeAll(stream, imapTag+" CAPABILITY\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	sawCapability := false
	hasIMAPToken := false
	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}

	for lines := 0; lines < maxReplyLines; lines++ {
		line, err := br.readLine()
		obs.BytesReceived = br.total
		if err != nil {
			obs.FailureReason = "capabilities_incomplete"
			return obs
		}
		if strings.HasPrefix(line, "* ") {
			uFields := splitASCIISpace(line[2:])
			if len(uFields) == 0 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			uKind := strings.ToUpper(uFields[0])
			if uKind == "CAPABILITY" {
				sawCapability = true
				parseIMAPCapabilityTokens(uFields[1:], capSeen, authSeen, pwSeen, &hasIMAPToken, &obs.UpgradeOffered, &obs.LoginDisabled)
				continue
			}
			if uKind == "BYE" {
				obs.FailureReason = "capabilities_rejected"
				return obs
			}
			continue
		}
		if hasCaseInsensitivePrefix(line, imapTag+" ") {
			rest := strings.TrimLeft(line[len(imapTag)+1:], " \t")
			tFields := splitASCIISpace(rest)
			if len(tFields) == 0 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			status := strings.ToUpper(tFields[0])
			_ = writeAll(stream, imapLogoutTag+" LOGOUT\r\n")
			if status != "OK" {
				obs.FailureReason = "capabilities_rejected"
				return obs
			}
			if !sawCapability {
				if tokens, ok := extractIMAPCapabilityCode(rest[len(tFields[0]):]); ok {
					sawCapability = true
					parseIMAPCapabilityTokens(tokens, capSeen, authSeen, pwSeen, &hasIMAPToken, &obs.UpgradeOffered, &obs.LoginDisabled)
				}
			}
			if !sawCapability || !hasIMAPToken {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			obs.CapabilitiesComplete = true
			obs.CapabilityCount = len(capSeen)
			obs.AuthMechanisms = sortedBoundedKeys(authSeen, maxAuthMechanisms)
			obs.PasswordMechanisms = sortedBoundedKeys(pwSeen, maxAuthMechanisms)
			return obs
		}
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	obs.FailureReason = "capabilities_incomplete"
	return obs
}

func extractIMAPCapabilityCode(afterStatus string) ([]string, bool) {
	trimmed := strings.TrimLeft(afterStatus, " \t")
	if !strings.HasPrefix(trimmed, "[") {
		return nil, false
	}
	end := strings.IndexByte(trimmed, ']')
	if end <= 1 {
		return nil, false
	}
	fields := splitASCIISpace(trimmed[1:end])
	if len(fields) < 2 || !strings.EqualFold(fields[0], "CAPABILITY") {
		return nil, false
	}
	return fields[1:], true
}

func parseIMAPCapabilityTokens(tokens []string, capSeen, authSeen, pwSeen map[string]struct{}, hasIMAPToken, upgradeOffered, loginDisabled *bool) {
	for _, raw := range tokens {
		tok := strings.ToUpper(raw)
		if tok == "" {
			continue
		}
		if tok == "IMAP4REV1" || tok == "IMAP4REV2" || tok == "IMAP4" {
			*hasIMAPToken = true
		}
		if tok == "STARTTLS" {
			*upgradeOffered = true
		}
		if tok == "LOGINDISABLED" {
			*loginDisabled = true
		}
		if strings.HasPrefix(tok, "AUTH=") {
			mech := strings.TrimPrefix(tok, "AUTH=")
			if isSASLToken(mech) {
				authSeen[mech] = struct{}{}
				// Per catalog SCRIBE-MAIL-CAPABILITIES-IMAP-CLEAR-AUTH:
				// AUTH=PLAIN advertises cleartext PLAIN authentication; LOGIN policy is separate.
				if mech == "PLAIN" {
					pwSeen["PLAIN"] = struct{}{}
				}
			}
		}
		if isIMAPCapToken(tok) {
			capSeen[tok] = struct{}{}
		}
	}
}

func observePOP3(stream io.Writer, br *boundedReader, greetOK bool, obs Observation) Observation {
	obs.Protocol = "pop3"
	if !greetOK {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeAll(stream, "CAPA\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	firstReply, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	if isPOP3Status(firstReply, "-ERR") {
		_ = writeAll(stream, "QUIT\r\n")
		obs.FailureReason = "capabilities_rejected"
		return obs
	}
	if !isPOP3Status(firstReply, "+OK") {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}
	for lines := 0; lines < maxReplyLines; lines++ {
		line, err := br.readLine()
		obs.BytesReceived = br.total
		if err != nil {
			obs.FailureReason = "capabilities_incomplete"
			return obs
		}
		if line == "." {
			_ = writeAll(stream, "QUIT\r\n")
			obs.CapabilitiesComplete = true
			obs.CapabilityCount = len(capSeen)
			obs.AuthMechanisms = sortedBoundedKeys(authSeen, maxAuthMechanisms)
			obs.PasswordMechanisms = sortedBoundedKeys(pwSeen, maxAuthMechanisms)
			return obs
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		fields := splitASCIISpace(line)
		if len(fields) == 0 {
			continue
		}
		tag := strings.ToUpper(fields[0])
		if isSASLToken(tag) {
			capSeen[tag] = struct{}{}
		}
		switch tag {
		case "STLS":
			obs.UpgradeOffered = true
		case "USER":
			pwSeen["USER"] = struct{}{}
		case "SASL":
			for _, raw := range fields[1:] {
				m := strings.ToUpper(raw)
				if !isSASLToken(m) {
					continue
				}
				authSeen[m] = struct{}{}
				if m == "PLAIN" || m == "LOGIN" {
					pwSeen[m] = struct{}{}
				}
			}
		}
	}

	obs.FailureReason = "capabilities_incomplete"
	return obs
}

func parseSMTPLine(line string) (code int, sep byte, rest string, ok bool) {
	if len(line) < 3 {
		return 0, 0, "", false
	}
	for i := 0; i < 3; i++ {
		if line[i] < '0' || line[i] > '9' {
			return 0, 0, "", false
		}
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	if len(line) == 3 {
		return code, 0, "", true
	}
	sep = line[3]
	if sep != ' ' && sep != '-' {
		return 0, 0, "", false
	}
	return code, sep, line[4:], true
}

func isPOP3Status(line, prefix string) bool {
	if !strings.HasPrefix(line, prefix) {
		return false
	}
	if len(line) == len(prefix) {
		return true
	}
	next := line[len(prefix)]
	return next == ' ' || next == '\t'
}

func hasCaseInsensitivePrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func splitASCIISpace(s string) []string {
	var fields []string
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if start >= 0 {
				fields = append(fields, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		fields = append(fields, s[start:])
	}
	return fields
}

func isSASLToken(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isIMAPCapToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=' || c == '.' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func sortedBoundedKeys(set map[string]struct{}, limit int) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func writeAll(w io.Writer, s string) error {
	for len(s) > 0 {
		n, err := io.WriteString(w, s)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		s = s[n:]
	}
	return nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
