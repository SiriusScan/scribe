// Package tlscap provides a bounded, read-only TLS certificate-chain observation
// capability using Go's standard library for local X.509 evaluation.
package tlscap

import (
	"bytes"
	"context"
	"crypto/dsa" //nolint:staticcheck // inspect legacy DSA keys when presented by peers
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/scribe"
)

const (
	// Name is the registered capability name for local certificate-chain inspection.
	Name = "tls.certificate_chain"

	defaultTimeout     = 5 * time.Second
	maxChainCerts       = 16
	maxTrustPEMBytes    = 64 << 10
	maxTrustAnchors     = 32
	maxSharedKeyRecords = 256
	maxDNBytes          = 256
	maxHostNameBytes    = 253
	maxTrustStoreIDLen  = 64
	maxSourceLen        = 128
)

var (
	oidCommonName  = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidMD2WithRSA  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 2}
	oidMD4WithRSA  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 3}
	oidMD5WithRSA  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}
	oidSHA1WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA1RSAOIW  = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 29}
	oidDSAWithSHA1 = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 3}
	oidECDSASHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
)

// SharedKeyRecord is a host-owned, trusted vendor-confirmed compromised-key
// policy record binding an exact leaf certificate or SPKI SHA-256 digest to
// its curated provenance source and list revision. Records are configured only
// by the host embedder and never accepted from Lua args or target metadata.
type SharedKeyRecord struct {
	RecordID     string
	Source       string
	ListRevision string
	CertSHA256   string
	SPKISHA256   string
}

// Options bounds one certificate-chain observation. Zero fields use finite defaults.
type Options struct {
	// Timeout bounds TCP dial and the single TLS handshake; zero uses five seconds.
	Timeout time.Duration
	// Now supplies the observation clock; nil uses time.Now.
	Now func() time.Time
	// Roots optionally supplies a host-configured default CA trust anchor pool,
	// used instead of x509.SystemCertPool unless the caller selects trust_store_mode
	// "none" or supplies explicit custom PEM anchors.
	Roots *x509.CertPool
	// TrustStoreID labels the injected trust store (defaults to "injected" when
	// Roots or RootCerts is set, or "system" for the OS trust store).
	TrustStoreID string
	// RootCerts optionally supplies the parsed certificates in the injected trust
	// store for exact anchor digest matching and local OCSP issuer verification.
	// If Roots is nil and RootCerts is non-empty, a CertPool is built from RootCerts.
	RootCerts []*x509.Certificate
	// KnownSharedKeys optionally supplies host-owned, vendor-confirmed compromised
	// leaf certificate/SPKI records evaluated strictly against the presented leaf.
	KnownSharedKeys []SharedKeyRecord
}

// Client inspects the presented TLS certificate chain of the task's TCP endpoint.
type Client struct {
	timeout         time.Duration
	now             func() time.Time
	roots           *x509.CertPool
	trustStoreID    string
	rootCerts       []*x509.Certificate
	anchorBySHA     map[string]*x509.Certificate
	knownSharedKeys []SharedKeyRecord
}

// New creates a bounded certificate-chain capability client.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("TLS certificate-chain timeout must be positive")
	}
	if options.TrustStoreID != "" && !isValidTrustStoreID(options.TrustStoreID) {
		return nil, fmt.Errorf("invalid TLS certificate-chain trust_store_id")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	roots := options.Roots
	var rootCerts []*x509.Certificate
	var anchorBySHA map[string]*x509.Certificate
	if len(options.RootCerts) > 0 {
		if len(options.RootCerts) > maxTrustAnchors {
			return nil, fmt.Errorf("TLS certificate-chain root certificates exceed maximum %d", maxTrustAnchors)
		}
		if roots == nil {
			roots = x509.NewCertPool()
		}
		rootCerts = make([]*x509.Certificate, 0, len(options.RootCerts))
		anchorBySHA = make(map[string]*x509.Certificate, len(options.RootCerts))
		for _, cert := range options.RootCerts {
			if cert == nil {
				return nil, fmt.Errorf("TLS certificate-chain root certificate must not be nil")
			}
			if options.Roots == nil {
				roots.AddCert(cert)
			}
			rootCerts = append(rootCerts, cert)
			anchorBySHA[sha256Hex(cert.Raw)] = cert
		}
	}
	var sharedKeys []SharedKeyRecord
	if len(options.KnownSharedKeys) > 0 {
		if len(options.KnownSharedKeys) > maxSharedKeyRecords {
			return nil, fmt.Errorf("TLS certificate-chain known shared-key records exceed maximum %d", maxSharedKeyRecords)
		}
		seenIDs := make(map[string]bool, len(options.KnownSharedKeys))
		sharedKeys = make([]SharedKeyRecord, 0, len(options.KnownSharedKeys))
		for _, rec := range options.KnownSharedKeys {
			if err := validateSharedKeyRecord(rec); err != nil {
				return nil, err
			}
			if seenIDs[rec.RecordID] {
				return nil, fmt.Errorf("duplicate known shared-key record_id %q", rec.RecordID)
			}
			seenIDs[rec.RecordID] = true
			sharedKeys = append(sharedKeys, rec)
		}
	}
	return &Client{
		timeout:         timeout,
		now:             now,
		roots:           roots,
		trustStoreID:    options.TrustStoreID,
		rootCerts:       rootCerts,
		anchorBySHA:     anchorBySHA,
		knownSharedKeys: sharedKeys,
	}, nil
}

func validateSharedKeyRecord(rec SharedKeyRecord) error {
	if !isValidTrustStoreID(rec.RecordID) {
		return fmt.Errorf("invalid known shared-key record_id")
	}
	if len(rec.Source) == 0 || len(rec.Source) > maxSourceLen || !utf8.ValidString(rec.Source) {
		return fmt.Errorf("invalid known shared-key source for %q", rec.RecordID)
	}
	for _, r := range rec.Source {
		if r < 32 || r == 127 {
			return fmt.Errorf("invalid control character in known shared-key source for %q", rec.RecordID)
		}
	}
	if !isValidTrustStoreID(rec.ListRevision) {
		return fmt.Errorf("invalid known shared-key list_revision for %q", rec.RecordID)
	}
	hasCert := rec.CertSHA256 != ""
	hasSPKI := rec.SPKISHA256 != ""
	if !hasCert && !hasSPKI {
		return fmt.Errorf("known shared-key record %q requires CertSHA256 or SPKISHA256", rec.RecordID)
	}
	if hasCert && !isHex64(rec.CertSHA256) {
		return fmt.Errorf("known shared-key record %q has invalid CertSHA256", rec.RecordID)
	}
	if hasSPKI && !isHex64(rec.SPKISHA256) {
		return fmt.Errorf("known shared-key record %q has invalid SPKISHA256", rec.RecordID)
	}
	return nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Function implements scribe.Function with default finite options.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	c, _ := New(Options{})
	return c.Function(ctx, target, args)
}

type callOptions struct {
	sni                    string
	expectedName           string
	trustStoreID           string
	trustStoreMode         string
	trustAnchorsPEM        string
	knownSharedKeyRecordID string
}

// Function performs one ordinary TLS handshake against the task's TCP endpoint,
// closes the connection without sending application data, and returns bounded,
// locally evaluated X.509 certificate-chain facts. No remote trust, CRL, or OCSP
// lookups are performed.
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
	opts, err := parseCallOptions(args)
	if err != nil {
		return nil, err
	}

	sni, expectedName, expectedNameType := resolveNames(target, opts)
	trustCfg, err := c.loadTrustStore(opts)
	if err != nil {
		return nil, err
	}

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

	// One ordinary TLS handshake; InsecureSkipVerify captures invalid, expired,
	// self-signed, or mismatched peer chains for explicit local X.509 evaluation.
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // local X.509 evaluation runs below
		ServerName:         sni,
	}
	secure := tls.Client(conn, tlsCfg)
	if err := secure.HandshakeContext(dialCtx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	observedAt := c.now().UTC()
	state := secure.ConnectionState()
	_ = secure.Close()

	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("peer presented no certificates")
	}

	return evaluateChainState(state, observedAt, sni, expectedName, expectedNameType, trustCfg, c.knownSharedKeys, opts.knownSharedKeyRecordID), nil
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
		case "expected_name":
			s, ok := v.(string)
			if !ok || !isValidHostOrIP(s) {
				return opts, fmt.Errorf("invalid expected_name option")
			}
			opts.expectedName = s
		case "trust_store_id":
			s, ok := v.(string)
			if !ok || !isValidTrustStoreID(s) {
				return opts, fmt.Errorf("invalid trust_store_id option")
			}
			opts.trustStoreID = s
		case "trust_store_mode":
			s, ok := v.(string)
			if !ok || (s != "system" && s != "custom" && s != "none") {
				return opts, fmt.Errorf("trust_store_mode must be 'system', 'custom', or 'none'")
			}
			opts.trustStoreMode = s
		case "trust_anchors_pem":
			s, ok := v.(string)
			if !ok || len(s) == 0 || len(s) > maxTrustPEMBytes {
				return opts, fmt.Errorf("trust_anchors_pem must be a nonempty string up to 64 KiB")
			}
			opts.trustAnchorsPEM = s
		case "known_shared_key_record_id":
			s, ok := v.(string)
			if !ok || !isValidTrustStoreID(s) {
				return opts, fmt.Errorf("invalid known_shared_key_record_id option")
			}
			opts.knownSharedKeyRecordID = s
		default:
			return opts, fmt.Errorf("unsupported %s option %q", Name, k)
		}
	}
	if opts.trustAnchorsPEM != "" && opts.trustStoreMode != "" && opts.trustStoreMode != "custom" {
		return opts, fmt.Errorf("trust_anchors_pem requires trust_store_mode 'custom'")
	}
	if opts.trustStoreMode == "custom" && opts.trustAnchorsPEM == "" {
		return opts, fmt.Errorf("trust_store_mode 'custom' requires trust_anchors_pem")
	}
	return opts, nil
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

func isValidHostOrIP(name string) bool {
	if len(name) == 0 || len(name) > maxHostNameBytes {
		return false
	}
	if net.ParseIP(name) != nil {
		return true
	}
	return isValidDNSName(name)
}

func isValidTrustStoreID(id string) bool {
	if len(id) == 0 || len(id) > maxTrustStoreIDLen {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == ':' || r == '/') {
			return false
		}
	}
	return true
}

func resolveNames(target scribe.Target, opts callOptions) (sni, expectedName, expectedNameType string) {
	if opts.sni != "" {
		sni = opts.sni
	} else if target.Host != "" && net.ParseIP(target.Host) == nil {
		sni = target.Host
	}

	switch {
	case opts.expectedName != "":
		expectedName = opts.expectedName
	case sni != "":
		expectedName = sni
	case target.Host != "":
		expectedName = target.Host
	}

	switch {
	case expectedName == "":
		expectedNameType = "none"
	case net.ParseIP(expectedName) != nil:
		expectedNameType = "ip"
	default:
		expectedNameType = "dns"
	}
	return sni, expectedName, expectedNameType
}

type trustStoreConfig struct {
	storeID       string
	available     bool
	roots         *x509.CertPool
	customAnchors []*x509.Certificate
	anchorBySHA   map[string]*x509.Certificate
}

func (c *Client) loadTrustStore(opts callOptions) (trustStoreConfig, error) {
	if opts.trustStoreMode == "none" {
		return trustStoreConfig{}, nil
	}
	if opts.trustAnchorsPEM != "" {
		pool := x509.NewCertPool()
		var anchors []*x509.Certificate
		bySHA := make(map[string]*x509.Certificate)
		rest := []byte(opts.trustAnchorsPEM)
		for len(bytes.TrimSpace(rest)) > 0 {
			block, next := pem.Decode(rest)
			if block == nil {
				return trustStoreConfig{}, fmt.Errorf("invalid PEM block in trust_anchors_pem")
			}
			rest = next
			if block.Type != "CERTIFICATE" {
				return trustStoreConfig{}, fmt.Errorf("unexpected PEM block type %q in trust_anchors_pem", block.Type)
			}
			if len(anchors) >= maxTrustAnchors {
				return trustStoreConfig{}, fmt.Errorf("trust_anchors_pem exceeds maximum %d certificates", maxTrustAnchors)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return trustStoreConfig{}, fmt.Errorf("parse trust anchor certificate: %w", err)
			}
			pool.AddCert(cert)
			anchors = append(anchors, cert)
			bySHA[sha256Hex(cert.Raw)] = cert
		}
		if len(anchors) == 0 {
			return trustStoreConfig{}, fmt.Errorf("trust_anchors_pem contained no certificates")
		}
		id := opts.trustStoreID
		if id == "" {
			id = "custom"
		}
		return trustStoreConfig{
			storeID:       id,
			available:     true,
			roots:         pool,
			customAnchors: anchors,
			anchorBySHA:   bySHA,
		}, nil
	}

	if c.roots != nil {
		id := opts.trustStoreID
		if id == "" {
			id = c.trustStoreID
		}
		if id == "" {
			id = "injected"
		}
		return trustStoreConfig{
			storeID:       id,
			available:     true,
			roots:         c.roots,
			customAnchors: c.rootCerts,
			anchorBySHA:   c.anchorBySHA,
		}, nil
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		return trustStoreConfig{}, nil
	}
	id := opts.trustStoreID
	if id == "" {
		id = "system"
	}
	return trustStoreConfig{
		storeID:   id,
		available: true,
		roots:     pool,
	}, nil
}

func evaluateChainState(state tls.ConnectionState, observedAt time.Time, sni, expectedName, expectedNameType string, trustCfg trustStoreConfig, knownSharedKeys []SharedKeyRecord, knownSharedKeyRecordID string) map[string]any {
	totalLen := len(state.PeerCertificates)
	truncated := totalLen > maxChainCerts
	certs := state.PeerCertificates
	if truncated {
		certs = certs[:maxChainCerts]
	}
	leaf := certs[0]
	obsUnix := observedAt.UTC().Unix()
	obsComplete := !truncated && obsUnix > 0

	trustInfo, verifiedChains, verifyErr := evaluateTrust(certs, observedAt, trustCfg)
	presentedPath, presentedAmbiguous := evaluatePresentedIssuerPath(certs)
	nameInfo := evaluateName(leaf, expectedName)
	orderInfo := evaluateChainOrder(certs)
	extraInfo := evaluateExtraCerts(certs, trustInfo.pathTrusted, verifiedChains)
	constraintsInfo := evaluateConstraints(certs, verifyErr)

	issuer := findLeafIssuer(leaf, certs, verifiedChains, trustCfg)
	ocspInfo := evaluateOCSP(leaf, issuer, state.OCSPResponse, observedAt)
	sharedKeyInfo := evaluateKnownSharedKey(leaf, knownSharedKeys, knownSharedKeyRecordID)

	certRecords := make([]any, len(certs))
	for i, cert := range certs {
		certRecords[i] = buildCertRecord(cert, i, trustCfg)
	}

	return map[string]any{
		"observation_complete": obsComplete,
		"observed_at_unix":     obsUnix,
		"tls_version":          tlsVersionName(state.Version),
		"tls_version_code":     int64(state.Version),
		"cipher_suite":         tls.CipherSuiteName(state.CipherSuite),
		"sni":                  sni,
		"expected_name":        expectedName,
		"expected_name_type":   expectedNameType,
		"chain_length":         int64(totalLen),
		"chain_truncated":      truncated,
		"trust": map[string]any{
			"store_id":                    trustCfg.storeID,
			"store_available":             trustCfg.available,
			"evaluated":                   trustInfo.evaluated,
			"verified":                    trustInfo.verified,
			"path_trusted":                trustInfo.pathTrusted,
			"untrusted_reason":            trustInfo.untrustedReason,
			"leaf_is_trust_anchor":        isTrustAnchor(leaf, trustCfg),
			"verified_anchor_sha256":      trustInfo.verifiedAnchorSHA256,
			"verified_anchor_spki_sha256": trustInfo.verifiedAnchorSPKISHA256,
			"verified_chain_positions":    trustInfo.verifiedPositions,
			"verified_paths":              trustInfo.verifiedPaths,
			"presented_issuer_path":       presentedPath,
			"presented_path_ambiguous":    presentedAmbiguous,
		},
		"name_check":       nameInfo,
		"chain_order":      orderInfo,
		"extra_certs":      extraInfo,
		"constraints":      constraintsInfo,
		"known_shared_key": sharedKeyInfo,
		"ocsp": map[string]any{
			"must_staple_required": ocspInfo.MustStapleRequired,
			"staple_present":       ocspInfo.StaplePresent,
			"staple_verified":      ocspInfo.StapleVerified,
			"staple_fresh":         ocspInfo.StapleFresh,
			"staple_status":        ocspInfo.StapleStatus,
			"revocation_time_unix": ocspInfo.RevocationTimeUnix,
		},
		"certificates": certRecords,
	}
}

// evaluateKnownSharedKey matches ONLY the presented leaf certificate/SPKI
// against host-owned trusted vendor-confirmed records. Non-leaf chain members
// are never treated as the endpoint's own private key.
func evaluateKnownSharedKey(leaf *x509.Certificate, records []SharedKeyRecord, recordID string) map[string]any {
	res := map[string]any{
		"evaluated":         false,
		"matched":           false,
		"status":            "no_trusted_records",
		"record_id":         "",
		"provenance_source": "",
		"list_revision":     "",
		"matched_digest":    "",
		"match_target":      "",
	}
	if leaf == nil || len(records) == 0 {
		return res
	}
	leafCertSHA := sha256Hex(leaf.Raw)
	leafSPKISHA := sha256Hex(leaf.RawSubjectPublicKeyInfo)

	matchRecord := func(rec SharedKeyRecord) (string, string, bool) {
		if rec.CertSHA256 != "" && rec.CertSHA256 == leafCertSHA {
			return leafCertSHA, "leaf_cert_sha256", true
		}
		if rec.SPKISHA256 != "" && rec.SPKISHA256 == leafSPKISHA {
			return leafSPKISHA, "leaf_spki_sha256", true
		}
		return "", "", false
	}

	if recordID != "" {
		for _, rec := range records {
			if rec.RecordID != recordID {
				continue
			}
			res["evaluated"] = true
			res["record_id"] = rec.RecordID
			res["list_revision"] = rec.ListRevision
			if digest, target, ok := matchRecord(rec); ok {
				res["matched"] = true
				res["status"] = "matched"
				res["provenance_source"] = rec.Source
				res["matched_digest"] = digest
				res["match_target"] = target
			} else {
				res["status"] = "not_matched"
			}
			return res
		}
		res["status"] = "record_not_found"
		return res
	}

	res["evaluated"] = true
	res["status"] = "not_matched"
	for _, rec := range records {
		if digest, target, ok := matchRecord(rec); ok {
			res["matched"] = true
			res["status"] = "matched"
			res["record_id"] = rec.RecordID
			res["provenance_source"] = rec.Source
			res["list_revision"] = rec.ListRevision
			res["matched_digest"] = digest
			res["match_target"] = target
			return res
		}
	}
	return res
}

type trustEvalResult struct {
	evaluated                bool
	verified                 bool
	pathTrusted              bool
	untrustedReason          string
	verifiedAnchorSHA256     string
	verifiedAnchorSPKISHA256 string
	verifiedPositions        []any
	verifiedPaths            []any
}

func evaluateTrust(certs []*x509.Certificate, observedAt time.Time, trustCfg trustStoreConfig) (trustEvalResult, [][]*x509.Certificate, error) {
	res := trustEvalResult{verifiedPositions: []any{}, verifiedPaths: []any{}}
	if !trustCfg.available || trustCfg.roots == nil {
		return res, nil, nil
	}
	res.evaluated = true
	leaf := certs[0]
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}

	// Strict check at observedAt for ServerAuth.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         trustCfg.roots,
		CurrentTime:   observedAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		res.verified = true
	}

	// Path-trust check uses ExtKeyUsageAny so wrong-EKU does not masquerade as untrusted CA.
	chains, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         trustCfg.roots,
		CurrentTime:   observedAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		var invErr x509.CertificateInvalidError
		// Isolate pure leaf expiry / not-yet-valid from trust-chain membership.
		if errors.As(err, &invErr) && invErr.Reason == x509.Expired &&
			(observedAt.After(leaf.NotAfter) || observedAt.Before(leaf.NotBefore)) &&
			!leaf.NotAfter.Before(leaf.NotBefore) {
			midTime := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
			retryChains, retryErr := leaf.Verify(x509.VerifyOptions{
				Intermediates: intermediates,
				Roots:         trustCfg.roots,
				CurrentTime:   midTime,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			})
			if retryErr == nil {
				chains, err = retryChains, nil
			} else {
				err = retryErr
			}
		}
	}

	if err == nil && len(chains) > 0 {
		res.pathTrusted = true
		anchor := chains[0][len(chains[0])-1]
		res.verifiedAnchorSHA256 = sha256Hex(anchor.Raw)
		res.verifiedAnchorSPKISHA256 = sha256Hex(anchor.RawSubjectPublicKeyInfo)
		res.verifiedPositions = collectVerifiedPositions(certs, chains)
		res.verifiedPaths = collectVerifiedPaths(certs, chains)
		return res, chains, nil
	}

	res.pathTrusted = false
	res.untrustedReason = classifyVerifyError(leaf, trustCfg, err)
	return res, nil, err
}

func classifyVerifyError(leaf *x509.Certificate, trustCfg trustStoreConfig, err error) string {
	if err == nil {
		return ""
	}
	var unkErr x509.UnknownAuthorityError
	if errors.As(err, &unkErr) {
		if isSelfSigned(leaf) && !isTrustAnchor(leaf, trustCfg) {
			return "self_signed_untrusted"
		}
		return "unknown_authority"
	}
	var invErr x509.CertificateInvalidError
	if errors.As(err, &invErr) {
		switch invErr.Reason {
		case x509.Expired:
			return "intermediate_expired"
		case x509.NotAuthorizedToSign, x509.TooManyIntermediates, x509.CANotAuthorizedForThisName,
			x509.NameConstraintsWithoutSANs, x509.TooManyConstraints:
			return "constraint_violation"
		default:
			return "chain_invalid"
		}
	}
	if strings.Contains(strings.ToLower(err.Error()), "signature") {
		return "invalid_signature"
	}
	return "chain_error"
}

func collectVerifiedPositions(certs []*x509.Certificate, chains [][]*x509.Certificate) []any {
	inPath := make(map[string]bool)
	for _, chain := range chains {
		for _, member := range chain {
			inPath[string(member.Raw)] = true
		}
	}
	positions := make([]any, 0, len(certs))
	for i, cert := range certs {
		if inPath[string(cert.Raw)] {
			positions = append(positions, int64(i))
		}
	}
	return positions
}

// collectVerifiedPaths returns bounded issuer/anchor summaries for every verified
// path returned by x509.Verify (up to 8 paths) so callers can detect alternate
// valid non-distrusted paths and never confuse extraneous presented certs with
// actual certification-path members.
func collectVerifiedPaths(certs []*x509.Certificate, chains [][]*x509.Certificate) []any {
	limit := len(chains)
	if limit > 8 {
		limit = 8
	}
	out := make([]any, 0, limit)
	for _, chain := range chains[:limit] {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		issuers := make([]any, 0, len(chain))
		start := 1
		if len(chain) == 1 {
			// Single-cert self-signed trust anchor.
			start = 0
		}
		for idx := start; idx < len(chain); idx++ {
			member := chain[idx]
			pos := findCertPosition(certs, member)
			if pos < 0 {
				pos = len(certs)
			}
			issuers = append(issuers, map[string]any{
				"chain_position": int64(pos),
				"sha256":         sha256Hex(member.Raw),
				"spki_sha256":    sha256Hex(member.RawSubjectPublicKeyInfo),
			})
		}
		out = append(out, map[string]any{
			"anchor_sha256":      sha256Hex(anchor.Raw),
			"anchor_spki_sha256": sha256Hex(anchor.RawSubjectPublicKeyInfo),
			"issuers":            issuers,
		})
	}
	return out
}

// evaluatePresentedIssuerPath walks cryptographically verified parent signatures
// strictly upward from certs[0] (the leaf) within the presented chain. Any
// unrelated extra cert is excluded; if multiple distinct presented certs sign
// the same child, ambiguous is returned as true so distrust attribution is withheld.
func evaluatePresentedIssuerPath(certs []*x509.Certificate) ([]any, bool) {
	if len(certs) == 0 {
		return []any{}, false
	}
	leaf := certs[0]
	if isSelfSigned(leaf) {
		return []any{map[string]any{
			"chain_position": int64(0),
			"sha256":         sha256Hex(leaf.Raw),
			"spki_sha256":    sha256Hex(leaf.RawSubjectPublicKeyInfo),
		}}, false
	}
	visited := map[int]bool{0: true}
	var path []any
	cur := leaf
	for step := 0; step < len(certs); step++ {
		if isSelfSigned(cur) {
			break
		}
		var matches []int
		seenRaw := map[string]bool{}
		for i := 1; i < len(certs); i++ {
			if visited[i] {
				continue
			}
			cand := certs[i]
			if bytes.Equal(cur.RawIssuer, cand.RawSubject) && verifyRawSignature(cur, cand) {
				if !seenRaw[string(cand.Raw)] {
					seenRaw[string(cand.Raw)] = true
					matches = append(matches, i)
				}
			}
		}
		if len(matches) == 0 {
			break
		}
		if len(matches) > 1 {
			return []any{}, true
		}
		idx := matches[0]
		visited[idx] = true
		parent := certs[idx]
		path = append(path, map[string]any{
			"chain_position": int64(idx),
			"sha256":         sha256Hex(parent.Raw),
			"spki_sha256":    sha256Hex(parent.RawSubjectPublicKeyInfo),
		})
		cur = parent
	}
	if path == nil {
		path = []any{}
	}
	return path, false
}

func evaluateName(leaf *x509.Certificate, expectedName string) map[string]any {
	if expectedName == "" {
		return map[string]any{
			"evaluated": false,
			"matched":   false,
			"error":     "",
		}
	}
	err := leaf.VerifyHostname(expectedName)
	if err == nil {
		return map[string]any{
			"evaluated": true,
			"matched":   true,
			"error":     "",
		}
	}
	reason := "hostname_mismatch"
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		reason = "no_sans"
	}
	return map[string]any{
		"evaluated": true,
		"matched":   false,
		"error":     reason,
	}
}

func evaluateChainOrder(certs []*x509.Certificate) map[string]any {
	if len(certs) < 2 {
		return map[string]any{
			"ordered":            true,
			"first_bad_position": int64(-1),
		}
	}
	for i := 0; i < len(certs)-1; i++ {
		child, parent := certs[i], certs[i+1]
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) || !verifyRawSignature(child, parent) {
			return map[string]any{
				"ordered":            false,
				"first_bad_position": int64(i + 1),
			}
		}
	}
	return map[string]any{
		"ordered":            true,
		"first_bad_position": int64(-1),
	}
}

func evaluateExtraCerts(certs []*x509.Certificate, pathTrusted bool, verifiedChains [][]*x509.Certificate) map[string]any {
	if !pathTrusted || len(verifiedChains) == 0 {
		return map[string]any{
			"evaluated":            false,
			"has_extra":            false,
			"first_extra_position": int64(-1),
			"extra_count":          int64(0),
		}
	}
	inPath := make(map[string]bool)
	for _, chain := range verifiedChains {
		for _, member := range chain {
			inPath[string(member.Raw)] = true
		}
	}
	firstExtra := int64(-1)
	extraCount := int64(0)
	for i := 1; i < len(certs); i++ {
		if !inPath[string(certs[i].Raw)] {
			if firstExtra < 0 {
				firstExtra = int64(i)
			}
			extraCount++
		}
	}
	return map[string]any{
		"evaluated":            true,
		"has_extra":            extraCount > 0,
		"first_extra_position": firstExtra,
		"extra_count":          extraCount,
	}
}

func evaluateConstraints(certs []*x509.Certificate, verifyErr error) map[string]any {
	firstPos := int64(-1)
	seen := make(map[string]bool)
	var reasons []any
	addReason := func(pos int, reason string) {
		if firstPos < 0 || int64(pos) < firstPos {
			firstPos = int64(pos)
		}
		if !seen[reason] && len(reasons) < 12 {
			seen[reason] = true
			reasons = append(reasons, reason)
		}
	}

	// 1. Leaf keyUsage compatibility (RFC 5280 §4.2.1.3 / TLS server role).
	leaf := certs[0]
	if leaf.KeyUsage != 0 {
		switch leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			if leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) == 0 {
				addReason(0, "leaf_incompatible_key_usage")
			}
		case *ecdsa.PublicKey, ed25519.PublicKey:
			if leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyAgreement) == 0 {
				addReason(0, "leaf_incompatible_key_usage")
			}
		}
	}

	// 2. Unhandled critical extensions on any presented cert.
	for i, cert := range certs {
		if len(cert.UnhandledCriticalExtensions) > 0 {
			addReason(i, "unhandled_critical_extension")
		}
	}

	// 3. BasicConstraints, KeyUsageCertSign, and MaxPathLen on issuers in the presented chain.
	// Build issuer links from leaf upwards within the presented chain.
	path := []*x509.Certificate{leaf}
	pathPositions := []int{0}
	visited := map[int]bool{0: true}
	for len(path) < len(certs) {
		cur := path[len(path)-1]
		if isSelfSigned(cur) {
			break
		}
		foundIdx := -1
		for i := 1; i < len(certs); i++ {
			if visited[i] {
				continue
			}
			if bytes.Equal(cur.RawIssuer, certs[i].RawSubject) && verifyRawSignature(cur, certs[i]) {
				foundIdx = i
				break
			}
		}
		if foundIdx < 0 {
			break
		}
		visited[foundIdx] = true
		path = append(path, certs[foundIdx])
		pathPositions = append(pathPositions, foundIdx)
	}

	for idx := 1; idx < len(path); idx++ {
		ca := path[idx]
		pos := pathPositions[idx]
		if !ca.BasicConstraintsValid || !ca.IsCA {
			addReason(pos, "issuer_not_ca")
		}
		if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			addReason(pos, "issuer_missing_key_usage_cert_sign")
		}
		if ca.BasicConstraintsValid && ca.IsCA && (ca.MaxPathLen > 0 || ca.MaxPathLenZero) {
			// Count non-self-issued intermediate CAs strictly between leaf (0) and this CA (idx).
			subIntermediates := 0
			for j := 1; j < idx; j++ {
				if !bytes.Equal(path[j].RawIssuer, path[j].RawSubject) {
					subIntermediates++
				}
			}
			if subIntermediates > ca.MaxPathLen {
				addReason(pos, "path_len_exceeded")
			}
		}
	}

	// 4. Constraint errors reported by Go crypto/x509.Verify (e.g., name constraints or trust-anchor pathLen).
	var invErr x509.CertificateInvalidError
	if errors.As(verifyErr, &invErr) {
		pos := findCertPosition(certs, invErr.Cert)
		if pos < 0 {
			pos = 0
		}
		switch invErr.Reason {
		case x509.NotAuthorizedToSign:
			addReason(pos, "not_authorized_to_sign")
		case x509.TooManyIntermediates:
			addReason(pos, "path_len_exceeded")
		case x509.CANotAuthorizedForThisName:
			addReason(pos, "name_constraints_violated")
		case x509.NameConstraintsWithoutSANs:
			addReason(pos, "name_constraints_without_sans")
		case x509.TooManyConstraints:
			addReason(pos, "too_many_constraints")
		}
	}

	if reasons == nil {
		reasons = []any{}
	}
	return map[string]any{
		"violated":       len(reasons) > 0,
		"first_position": firstPos,
		"reasons":        reasons,
	}
}

func findCertPosition(certs []*x509.Certificate, target *x509.Certificate) int {
	if target == nil {
		return -1
	}
	for i, c := range certs {
		if bytes.Equal(c.Raw, target.Raw) {
			return i
		}
	}
	return -1
}

func findLeafIssuer(leaf *x509.Certificate, certs []*x509.Certificate, verifiedChains [][]*x509.Certificate, trustCfg trustStoreConfig) *x509.Certificate {
	for _, chain := range verifiedChains {
		if len(chain) > 1 {
			return chain[1]
		}
	}
	for _, cert := range certs[1:] {
		if bytes.Equal(leaf.RawIssuer, cert.RawSubject) && verifyRawSignature(leaf, cert) {
			return cert
		}
	}
	for _, anchor := range trustCfg.customAnchors {
		if bytes.Equal(leaf.RawIssuer, anchor.RawSubject) && verifyRawSignature(leaf, anchor) {
			return anchor
		}
	}
	return nil
}

func buildCertRecord(cert *x509.Certificate, position int, trustCfg trustStoreConfig) map[string]any {
	keyAlg, keyBits := inspectPublicKey(cert.PublicKey)
	sigAlgName, weakHash := inspectSignatureAlgorithm(cert)
	selfIssued := bytes.Equal(cert.RawIssuer, cert.RawSubject)
	selfSigned := selfIssued && verifyRawSignature(cert, cert)
	hasEKU := len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0
	ekuAllowsServer := !hasEKU
	if hasEKU {
		for _, usage := range cert.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				ekuAllowsServer = true
				break
			}
		}
	}
	roca := false
	if rsaKey, ok := cert.PublicKey.(*rsa.PublicKey); ok {
		roca = isROCAVulnerable(rsaKey.N)
	}

	serialHex := "00"
	if cert.SerialNumber != nil {
		b := cert.SerialNumber.Bytes()
		if len(b) > 0 {
			serialHex = hex.EncodeToString(b)
		}
	}

	return map[string]any{
		"chain_position":          int64(position),
		"subject_dn":              boundSafeUTF8(cert.Subject.String(), maxDNBytes),
		"issuer_dn":               boundSafeUTF8(cert.Issuer.String(), maxDNBytes),
		"sha256":                  sha256Hex(cert.Raw),
		"spki_sha256":             sha256Hex(cert.RawSubjectPublicKeyInfo),
		"serial_hex":              serialHex,
		"not_before_unix":         cert.NotBefore.UTC().Unix(),
		"not_after_unix":          cert.NotAfter.UTC().Unix(),
		"key_algorithm":           keyAlg,
		"key_bits":                int64(keyBits),
		"signature_algorithm":     sigAlgName,
		"weak_signature_hash":     weakHash,
		"is_ca":                   cert.BasicConstraintsValid && cert.IsCA,
		"basic_constraints_valid": cert.BasicConstraintsValid,
		"self_issued":             selfIssued,
		"self_signed":             selfSigned,
		"is_trust_anchor":         isTrustAnchor(cert, trustCfg),
		"has_eku":                 hasEKU,
		"eku_allows_server_auth":  ekuAllowsServer,
		"dns_san_count":           int64(len(cert.DNSNames)),
		"ip_san_count":            int64(len(cert.IPAddresses)),
		"embedded_nul_in_cn":      hasEmbeddedNULInCN(cert),
		"roca_vulnerable":         roca,
	}
}

func verifyRawSignature(child, parent *x509.Certificate) bool {
	if child == nil || parent == nil {
		return false
	}
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return cert != nil && bytes.Equal(cert.RawIssuer, cert.RawSubject) && verifyRawSignature(cert, cert)
}

func isTrustAnchor(cert *x509.Certificate, trustCfg trustStoreConfig) bool {
	if cert == nil || !trustCfg.available || trustCfg.roots == nil {
		return false
	}
	if len(trustCfg.anchorBySHA) > 0 {
		_, ok := trustCfg.anchorBySHA[sha256Hex(cert.Raw)]
		return ok
	}
	// System trust store: a self-signed cert that directly verifies against roots
	// with no intermediates and yields a single-element chain is a trust anchor.
	if !isSelfSigned(cert) {
		return false
	}
	checkTime := cert.NotBefore
	if !cert.NotAfter.Before(cert.NotBefore) {
		checkTime = cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) / 2)
	}
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:       trustCfg.roots,
		CurrentTime: checkTime,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return false
	}
	for _, chain := range chains {
		if len(chain) == 1 && bytes.Equal(chain[0].Raw, cert.Raw) {
			return true
		}
	}
	return false
}

func inspectPublicKey(pub any) (algorithm string, bits int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k != nil && k.N != nil {
			return "RSA", k.N.BitLen()
		}
		return "RSA", 0
	case *ecdsa.PublicKey:
		if k != nil && k.Curve != nil {
			return "ECDSA", k.Curve.Params().BitSize
		}
		return "ECDSA", 0
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		if k != nil && k.P != nil {
			return "DSA", k.P.BitLen()
		}
		return "DSA", 0
	default:
		return "unknown", 0
	}
}

type asn1CertOuter struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func inspectSignatureAlgorithm(cert *x509.Certificate) (name string, weakHash string) {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		name = cert.SignatureAlgorithm.String()
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA:
		return name, "md2"
	case x509.MD5WithRSA:
		return name, "md5"
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return name, "sha1"
	}
	// Inspect raw outer ASN.1 signatureAlgorithm OID (covers MD4 and non-enum OIDs).
	var outer asn1CertOuter
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err == nil {
		oid := outer.SignatureAlgorithm.Algorithm
		switch {
		case oid.Equal(oidMD2WithRSA):
			return "MD2-RSA", "md2"
		case oid.Equal(oidMD4WithRSA):
			return "MD4-RSA", "md4"
		case oid.Equal(oidMD5WithRSA):
			return "MD5-RSA", "md5"
		case oid.Equal(oidSHA1WithRSA), oid.Equal(oidSHA1RSAOIW):
			return "SHA1-RSA", "sha1"
		case oid.Equal(oidDSAWithSHA1):
			return "DSA-SHA1", "sha1"
		case oid.Equal(oidECDSASHA1):
			return "ECDSA-SHA1", "sha1"
		}
	}
	if name == "" {
		name = "unknown"
	}
	return name, ""
}

// hasEmbeddedNULInCN performs a length-aware ASN.1 DER inspection of every
// commonName (OID 2.5.4.3) attribute in the certificate Subject.
func hasEmbeddedNULInCN(cert *x509.Certificate) bool {
	if strings.ContainsRune(cert.Subject.CommonName, 0) {
		return true
	}
	for _, atv := range cert.Subject.Names {
		if atv.Type.Equal(oidCommonName) {
			if s, ok := atv.Value.(string); ok && strings.ContainsRune(s, 0) {
				return true
			}
		}
	}
	// Parse RawSubject directly as ASN.1 RDNSequence for length-aware DER decoding.
	var rdns []asn1.RawValue
	if _, err := asn1.Unmarshal(cert.RawSubject, &rdns); err != nil {
		return false
	}
	for _, rdn := range rdns {
		var set []asn1.RawValue
		if _, err := asn1.UnmarshalWithParams(rdn.FullBytes, &set, "set"); err != nil {
			continue
		}
		for _, item := range set {
			var atv struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			if _, err := asn1.Unmarshal(item.FullBytes, &atv); err != nil {
				continue
			}
			if !atv.Type.Equal(oidCommonName) {
				continue
			}
			if rawASN1StringContainsNUL(atv.Value) {
				return true
			}
		}
	}
	return false
}

func rawASN1StringContainsNUL(v asn1.RawValue) bool {
	b := v.Bytes
	switch v.Tag {
	case asn1.TagBMPString: // UTF-16BE: 2 bytes per code unit
		for i := 0; i+1 < len(b); i += 2 {
			if b[i] == 0 && b[i+1] == 0 {
				return true
			}
		}
		return false
	case 28: // UniversalString (UTF-32BE): 4 bytes per code unit
		for i := 0; i+3 < len(b); i += 4 {
			if b[i] == 0 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 {
				return true
			}
		}
		return false
	default:
		return bytes.IndexByte(b, 0) >= 0
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func boundSafeUTF8(s string, maxBytes int) string {
	clean := strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(clean) <= maxBytes {
		return clean
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut]
}

var _ scribe.Function = Function
