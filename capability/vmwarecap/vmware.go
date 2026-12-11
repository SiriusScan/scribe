// Package vmwarecap performs one bounded, credential-free, read-only vSphere
// Web Services SOAP RetrieveServiceContent observation on an operator-selected
// TCP endpoint and extracts only typed vim.AboutInfo metadata.
//
// It never performs Login, creates sessions, follows redirects, stores cookies,
// honors environment proxies, or queries host/VM inventory.
package vmwarecap

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	// DefaultTimeout bounds one RetrieveServiceContent exchange when no tighter
	// context deadline is set.
	DefaultTimeout = 5 * time.Second
	// MaxResponseBytes caps the HTTP response body read from /sdk.
	MaxResponseBytes = 65536
	// DefaultEndpointPath is the documented vSphere Web Services SOAP path.
	DefaultEndpointPath = "/sdk"
	// SOAPAction is the SOAP 1.1 action header for the urn:vim25 namespace.
	SOAPAction = "urn:vim25/5.0"

	soapEnvelopeNS = "http://schemas.xmlsoap.org/soap/envelope/"
	vim25NS        = "urn:vim25"

	maxResponseHeaderBytes = 16 << 10
	maxXMLTokens           = 2048
	maxXMLDepth            = 16
	maxFieldBytes          = 256
	defaultUserAgent       = "Sirius-Scribe/1.0"
)

// ErrMissingAbout indicates a valid RetrieveServiceContentResponse envelope
// that omitted ServiceContent.about.
var ErrMissingAbout = errors.New("vmware RetrieveServiceContent response missing about block")

var canonicalRequestBody = []byte(
	`<?xml version="1.0" encoding="UTF-8"?>` +
		`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<soapenv:Body>` +
		`<RetrieveServiceContent xmlns="urn:vim25">` +
		`<_this type="ServiceInstance">ServiceInstance</_this>` +
		`</RetrieveServiceContent>` +
		`</soapenv:Body>` +
		`</soapenv:Envelope>`,
)

// CanonicalRequest returns a fresh copy of the fixed, credential-free SOAP 1.1
// RetrieveServiceContent request body sent to POST /sdk.
func CanonicalRequest() []byte {
	out := make([]byte, len(canonicalRequestBody))
	copy(out, canonicalRequestBody)
	return out
}

// Options configures a reusable VMware RetrieveServiceContent capability client.
type Options struct {
	// Timeout bounds one HTTP/HTTPS exchange. Zero uses DefaultTimeout.
	Timeout time.Duration
	// TLSConfig builds the client TLS configuration used when Target.TLS is true.
	// Nil uses verified TLS 1.2+.
	TLSConfig func(serverName string) *tls.Config
}

// Client performs bounded single-request VMware RetrieveServiceContent
// observations against an explicitly selected endpoint.
type Client struct {
	timeout   time.Duration
	tlsConfig func(serverName string) *tls.Config
}

// New creates a VMware RetrieveServiceContent client with validated options.
func New(options Options) (*Client, error) {
	if options.Timeout < 0 {
		return nil, errors.New("vmware about timeout must not be negative")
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

// AboutInfo holds the validated, typed scalar fields parsed from
// ServiceContent.about (vim.AboutInfo). Managed object references, inventory
// handles, and raw instance UUID values are never retained.
type AboutInfo struct {
	Name                  string
	FullName              string
	Vendor                string
	Version               string
	PatchLevel            string
	Build                 string
	LocaleVersion         string
	LocaleBuild           string
	OSType                string
	ProductLineID         string
	APIType               string
	APIVersion            string
	LicenseProductName    string
	LicenseProductVersion string
	InstanceUUIDPresent   bool
	UnknownFieldCount     int
}

// SOAPFaultError represents a SOAP 1.1 Fault returned by the endpoint.
type SOAPFaultError struct {
	FaultCode   string
	FaultString string
}

func (e *SOAPFaultError) Error() string {
	if e == nil {
		return "vmware SOAP fault"
	}
	if e.FaultCode != "" && e.FaultString != "" {
		return fmt.Sprintf("vmware SOAP fault (%s): %s", e.FaultCode, e.FaultString)
	}
	if e.FaultCode != "" {
		return fmt.Sprintf("vmware SOAP fault (%s)", e.FaultCode)
	}
	return "vmware SOAP fault"
}

var defaultClient = &Client{timeout: DefaultTimeout}

// Function implements the "vmware.about" capability with default options.
// It accepts no arguments, sends one fixed credential-free SOAP
// RetrieveServiceContent POST to /sdk on the selected TCP endpoint, parses only
// bounded vim.AboutInfo fields, and closes the connection immediately.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	return defaultClient.Function(ctx, target, args)
}

// Function executes one bounded VMware RetrieveServiceContent observation
// against target.
func (c *Client) Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, errors.New("context required")
	}
	if len(args) != 0 {
		return nil, errors.New("vmware.about accepts no arguments")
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

	dialHost := target.Host
	if target.IP != "" {
		dialHost = target.IP
	}
	dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(int(target.Port)))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}

	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		MaxConnsPerHost:        1,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DialContext: func(callCtx context.Context, network, _ string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, errors.New("vmware.about requires TCP")
			}
			return dialer.DialContext(callCtx, network, dialAddr)
		},
	}
	defer transport.CloseIdleConnections()

	scheme := "http"
	if target.TLS {
		scheme = "https"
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
		transport.TLSClientConfig = tlsCfg
	}

	authority := formatAuthority(target.Host, target.Port, target.TLS)
	u := &url.URL{
		Scheme: scheme,
		Host:   authority,
		Path:   DefaultEndpointPath,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(canonicalRequestBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", SOAPAction)
	req.Header.Set("Accept", "text/xml")
	req.Header.Set("User-Agent", defaultUserAgent)

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	observedAt := time.Now().UTC().Format(time.RFC3339)

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if readErr != nil {
		return nil, readErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	proxyPresent := hasProxyHeader(resp.Header)
	sessionCookiePresent := len(resp.Header.Values("Set-Cookie")) > 0
	mediaType := parseMediaType(resp.Header.Get("Content-Type"))

	base := map[string]any{
		"observation_complete":   false,
		"http_status":            int64(resp.StatusCode),
		"transport_encrypted":    target.TLS,
		"observed_at":            observedAt,
		"request_bytes":          int64(len(canonicalRequestBody)),
		"response_bytes":         int64(len(body)),
		"proxy_header_present":   proxyPresent,
		"session_cookie_present": sessionCookiePresent,
	}

	if len(body) > MaxResponseBytes {
		base["failure_reason"] = "response_too_large"
		return base, nil
	}

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		base["failure_reason"] = "http_redirect"
		return base, nil
	}

	if resp.StatusCode == http.StatusInternalServerError && isXMLMediaType(mediaType) {
		if _, parseErr := ParseRetrieveServiceContentResponse(body); parseErr != nil {
			var fault *SOAPFaultError
			if errors.As(parseErr, &fault) {
				base["failure_reason"] = "soap_fault"
				base["soap_fault"] = true
				return base, nil
			}
		}
		base["failure_reason"] = "http_status_not_ok"
		return base, nil
	}

	if resp.StatusCode != http.StatusOK {
		base["failure_reason"] = "http_status_not_ok"
		return base, nil
	}

	if !isXMLMediaType(mediaType) {
		base["failure_reason"] = "non_xml_content_type"
		return base, nil
	}

	about, parseErr := ParseRetrieveServiceContentResponse(body)
	if parseErr != nil {
		var fault *SOAPFaultError
		if errors.As(parseErr, &fault) {
			base["failure_reason"] = "soap_fault"
			base["soap_fault"] = true
			return base, nil
		}
		if errors.Is(parseErr, ErrMissingAbout) {
			base["failure_reason"] = "missing_about"
			return base, nil
		}
		base["failure_reason"] = "xml_parse_error"
		return base, nil
	}

	base["observation_complete"] = true
	base["name"] = about.Name
	base["full_name"] = about.FullName
	base["vendor"] = about.Vendor
	base["version"] = about.Version
	base["build"] = about.Build
	base["os_type"] = about.OSType
	base["product_line_id"] = about.ProductLineID
	base["api_type"] = about.APIType
	base["api_version"] = about.APIVersion
	base["instance_uuid_present"] = about.InstanceUUIDPresent
	base["unknown_about_field_count"] = int64(about.UnknownFieldCount)
	if about.PatchLevel != "" {
		base["patch_level"] = about.PatchLevel
	}
	if about.LocaleVersion != "" {
		base["locale_version"] = about.LocaleVersion
	}
	if about.LocaleBuild != "" {
		base["locale_build"] = about.LocaleBuild
	}
	if about.LicenseProductName != "" {
		base["license_product_name"] = about.LicenseProductName
	}
	if about.LicenseProductVersion != "" {
		base["license_product_version"] = about.LicenseProductVersion
	}
	return base, nil
}

// ParseRetrieveServiceContentResponse strictly parses one bounded SOAP 1.1
// urn:vim25 RetrieveServiceContentResponse XML document and returns only the
// typed vim.AboutInfo block.
func ParseRetrieveServiceContentResponse(body []byte) (AboutInfo, error) {
	if len(body) == 0 {
		return AboutInfo{}, errors.New("empty XML response")
	}
	if len(body) > MaxResponseBytes {
		return AboutInfo{}, fmt.Errorf("XML response exceeds %d bytes", MaxResponseBytes)
	}

	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var (
		stack         []xml.Name
		tokens        int
		seenRoot      bool
		seenBody      bool
		seenResp      bool
		seenReturnval bool
		seenAbout     bool
		seenFault     bool
		fault         SOAPFaultError
		about         AboutInfo
		seenFields    = make(map[string]bool, 16)
		activeField   string
		activeFault   string
		fieldBuf      strings.Builder
	)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return AboutInfo{}, fmt.Errorf("malformed XML: %w", err)
		}
		tokens++
		if tokens > maxXMLTokens {
			return AboutInfo{}, fmt.Errorf("XML token limit (%d) exceeded", maxXMLTokens)
		}

		switch t := tok.(type) {
		case xml.Directive:
			return AboutInfo{}, errors.New("XML directives and DTD declarations are forbidden")
		case xml.ProcInst:
			if !strings.EqualFold(t.Target, "xml") {
				return AboutInfo{}, fmt.Errorf("unexpected XML processing instruction %q", t.Target)
			}
		case xml.CharData:
			if len(stack) == 0 {
				if len(bytes.TrimSpace(t)) != 0 {
					return AboutInfo{}, errors.New("unexpected text outside SOAP envelope")
				}
				continue
			}
			if activeField != "" || activeFault != "" {
				if fieldBuf.Len()+len(t) > maxFieldBytes {
					return AboutInfo{}, fmt.Errorf("XML field exceeds %d bytes", maxFieldBytes)
				}
				fieldBuf.Write(t)
			}
		case xml.StartElement:
			depth := len(stack)
			if depth >= maxXMLDepth {
				return AboutInfo{}, fmt.Errorf("XML nesting depth exceeds %d", maxXMLDepth)
			}

			switch depth {
			case 0:
				if seenRoot {
					return AboutInfo{}, errors.New("multiple XML root elements")
				}
				if t.Name.Space != soapEnvelopeNS || t.Name.Local != "Envelope" {
					return AboutInfo{}, fmt.Errorf("unexpected SOAP root element %s:%s", t.Name.Space, t.Name.Local)
				}
				seenRoot = true
			case 1:
				if t.Name.Space == soapEnvelopeNS && t.Name.Local == "Body" {
					if seenBody {
						return AboutInfo{}, errors.New("duplicate SOAP Body element")
					}
					seenBody = true
				} else if t.Name.Space != soapEnvelopeNS || t.Name.Local != "Header" {
					return AboutInfo{}, fmt.Errorf("unexpected SOAP Envelope child %s:%s", t.Name.Space, t.Name.Local)
				}
			case 2:
				if isBodyElement(stack[1]) {
					if t.Name.Local == "Fault" && (t.Name.Space == soapEnvelopeNS || t.Name.Space == "") {
						if seenFault || seenResp {
							return AboutInfo{}, errors.New("multiple SOAP Body payloads")
						}
						seenFault = true
					} else if t.Name.Space == vim25NS && t.Name.Local == "RetrieveServiceContentResponse" {
						if seenResp || seenFault {
							return AboutInfo{}, errors.New("multiple SOAP Body payloads")
						}
						seenResp = true
					} else {
						return AboutInfo{}, fmt.Errorf("unexpected SOAP Body element %s:%s", t.Name.Space, t.Name.Local)
					}
				}
			case 3:
				if seenFault && isFaultElement(stack[2]) {
					if t.Name.Local == "faultcode" || t.Name.Local == "faultstring" {
						activeFault = t.Name.Local
						fieldBuf.Reset()
					}
				} else if isRetrieveResponseElement(stack[2]) {
					if t.Name.Local != "returnval" || !isVimOrEmptyNS(t.Name.Space) {
						return AboutInfo{}, fmt.Errorf("unexpected RetrieveServiceContentResponse child %s:%s", t.Name.Space, t.Name.Local)
					}
					if seenReturnval {
						return AboutInfo{}, errors.New("duplicate returnval element")
					}
					seenReturnval = true
				}
			case 4:
				if isReturnvalElement(stack[3]) && t.Name.Local == "about" && isVimOrEmptyNS(t.Name.Space) {
					if seenAbout {
						return AboutInfo{}, errors.New("duplicate about element")
					}
					seenAbout = true
				}
			case 5:
				if isAboutElement(stack[4]) {
					if !isVimOrEmptyNS(t.Name.Space) {
						return AboutInfo{}, fmt.Errorf("unexpected namespace %q in about field %q", t.Name.Space, t.Name.Local)
					}
					if seenFields[t.Name.Local] {
						return AboutInfo{}, fmt.Errorf("duplicate about field %q", t.Name.Local)
					}
					seenFields[t.Name.Local] = true
					activeField = t.Name.Local
					fieldBuf.Reset()
				}
			default:
				if len(stack) >= 6 && isAboutElement(stack[4]) {
					return AboutInfo{}, fmt.Errorf("unexpected nested element %q inside about field %q", t.Name.Local, stack[5].Local)
				}
			}

			stack = append(stack, t.Name)

		case xml.EndElement:
			if len(stack) == 0 {
				return AboutInfo{}, errors.New("unexpected XML end element")
			}
			top := stack[len(stack)-1]
			if len(stack) == 6 && isAboutElement(stack[4]) && activeField == top.Local {
				val, valErr := cleanScalar(fieldBuf.String())
				if valErr != nil {
					return AboutInfo{}, fmt.Errorf("invalid about field %q: %w", activeField, valErr)
				}
				assignAboutField(&about, activeField, val)
				activeField = ""
				fieldBuf.Reset()
			} else if len(stack) == 4 && isFaultElement(stack[2]) && activeFault == top.Local {
				val := strings.TrimSpace(fieldBuf.String())
				if len(val) > maxFieldBytes {
					val = val[:maxFieldBytes]
				}
				if activeFault == "faultcode" {
					fault.FaultCode = val
				} else if activeFault == "faultstring" {
					fault.FaultString = val
				}
				activeFault = ""
				fieldBuf.Reset()
			}
			stack = stack[:len(stack)-1]
		}
	}

	if !seenRoot || !seenBody {
		return AboutInfo{}, errors.New("incomplete SOAP envelope")
	}
	if seenFault {
		return AboutInfo{}, &fault
	}
	if !seenResp || !seenReturnval {
		return AboutInfo{}, errors.New("missing RetrieveServiceContentResponse returnval")
	}
	if !seenAbout {
		return AboutInfo{}, ErrMissingAbout
	}
	return about, nil
}

func isBodyElement(name xml.Name) bool {
	return name.Space == soapEnvelopeNS && name.Local == "Body"
}

func isFaultElement(name xml.Name) bool {
	return name.Local == "Fault" && (name.Space == soapEnvelopeNS || name.Space == "")
}

func isRetrieveResponseElement(name xml.Name) bool {
	return name.Space == vim25NS && name.Local == "RetrieveServiceContentResponse"
}

func isReturnvalElement(name xml.Name) bool {
	return name.Local == "returnval" && isVimOrEmptyNS(name.Space)
}

func isAboutElement(name xml.Name) bool {
	return name.Local == "about" && isVimOrEmptyNS(name.Space)
}

func isVimOrEmptyNS(ns string) bool {
	return ns == "" || ns == vim25NS
}

func cleanScalar(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxFieldBytes {
		return "", fmt.Errorf("exceeds %d bytes", maxFieldBytes)
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b < 0x20 || b == 0x7f {
			return "", errors.New("contains control character")
		}
	}
	return trimmed, nil
}

func assignAboutField(about *AboutInfo, field, val string) {
	switch field {
	case "name":
		about.Name = val
	case "fullName":
		about.FullName = val
	case "vendor":
		about.Vendor = val
	case "version":
		about.Version = val
	case "patchLevel":
		about.PatchLevel = val
	case "build":
		about.Build = val
	case "localeVersion":
		about.LocaleVersion = val
	case "localeBuild":
		about.LocaleBuild = val
	case "osType":
		about.OSType = val
	case "productLineId":
		about.ProductLineID = val
	case "apiType":
		about.APIType = val
	case "apiVersion":
		about.APIVersion = val
	case "licenseProductName":
		about.LicenseProductName = val
	case "licenseProductVersion":
		about.LicenseProductVersion = val
	case "instanceUuid":
		if val != "" {
			about.InstanceUUIDPresent = true
		}
	default:
		about.UnknownFieldCount++
	}
}

func formatAuthority(host string, port uint16, useTLS bool) string {
	if (useTLS && port == 443) || (!useTLS && port == 80) {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func hasProxyHeader(h http.Header) bool {
	for _, name := range []string{
		"Via",
		"Forwarded",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
	} {
		if len(h.Values(name)) > 0 {
			return true
		}
	}
	return false
}

func parseMediaType(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func isXMLMediaType(mediaType string) bool {
	return mediaType == "text/xml" || mediaType == "application/xml" || mediaType == "application/soap+xml"
}
