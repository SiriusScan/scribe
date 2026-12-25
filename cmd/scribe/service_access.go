package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	serviceReasonHostNotAllowed     = "host_not_allowed"
	serviceReasonCrossOrigin        = "cross_origin_rejected"
	serviceReasonUnauthorized       = "unauthorized"
	serviceReasonUnsupportedContent = "unsupported_media_type"
	serviceReasonPathNotAllowed     = "path_not_allowed"

	maxTokenFileBytes = 4 << 10
	minTokenLength    = 32
	maxTokenLength    = 512
	maxAllowedHosts   = 32

	// rejectedBodyWait bounds how long a refused request may keep sending.
	rejectedBodyWait = time.Second
)

var (
	tokenPattern    = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

	errPathNotAllowed = errors.New("request paths must name files inside the service --script-dir")
)

// accessPolicy decides who may call the service and which files a request may
// name. The zero value requires no token, accepts only connection-local Host
// names, and leaves request paths unrestricted.
type accessPolicy struct {
	tokenDigest *[sha256.Size]byte
	hosts       map[string]bool
	files       *scriptDir
}

type accessFlags struct {
	tokenFile   string
	allowRemote bool
	hosts       []string
	scriptDir   string
}

func registerAccessFlags(flags *flag.FlagSet) *accessFlags {
	f := &accessFlags{}
	// An empty value usually means an unset variable; never treat it as "no protection".
	nonEmpty := func(dst *string) func(string) error {
		return func(value string) error {
			if value == "" {
				return errors.New("must not be empty")
			}
			*dst = value
			return nil
		}
	}
	flags.Func("token-file", "`file` holding the bearer token (32-512 characters) every request must send; read once at startup; HTTP does not encrypt it", nonEmpty(&f.tokenFile))
	flags.BoolVar(&f.allowRemote, "allow-unauthenticated-remote", false, "allow a non-loopback --listen address without --token-file; anyone who can reach it can run scripts")
	flags.Func("allowed-host", "extra `host` name or IP accepted in the Host header, without scheme or port (repeatable, at most 32)", func(value string) error {
		host, err := parseAllowedHost(value)
		if err != nil {
			return err
		}
		if len(f.hosts) >= maxAllowedHosts {
			return fmt.Errorf("at most %d hosts may be allowed", maxAllowedHosts)
		}
		f.hosts = append(f.hosts, host)
		return nil
	})
	flags.Func("script-dir", "`directory` that --script, --facts, --facts-jsonl and --pingpp-jsonl request paths must stay inside; opened once at startup; inline scripts in the request are still accepted", nonEmpty(&f.scriptDir))
	return f
}

// open resolves the flags into a policy and the exact address to bind. It never
// binds. The caller closes the returned policy.
func (f *accessFlags) open(listen string) (accessPolicy, *net.TCPAddr, error) {
	addr, err := net.ResolveTCPAddr("tcp", listen)
	if err != nil {
		return accessPolicy{}, nil, err
	}
	if err := f.checkListenAddress(addr); err != nil {
		return accessPolicy{}, nil, err
	}
	policy := accessPolicy{hosts: make(map[string]bool)}
	for _, host := range f.hosts {
		policy.hosts[host] = true
	}
	if host, _, err := net.SplitHostPort(listen); err == nil && host != "" {
		host = canonicalHost(host)
		if ip, err := netip.ParseAddr(host); err != nil || !ip.IsUnspecified() {
			policy.hosts[host] = true
		}
	}
	if f.tokenFile != "" {
		if policy.tokenDigest, err = readTokenDigest(f.tokenFile); err != nil {
			return accessPolicy{}, nil, err
		}
	}
	if f.scriptDir != "" {
		if policy.files, err = openScriptDir(f.scriptDir); err != nil {
			return accessPolicy{}, nil, err
		}
	}
	return policy, addr, nil
}

func (f *accessFlags) checkListenAddress(addr *net.TCPAddr) error {
	if addr.IP.IsLoopback() || f.tokenFile != "" || f.allowRemote {
		return nil
	}
	return fmt.Errorf("refusing to listen on non-loopback address %s without authentication: anyone who can reach it could run scripts; set --token-file, or accept the risk with --allow-unauthenticated-remote", addr)
}

func (f *accessFlags) warnUnauthenticated(addr *net.TCPAddr, stderr io.Writer) {
	if !addr.IP.IsLoopback() && f.tokenFile == "" {
		fmt.Fprintf(stderr, "scribe serve: warning: %s accepts requests without authentication; anyone who can reach it can run scripts\n", addr)
	}
}

func (p accessPolicy) close() {
	if p.files != nil {
		_ = p.files.root.Close()
	}
}

// readTokenDigest never includes file contents in its errors.
func readTokenDigest(path string) (*[sha256.Size]byte, error) {
	file, err := openRegularFile(nil, path, "--token-file")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("--token-file %q must not be accessible to other users (mode %04o)", path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTokenFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTokenFileBytes {
		return nil, fmt.Errorf("--token-file %q must be at most %d bytes", path, maxTokenFileBytes)
	}
	token := bytes.TrimSpace(data)
	if len(token) < minTokenLength || len(token) > maxTokenLength || !tokenPattern.Match(token) {
		return nil, fmt.Errorf("--token-file %q must hold one token of %d-%d characters from A-Z a-z 0-9 - . _ ~ + / with optional trailing =", path, minTokenLength, maxTokenLength)
	}
	digest := sha256.Sum256(token)
	return &digest, nil
}

func parseAllowedHost(value string) (string, error) {
	host := canonicalHost(strings.TrimSuffix(strings.TrimPrefix(value, "["), "]"))
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() {
			return "", errors.New("must be a specific address")
		}
		return host, nil
	}
	if len(host) > 253 || !hostNamePattern.MatchString(host) {
		return "", errors.New("must be a host name or IP address without scheme or port")
	}
	return host, nil
}

func canonicalHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return host
}

// headerHost extracts the canonical host from a Host header, ignoring its port.
// Malformed values return "".
func headerHost(value string) string {
	host, rest := value, ""
	if strings.HasPrefix(value, "[") {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return ""
		}
		host, rest = value[1:end], value[end+1:]
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return ""
		}
	} else if colon := strings.IndexByte(value, ':'); colon >= 0 {
		host, rest = value[:colon], value[colon:]
	}
	if rest != "" && (rest[0] != ':' || strings.Trim(rest[1:], "0123456789") != "") {
		return ""
	}
	return canonicalHost(host)
}

func (p accessPolicy) hostAllowed(r *http.Request) bool {
	host := headerHost(r.Host)
	if host == "" {
		return false
	}
	if p.hosts[host] {
		return true
	}
	tcp, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok {
		return false
	}
	local := tcp.AddrPort().Addr().Unmap().WithZone("")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host == "localhost" && local.IsLoopback()
	}
	return ip == local || ip.IsLoopback() && local.IsLoopback()
}

func sameOrigin(r *http.Request) bool {
	for _, site := range r.Header.Values("Sec-Fetch-Site") {
		if site != "same-origin" && site != "none" {
			return false
		}
	}
	for _, origin := range r.Header.Values("Origin") {
		if origin != "http://"+r.Host {
			return false
		}
	}
	return true
}

func (p accessPolicy) authorized(r *http.Request) bool {
	if p.tokenDigest == nil {
		return true
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, credential, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	digest := sha256.Sum256([]byte(strings.TrimLeft(credential, " ")))
	return subtle.ConstantTimeCompare(digest[:], p.tokenDigest[:]) == 1
}

// protect applies the access checks to every request, whatever its path or
// method, before next can take an admission slot.
func (s *httpService) protect(next http.Handler) http.Handler {
	access := s.policy.Access
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !access.hostAllowed(r):
			s.rejectAccess(w, http.StatusMisdirectedRequest, serviceReasonHostNotAllowed, "Host header is not accepted by this service")
		case !sameOrigin(r):
			s.rejectAccess(w, http.StatusForbidden, serviceReasonCrossOrigin, "cross-origin requests are not accepted")
		case !access.authorized(r):
			challenge := `Bearer realm="scribe"`
			if len(r.Header.Values("Authorization")) != 0 {
				challenge += `, error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			s.rejectAccess(w, http.StatusUnauthorized, serviceReasonUnauthorized, "a valid bearer token is required")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func (s *httpService) requireJSON(w http.ResponseWriter, r *http.Request) bool {
	if values := r.Header.Values("Content-Type"); len(values) == 1 {
		if mediaType, _, err := mime.ParseMediaType(values[0]); err == nil && mediaType == "application/json" {
			return true
		}
	}
	s.rejectAccess(w, http.StatusUnsupportedMediaType, serviceReasonUnsupportedContent, "Content-Type must be application/json")
	return false
}

// rejectAccess answers without waiting for the request body. Left alone,
// net/http drains the body first, so a caller that never sends it would hold the
// connection until the request deadline and never see the refusal.
func (s *httpService) rejectAccess(w http.ResponseWriter, status int, reason, detail string) {
	s.countAccessRejection(reason)
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(rejectedBodyWait))
	writeServiceError(w, status, reason, detail)
}

func (s *httpService) countAccessRejection(reason string) {
	s.counters.AccessRejections.Add(1)
	s.logEvent("access_rejected", reason)
}

// scriptDir confines request-supplied paths to one directory. A nil scriptDir
// leaves paths unrestricted.
type scriptDir struct {
	path string
	root *os.Root
}

func openScriptDir(dir string) (*scriptDir, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("--script-dir: %w", err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("--script-dir: %w", err)
	}
	return &scriptDir{path: path, root: root}, nil
}

// local maps a request path to a name inside the directory without touching the
// file system, so refusals reveal nothing about files outside it.
func (d *scriptDir) local(path string) (string, error) {
	name := path
	if filepath.IsAbs(path) {
		rel, err := filepath.Rel(d.path, path)
		if err != nil {
			return "", errPathNotAllowed
		}
		name = rel
	}
	if !filepath.IsLocal(name) {
		return "", errPathNotAllowed
	}
	return name, nil
}

// check refuses the whole request before any output when one path leaves the
// directory. Other file errors surface when the file is used.
func (d *scriptDir) check(paths ...string) error {
	if d == nil {
		return nil
	}
	for _, path := range paths {
		if _, err := d.local(path); path != "" && err != nil {
			return err
		}
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, err := d.stat(path); errors.Is(err, errPathNotAllowed) {
			return err
		}
	}
	return nil
}

func (d *scriptDir) stat(path string) (os.FileInfo, error) {
	if d == nil {
		return os.Stat(path)
	}
	name, err := d.local(path)
	if err != nil {
		return nil, err
	}
	info, err := d.root.Stat(name)
	return info, refuseEscape(err)
}

func (d *scriptDir) open(path string) (*os.File, error) {
	if d == nil {
		return os.Open(path)
	}
	name, err := d.local(path)
	if err != nil {
		return nil, err
	}
	file, err := d.root.Open(name)
	return file, refuseEscape(err)
}

// refuseEscape recognizes os.Root's own refusals, which are unexported and,
// unlike ordinary file errors, carry no system error number.
func refuseEscape(err error) error {
	var errno syscall.Errno
	if err == nil || errors.As(err, &errno) || errors.Is(err, os.ErrClosed) {
		return err
	}
	return errPathNotAllowed
}
