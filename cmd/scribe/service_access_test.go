package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testToken  = "correct-horse.battery_staple~0123456789+/=="
	wrongToken = "WRONG-horse.battery_staple~0123456789+/=="
	okScript   = `return {api_version=1,action=function() return {verdict="not_vulnerable",data="ran"} end}`
)

// newLocalRequest builds a request as a JSON client on this machine would send
// it, so handler tests pass through the same access checks as real connections.
func newLocalRequest(method, target string, body io.Reader) *http.Request {
	return newLocalRequestContext(context.Background(), method, target, body)
}

// newLocalRequestContext keeps the local address when a test supplies its own
// context, as the server does for real connections.
func newLocalRequestContext(ctx context.Context, method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	return req.WithContext(context.WithValue(ctx, http.LocalAddrContextKey, local))
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type liveService struct {
	addr string
	logs *syncBuffer
}

// startService runs the real serve command on a free loopback port.
func startService(t *testing.T, args ...string) *liveService {
	t.Helper()
	for range 5 {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		svc := &liveService{addr: probe.Addr().String(), logs: &syncBuffer{}}
		_ = probe.Close()
		ctx, cancel := context.WithCancel(context.Background())
		exited := make(chan int, 1)
		go func() { exited <- serve(ctx, append([]string{"--listen", svc.addr}, args...), svc.logs) }()
		if waitReady(svc.addr, exited) {
			t.Cleanup(func() {
				cancel()
				select {
				case <-exited:
				case <-time.After(10 * time.Second):
					t.Error("service did not stop")
				}
			})
			return svc
		}
		cancel()
		if !strings.Contains(svc.logs.String(), "listen tcp") {
			t.Fatalf("service did not start: %s", svc.logs.String())
		}
	}
	t.Fatal("no free loopback port")
	return nil
}

func waitReady(addr string, exited chan int) bool {
	for range 200 {
		select {
		case <-exited:
			return false
		case <-time.After(10 * time.Millisecond):
		}
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

func runBody(t *testing.T, args ...string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"args": append([]string{"--dialect", "sirius", "--host", "example.internal"}, args...)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type liveResponse struct {
	status int
	reason string
	header http.Header
	body   string
}

func (s *liveService) do(t *testing.T, method, path string, body []byte, edit func(*http.Request)) liveResponse {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+s.addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if edit != nil {
		edit(req)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for name := range resp.Header {
		if strings.HasPrefix(name, "Access-Control-") {
			t.Errorf("unexpected CORS header %s", name)
		}
	}
	return liveResponse{resp.StatusCode, resp.Header.Get(serviceReasonHeader), resp.Header, string(data)}
}

func (r liveResponse) requireRejected(t *testing.T, status int, reason string) {
	t.Helper()
	if r.status != status || r.reason != reason {
		t.Fatalf("got %d %q, want %d %q: %s", r.status, r.reason, status, reason, r.body)
	}
}

// requireRan accepts only a completed execution record, not merely HTTP 200.
func (r liveResponse) requireRan(t *testing.T) {
	t.Helper()
	var record struct{ Status, Verdict string }
	if err := json.Unmarshal([]byte(r.body), &record); err != nil {
		t.Fatalf("%d %q: %v", r.status, r.body, err)
	}
	if r.status != http.StatusOK || record.Status != "completed" || record.Verdict != "not_vulnerable" {
		t.Fatalf("script did not run: %d %s", r.status, r.body)
	}
}

func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServeTokenAccess(t *testing.T) {
	dir := t.TempDir()
	body := runBody(t, "--script", writeFile(t, dir, "ok.lua", okScript, 0o600))
	svc := startService(t, "--token-file", writeFile(t, dir, "token", "\n "+testToken+"\r\n", 0o440))

	const plain = `Bearer realm="scribe"`
	const invalid = plain + `, error="invalid_token"`
	for _, tc := range []struct {
		name, method, path string
		credentials        []string
		challenge          string
	}{
		{"missing", "POST", "/run", nil, plain},
		{"wrong", "POST", "/run", []string{"Bearer " + wrongToken}, invalid},
		{"prefix", "POST", "/run", []string{"Bearer " + testToken[:len(testToken)-1]}, invalid},
		{"wrong scheme", "POST", "/run", []string{"Basic " + testToken}, invalid},
		{"no scheme", "POST", "/run", []string{testToken}, invalid},
		{"empty", "POST", "/run", []string{""}, invalid},
		{"scheme only", "POST", "/run", []string{"Bearer"}, invalid},
		{"two valid headers", "POST", "/run", []string{"Bearer " + testToken, "Bearer " + testToken}, invalid},
		{"mixed headers", "POST", "/run", []string{"Bearer " + testToken, "Bearer " + wrongToken}, invalid},
		{"other method", "GET", "/run", nil, plain},
		{"other path", "GET", "/", nil, plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := svc.do(t, tc.method, tc.path, body, func(r *http.Request) { r.Header["Authorization"] = tc.credentials })
			resp.requireRejected(t, http.StatusUnauthorized, serviceReasonUnauthorized)
			if got := resp.header.Get("WWW-Authenticate"); got != tc.challenge {
				t.Fatalf("challenge %q, want %q", got, tc.challenge)
			}
			requireNoCredentials(t, resp.body+fmt.Sprint(resp.header))
		})
	}
	t.Run("server-wide OPTIONS", func(t *testing.T) {
		if status := svc.raw(t, "OPTIONS * HTTP/1.1\r\nHost: "+svc.addr+"\r\nConnection: close\r\n\r\n"); status != http.StatusUnauthorized {
			t.Fatal(status)
		}
	})
	for _, scheme := range []string{"Bearer ", "bearer ", "BEARER  "} {
		t.Run("accepted "+scheme, func(t *testing.T) {
			svc.do(t, "POST", "/run", body, func(r *http.Request) { r.Header.Set("Authorization", scheme+testToken) }).requireRan(t)
		})
	}

	logs := svc.logs.String()
	if !strings.Contains(logs, `"event":"access_rejected","reason":"unauthorized"`) || !strings.Contains(logs, `"access_rejections":12`) {
		t.Fatalf("rejections not logged: %s", logs)
	}
	requireNoCredentials(t, logs)
}

func requireNoCredentials(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{"horse.battery", "Basic "} {
		if strings.Contains(text, secret) {
			t.Fatalf("credential disclosed: %s", text)
		}
	}
}

// raw sends a request net/http's client cannot express and returns its status.
func (s *liveService) raw(t *testing.T, request string) int {
	t.Helper()
	conn, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestServeHostOriginAndContentType(t *testing.T) {
	body := runBody(t, "--script", scriptFile(t, okScript))
	svc := startService(t, "--allowed-host", "Scribe.Example.Internal.", "--allowed-host", "192.0.2.10", "--allowed-host", "[2001:db8::10]")
	_, port, _ := net.SplitHostPort(svc.addr)
	host := func(value string) func(*http.Request) { return func(r *http.Request) { r.Host = value } }
	header := func(name string, values ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[name] = values }
	}

	for name, edit := range map[string]func(*http.Request){
		"connection address":  nil,
		"localhost":           host("localhost:" + port),
		"localhost odd case":  host("LocalHost.:" + port),
		"other loopback":      host("127.0.0.2"),
		"IPv6 loopback":       host("[::1]:" + port),
		"allowed name":        host("scribe.example.internal:443"),
		"allowed name dotted": host("SCRIBE.example.internal."),
		"allowed IPv4":        host("192.0.2.10"),
		"allowed IPv6":        host("[2001:DB8:0::10]:80"),
		"same origin":         header("Origin", "http://"+svc.addr),
		"fetch same-origin":   header("Sec-Fetch-Site", "same-origin"),
		"fetch none":          header("Sec-Fetch-Site", "none"),
		"JSON with charset":   header("Content-Type", "application/json; charset=utf-8"),
		"JSON odd case":       header("Content-Type", "Application/JSON"),
	} {
		t.Run("accepts "+name, func(t *testing.T) { svc.do(t, "POST", "/run", body, edit).requireRan(t) })
	}

	type rejection struct {
		name   string
		status int
		reason string
		edit   func(*http.Request)
	}
	rejected := []rejection{
		{"JSON content missing", 415, serviceReasonUnsupportedContent, func(r *http.Request) { r.Header.Del("Content-Type") }},
		{"JSON content twice", 415, serviceReasonUnsupportedContent, header("Content-Type", "application/json", "text/plain")},
		// A rebound page is same-origin with itself: only the Host check stops it.
		{"DNS rebinding", 421, serviceReasonHostNotAllowed, func(r *http.Request) {
			r.Host = "attacker.example:" + port
			r.Header.Set("Origin", "http://"+r.Host)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}},
	}
	for _, value := range []string{"attacker.example", "localhost.attacker.example", "0.0.0.0", "192.0.2.11", "[::ffff:192.0.2.11]", "[127.0.0.1]", "::1", "127.0.0.1:x"} {
		rejected = append(rejected, rejection{"Host " + value, 421, serviceReasonHostNotAllowed, host(value)})
	}
	for _, value := range []string{"http://attacker.example", "null", "", "https://" + svc.addr, "http://localhost:" + port, "http://127.0.0.1:1"} {
		rejected = append(rejected, rejection{"Origin " + value, 403, serviceReasonCrossOrigin, header("Origin", value)})
	}
	for _, value := range []string{"cross-site", "same-site", "", "unexpected"} {
		rejected = append(rejected, rejection{"Sec-Fetch-Site " + value, 403, serviceReasonCrossOrigin, header("Sec-Fetch-Site", value)})
	}
	for _, value := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/jsonp", "text/plain; application/json"} {
		rejected = append(rejected, rejection{"type " + value, 415, serviceReasonUnsupportedContent, header("Content-Type", value)})
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			svc.do(t, "POST", "/run", body, tc.edit).requireRejected(t, tc.status, tc.reason)
		})
	}
	t.Run("rejects absent Host", func(t *testing.T) {
		if status := svc.raw(t, "GET /run HTTP/1.0\r\n\r\n"); status != http.StatusMisdirectedRequest {
			t.Fatal(status)
		}
	})
	if logs := svc.logs.String(); strings.Contains(logs, "attacker") {
		t.Fatalf("header value logged: %s", logs)
	}
}

func TestServeScriptDir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "scripts")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	const fact = `{"host":"example.internal"}`
	inside := writeFile(t, dir, "ok.lua", okScript, 0o600)
	writeFile(t, filepath.Join(dir, "sub"), "ok.lua", okScript, 0o600)
	writeFile(t, dir, "facts.json", "["+fact+"]", 0o600)
	factsJSONL := writeFile(t, dir, "facts.jsonl", fact+"\n", 0o600)
	outside := writeFile(t, base, "outside.lua", okScript, 0o600)
	sibling := filepath.Join(base, "scripts-other", "ok.lua")

	svc := startService(t, "--script-dir", dir)
	post := func(t *testing.T, args ...string) liveResponse {
		return svc.do(t, "POST", "/run", runBody(t, args...), nil)
	}
	for name, args := range map[string][]string{
		"relative":          {"--script", "ok.lua"},
		"nested":            {"--script", "sub/ok.lua"},
		"dotted inside":     {"--script", "sub/../ok.lua"},
		"absolute":          {"--script", inside},
		"relative facts":    {"--script", "ok.lua", "--facts", "facts.json"},
		"absolute facts":    {"--script", "ok.lua", "--facts-jsonl", factsJSONL},
		"equals flag style": {"-script=" + inside},
	} {
		t.Run("accepts "+name, func(t *testing.T) { post(t, args...).requireRan(t) })
	}

	refused := map[string]string{
		"absolute":              outside,
		"absolute missing":      filepath.Join(base, "missing.lua"),
		"sibling prefix":        sibling,
		"parent":                "../outside.lua",
		"parent missing":        "../missing.lua",
		"nested parent":         "sub/../../outside.lua",
		"absolute dotted":       dir + "/../outside.lua",
		"directory's own chain": filepath.Dir(base),
	}
	if runtime.GOOS != "windows" {
		for link, target := range map[string]string{
			"abs-link.lua":     outside,
			"rel-link.lua":     "../outside.lua",
			"missing-link.lua": "../missing.lua",
			"dir-link":         base,
			"good-link.lua":    "ok.lua",
		} {
			if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
				t.Fatal(err)
			}
		}
		refused["absolute symlink"] = "abs-link.lua"
		refused["relative symlink"] = "rel-link.lua"
		refused["dangling symlink"] = "missing-link.lua"
		refused["directory symlink"] = "dir-link/outside.lua"
		t.Run("accepts symlink inside", func(t *testing.T) { post(t, "--script", "good-link.lua").requireRan(t) })
	}
	for name, path := range refused {
		for mode, args := range map[string][]string{
			"script":       {"--script", path},
			"second":       {"--script", "ok.lua", "--script", path},
			"check":        {"--check", "--script", "ok.lua", "--script", path},
			"list-modules": {"--list-modules", "--script", "ok.lua", "--script", path},
			"plan":         {"--plan", "--script", path},
			"facts":        {"--script", "ok.lua", "--facts", path},
			"facts-jsonl":  {"--script", "ok.lua", "--facts-jsonl", path},
			"pingpp-jsonl": {"--script", "ok.lua", "--pingpp-jsonl", path},
		} {
			t.Run("refuses "+name+" "+mode, func(t *testing.T) {
				resp := post(t, args...)
				resp.requireRejected(t, http.StatusForbidden, serviceReasonPathNotAllowed)
				// One fixed body for existing and missing files: no existence oracle.
				if want := serviceReasonPathNotAllowed + ": " + errPathNotAllowed.Error() + "\n"; resp.body != want {
					t.Fatalf("body %q", resp.body)
				}
			})
		}
	}
	t.Run("missing inside is an ordinary error", func(t *testing.T) {
		if resp := post(t, "--script", "missing.lua"); resp.status != http.StatusBadRequest {
			t.Fatal(resp)
		}
	})
	t.Run("stdin marker is not a path", func(t *testing.T) {
		if resp := post(t, "--script", "ok.lua", "--pingpp-jsonl", "-"); resp.status != http.StatusBadRequest {
			t.Fatal(resp)
		}
	})
	t.Run("inline scripts remain accepted", func(t *testing.T) {
		body := fakePostBody(t, []string{"--dialect", "sirius", "--host", "example.internal"}, nil, []inlineScript{{ID: "inline.lua", Source: okScript}})
		svc.do(t, "POST", "/run", body, nil).requireRan(t)
	})
}

func TestServeAccessChecksPrecedeAdmission(t *testing.T) {
	policy := defaultServicePolicy()
	policy.MaxRequests = 1
	digest, err := readTokenDigest(writeFile(t, t.TempDir(), "token", testToken, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	policy.Access.tokenDigest = digest
	svc, err := newHTTPService(policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.admit(); !ok {
		t.Fatal("slot unavailable")
	}
	defer svc.release()
	for _, tc := range []struct {
		status int
		edit   func(*http.Request)
	}{
		{421, func(r *http.Request) { r.Host = "attacker.example" }},
		{403, func(r *http.Request) { r.Header.Set("Origin", "null") }},
		{401, func(r *http.Request) { r.Header.Del("Authorization") }},
		{415, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }},
		{503, func(*http.Request) {}},
	} {
		req := newLocalRequest("POST", "/run", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+testToken)
		tc.edit(req)
		rec := httptest.NewRecorder()
		svc.handler().ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("got %d, want %d", rec.Code, tc.status)
		}
	}
	if snap := svc.counters.snapshot(); snap.AccessRejections != 4 || snap.BusyRejections != 1 || snap.ActiveRequests != 1 {
		t.Fatalf("%+v", snap)
	}
}

// A caller that announces a body and never sends it must get its refusal at once
// and lose the connection, well before the 65 s request deadline.
func TestServeRefusalDoesNotWaitForBody(t *testing.T) {
	svc := startService(t, "--token-file", writeFile(t, t.TempDir(), "token", testToken, 0o600))
	for _, framing := range []string{"Content-Length: 100", "Transfer-Encoding: chunked"} {
		t.Run(framing, func(t *testing.T) {
			conn, err := net.Dial("tcp", svc.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := io.WriteString(conn, "POST /run HTTP/1.1\r\nHost: 127.0.0.1\r\n"+framing+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("connection stayed open: %v", err)
			}
			if !strings.HasPrefix(string(data), "HTTP/1.1 401 ") || !strings.Contains(string(data), serviceReasonUnauthorized) {
				t.Fatalf("no refusal: %q", data)
			}
		})
	}
}

func TestServeAccessCheckOrder(t *testing.T) {
	policy := defaultServicePolicy()
	digest, err := readTokenDigest(writeFile(t, t.TempDir(), "token", testToken, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	policy.Access.tokenDigest = digest
	svc, err := newHTTPService(policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := newLocalRequest("POST", "/run", strings.NewReader(`{}`))
	req.Host = "attacker.example"
	req.Header.Set("Origin", "null")
	req.Header.Set("Content-Type", "text/plain")
	for _, step := range []struct {
		status int
		fix    func()
	}{
		{421, func() { req.Host = "127.0.0.1" }},
		{403, func() { req.Header.Del("Origin") }},
		{401, func() { req.Header.Set("Authorization", "Bearer "+testToken) }},
		{415, func() {}},
	} {
		rec := httptest.NewRecorder()
		svc.handler().ServeHTTP(rec, req)
		if rec.Code != step.status {
			t.Fatalf("got %d, want %d", rec.Code, step.status)
		}
		step.fix()
	}
}

func TestServeRefusesUnauthenticatedRemote(t *testing.T) {
	// A cancelled context stops the service at once should a check ever regress.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	token := writeFile(t, t.TempDir(), "token", testToken, 0o600)
	for _, listen := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.10:0"} {
		t.Run(listen, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := serve(ctx, []string{"--listen", listen}, &stderr); code != 1 {
				t.Fatalf("exit %d", code)
			}
			for _, want := range []string{"refusing to listen on non-loopback address", "could run scripts", "--token-file", "--allow-unauthenticated-remote"} {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("missing %q: %s", want, stderr.String())
				}
			}
			for _, access := range []accessFlags{{allowRemote: true}, {tokenFile: token}} {
				policy, addr, err := access.open(listen)
				if err != nil {
					t.Fatal(err)
				}
				policy.close()
				var warning bytes.Buffer
				access.warnUnauthenticated(addr, &warning)
				if want := access.allowRemote; strings.Count(warning.String(), "\n") == 1 != want {
					t.Fatalf("warning %q", warning.String())
				}
				if policy.hosts["0.0.0.0"] || policy.hosts["::"] || policy.hosts[""] {
					t.Fatalf("wildcard accepted as Host: %v", policy.hosts)
				}
			}
		})
	}
	for _, listen := range []string{"127.0.0.1:0", "127.0.0.2:0", "[::1]:0"} {
		if _, _, err := new(accessFlags).open(listen); err != nil {
			t.Fatalf("%s: %v", listen, err)
		}
	}
}

func TestHostAllowedMatchesConnectionAddress(t *testing.T) {
	flags := accessFlags{allowRemote: true}
	wildcard, _, err := flags.open("0.0.0.0:8080")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, local string
		want        bool
	}{
		{"192.0.2.10:8080", "192.0.2.10", true},
		{"[::ffff:192.0.2.10]:8080", "192.0.2.10", true},
		{"[2001:db8::10]", "2001:db8::10", true},
		{"192.0.2.11", "192.0.2.10", false},
		{"localhost", "192.0.2.10", false},
		{"127.0.0.1", "192.0.2.10", false},
		{"0.0.0.0:8080", "127.0.0.1", false},
		{"localhost", "127.0.0.1", true},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = tc.host
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 8080}))
		if got := wildcard.hostAllowed(req); got != tc.want {
			t.Errorf("Host %q on %s: %v", tc.host, tc.local, got)
		}
	}
}

func TestServeRejectsInvalidAccessFlags(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	short := strings.Repeat("s", minTokenLength-1)
	cases := map[string][]string{
		"token missing":      {"--token-file", filepath.Join(dir, "absent")},
		"token empty flag":   {"--token-file", ""},
		"token directory":    {"--token-file", dir},
		"token empty":        {"--token-file", writeFile(t, dir, "empty", "\n", 0o600)},
		"token short":        {"--token-file", writeFile(t, dir, "short", short+"\n\n", 0o600)},
		"token long":         {"--token-file", writeFile(t, dir, "long", strings.Repeat("s", maxTokenLength+1), 0o600)},
		"token file too big": {"--token-file", writeFile(t, dir, "big", testToken+strings.Repeat("\n", maxTokenFileBytes), 0o600)},
		"token inner space":  {"--token-file", writeFile(t, dir, "space", short+" "+short, 0o600)},
		"token two lines":    {"--token-file", writeFile(t, dir, "lines", short+"s\n"+short+"s\n", 0o600)},
		"token quoted":       {"--token-file", writeFile(t, dir, "quoted", `"`+testToken+`"`, 0o600)},
		"token inner equals": {"--token-file", writeFile(t, dir, "equals", short+"=="+short, 0o600)},
		"dir missing":        {"--script-dir", filepath.Join(dir, "absent")},
		"dir empty flag":     {"--script-dir", ""},
		"dir is file":        {"--script-dir", writeFile(t, dir, "file", "x", 0o600)},
		"too many hosts":     repeatFlag("--allowed-host", "example.internal", maxAllowedHosts+1),
	}
	if runtime.GOOS != "windows" {
		cases["token world-readable"] = []string{"--token-file", writeFile(t, dir, "readable", testToken, 0o644)}
		cases["token world-writable"] = []string{"--token-file", writeFile(t, dir, "writable", testToken, 0o602)}
	}
	for _, host := range []string{"", "http://example.internal", "example.internal:80", "*", "a b", "0.0.0.0", "::", "[::1]:80", "a/b"} {
		cases["host "+host] = []string{"--allowed-host", host}
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := serve(ctx, append([]string{"--listen", "127.0.0.1:0"}, args...), &stderr); code == 0 {
				t.Fatal("accepted")
			}
			if text := stderr.String(); strings.Contains(text, short) || strings.Contains(text, "horse.battery") {
				t.Fatalf("token disclosed: %s", text)
			}
		})
	}
}

func repeatFlag(name, value string, count int) []string {
	args := make([]string, 0, 2*count)
	for range count {
		args = append(args, name, value)
	}
	return args
}
