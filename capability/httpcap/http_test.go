package httpcap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

func fixtureTarget(t *testing.T, rawURL string) scribe.Target {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return scribe.Target{Host: u.Hostname(), Port: uint16(port), Protocol: "tcp", TLS: u.Scheme == "https"}
}

func newClient(t *testing.T, opts Options) *Client {
	t.Helper()
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestGetKnownTarget(t *testing.T) {
	var gotURI, gotHost, gotAuth, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI, gotHost = r.RequestURI, r.Host
		gotAuth, gotCookie = r.Header.Get("Authorization"), r.Header.Get("Cookie")
		w.Header().Add("X-Evidence", "first")
		w.Header().Add("X-Evidence", "second")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("fixture evidence"))
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	target := fixtureTarget(t, srv.URL)
	target.IP, target.Host = target.Host, "scan.invalid"
	result, err := newClient(t, Options{}).Function(context.Background(), target, []any{"/a%2Fb?detail=1"})
	if err != nil {
		t.Fatal(err)
	}
	response := result.(map[string]any)
	if response["status"] != int64(202) || response["body"] != "fixture evidence" {
		t.Fatalf("unexpected response: %#v", response)
	}
	values := response["headers"].(map[string]any)["x-evidence"].([]any)
	if len(values) != 2 || values[0] != "first" || values[1] != "second" {
		t.Fatalf("header values lost: %#v", values)
	}
	if gotURI != "/a%2Fb?detail=1" || gotHost != net.JoinHostPort("scan.invalid", strconv.Itoa(int(target.Port))) {
		t.Fatalf("wrong request origin: URI=%q Host=%q", gotURI, gotHost)
	}
	if gotAuth != "" || gotCookie != "" {
		t.Fatalf("unexpected ambient credentials: auth=%q cookie=%q", gotAuth, gotCookie)
	}
}

func TestRedirectIsEvidenceWithoutFollow(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("redirect evidence"))
	}))
	defer srv.Close()
	result, err := newClient(t, Options{}).Function(context.Background(), fixtureTarget(t, srv.URL), []any{"/redirect"})
	if err != nil {
		t.Fatal(err)
	}
	response := result.(map[string]any)
	if response["status"] != int64(302) || response["body"] != "redirect evidence" || calls.Load() != 1 {
		t.Fatalf("redirect was followed or discarded: %#v, calls=%d", response, calls.Load())
	}
}

func TestTLSCertificateVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("TLS evidence"))
	}))
	defer srv.Close()
	target := fixtureTarget(t, srv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	for _, tc := range []struct {
		name        string
		options     Options
		wantInvalid bool
	}{
		{name: "default skips verification"},
		{name: "explicit strict verification fails on self-signed", options: Options{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, wantInvalid: true},
		{name: "custom roots", options: Options{TLSConfig: &tls.Config{RootCAs: roots}}},
		{name: "skip verification", options: Options{TLSConfig: &tls.Config{InsecureSkipVerify: true}}},
		{name: "skip verification without pooling", options: Options{DisableReuse: true, TLSConfig: &tls.Config{InsecureSkipVerify: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := newClient(t, tc.options).Function(context.Background(), target, []any{"/"})
			if tc.wantInvalid {
				var unknownAuthority x509.UnknownAuthorityError
				if result != nil || !errors.As(err, &unknownAuthority) {
					t.Fatalf("expected unknown authority error, got %#v, %v", result, err)
				}
				return
			}
			if err != nil || result.(map[string]any)["body"] != "TLS evidence" {
				t.Fatalf("got %#v, %v", result, err)
			}
		})
	}
}

func TestFixedIPPreservesTLSName(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large-header" {
			w.Header().Set("X-Large", strings.Repeat("a", 64<<10))
		}
		_, _ = io.WriteString(w, r.TLS.ServerName+" "+r.Host+" "+r.TLS.NegotiatedProtocol)
	}))
	defer srv.Close()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	cert := srv.Certificate()
	if len(cert.DNSNames) == 0 {
		t.Fatal("TLS fixture has no DNS subject")
	}
	target := fixtureTarget(t, srv.URL)
	target.IP, target.Host = target.Host, cert.DNSNames[0]
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	config := &tls.Config{RootCAs: pool, ServerName: "unused.invalid", NextProtos: []string{"http/1.1"}}
	wantName, wantProtos := config.ServerName, slices.Clone(config.NextProtos)
	client := newClient(t, Options{TLSConfig: config})
	for _, host := range []string{target.Host, "alternate." + target.Host, target.Host} {
		target.Host = host
		result, err := client.Function(context.Background(), target, []any{"/"})
		want := host + " " + net.JoinHostPort(host, strconv.Itoa(int(target.Port))) + " http/1.1"
		if err != nil || result.(map[string]any)["body"] != want {
			t.Fatalf("expected logical TLS origin %q, got %#v, %v", want, result, err)
		}
	}
	if config.ServerName != wantName || !slices.Equal(config.NextProtos, wantProtos) {
		t.Fatalf("caller TLS config changed: ServerName=%q NextProtos=%v", config.ServerName, config.NextProtos)
	}
	if result, err := client.Function(context.Background(), target, []any{"/large-header"}); err == nil || result != nil || !strings.Contains(err.Error(), "response headers exceeded") {
		t.Fatalf("accepted oversized response headers: %#v, %v", result, err)
	}
	target.IP = "127.0.0.2"
	if result, err := client.Function(context.Background(), target, []any{"/"}); err == nil || result != nil {
		t.Fatalf("request escaped its changed fixed IP: %#v, %v", result, err)
	}
}

func TestCancellationAndTimeout(t *testing.T) {
	started := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	target := fixtureTarget(t, srv.URL)
	client := newClient(t, Options{Timeout: 2 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.Function(ctx, target, []any{"/"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach local fixture")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation was lost: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled HTTP request did not return")
	}
	_, err := newClient(t, Options{Timeout: 30 * time.Millisecond}).Function(context.Background(), target, []any{"/"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("request timeout was not enforced: %v", err)
	}
}

func TestBodyLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("12345"))
	}))
	defer srv.Close()
	target := fixtureTarget(t, srv.URL)
	if _, err := newClient(t, Options{MaxBodyBytes: 5}).Function(context.Background(), target, []any{"/"}); err != nil {
		t.Fatalf("exact limit should succeed: %v", err)
	}
	result, err := newClient(t, Options{MaxBodyBytes: 4}).Function(context.Background(), target, []any{"/"})
	if err != nil {
		t.Fatalf("oversize body should truncate fail-open, got err=%v", err)
	}
	resMap := result.(map[string]any)
	if resMap["body"] != "1234" || resMap["truncated"] != true {
		t.Fatalf("oversize body not truncated cleanly: %#v", resMap)
	}
}

func TestRejectInvalidPathsAndEndpointsBeforeDial(t *testing.T) {
	client := newClient(t, Options{})
	target := scribe.Target{Host: "scan.invalid", Port: 80, Protocol: "tcp"}
	for _, path := range []string{"", "relative", "http://other.invalid/", "https://other.invalid/", "//other.invalid/", "/bad%escape", "/fragment#part", "/bad\\path", "/raw space", "/control\n"} {
		t.Run(strconv.Quote(path), func(t *testing.T) {
			if result, err := client.Function(context.Background(), target, []any{path}); err == nil || result != nil {
				t.Fatalf("accepted invalid path %q: %#v %v", path, result, err)
			}
		})
	}
	for _, args := range [][]any{nil, {1}, {"/", "/extra"}} {
		if _, err := client.Function(context.Background(), target, args); err == nil {
			t.Fatalf("accepted invalid arguments: %#v", args)
		}
	}
	for _, endpoint := range []scribe.Target{
		{Host: "scan.invalid", Protocol: "tcp"},
		{Host: "scan.invalid", Port: 80, Protocol: "udp"},
		{Host: "scan.invalid", Port: 80},
		{Host: "http://scan.invalid", Port: 80, Protocol: "tcp"},
		{Host: "scan.invalid", IP: "not-an-IP", Port: 80, Protocol: "tcp"},
	} {
		if _, err := client.Function(context.Background(), endpoint, []any{"/"}); err == nil {
			t.Fatalf("accepted invalid endpoint: %#v", endpoint)
		}
	}
}

func TestIPv6Endpoint(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("IPv6 evidence"))
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()
	target := fixtureTarget(t, srv.URL)
	result, err := newClient(t, Options{}).Function(context.Background(), target, []any{"/"})
	if err != nil || result.(map[string]any)["body"] != "IPv6 evidence" {
		t.Fatalf("IPv6 origin failed: %#v %v", result, err)
	}
}

func TestOptionValidation(t *testing.T) {
	for _, opts := range []Options{{Timeout: -1}, {MaxBodyBytes: -1}, {MaxBodyBytes: 1<<63 - 1}} {
		if _, err := New(opts); err == nil {
			t.Fatalf("accepted invalid options: %#v", opts)
		}
	}
}

func TestReuseAndFixedIPPartition(t *testing.T) {
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	target := fixtureTarget(t, server.URL)
	target.IP = target.Host
	target.Host = "logical.invalid"
	c := newClient(t, Options{})
	for range 3 {
		if _, err := c.Function(context.Background(), target, []any{"/"}); err != nil {
			t.Fatal(err)
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("connections=%d", connections.Load())
	}
	// Same logical hostname and port with a changed fixed IP must dial anew.
	target.IP = "127.0.0.2"
	if _, err := c.Function(context.Background(), target, []any{"/"}); err == nil {
		t.Fatal("reused previous fixed IP connection")
	}
	c.Close()
	if _, err := c.Function(context.Background(), target, []any{"/"}); err == nil {
		t.Fatal("closed client accepted request")
	}
}

func TestEndpointPoolBound(t *testing.T) {
	c := newClient(t, Options{})
	var releases []func()
	for i := 0; i < 64; i++ {
		_, release, err := c.acquire(strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	if _, _, err := c.acquire("overflow"); err == nil {
		t.Fatal("unbounded pools")
	}
	releases[0]()
	_, release, err := c.acquire("replacement")
	if err != nil {
		t.Fatal(err)
	}
	release()
	for _, r := range releases[1:] {
		r()
	}
	if len(c.pools) != 64 {
		t.Fatalf("pool count %d", len(c.pools))
	}
}

func TestHeadKnownTarget(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodHead || r.RequestURI != "/check?q=1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.RequestURI)
		}
		w.Header().Set("Location", "/redirected")
		w.Header().Set("Content-Length", "9999999")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	c := newClient(t, Options{MaxBodyBytes: 1})
	result, err := c.HeadFunction(context.Background(), fixtureTarget(t, server.URL), []any{"/check?q=1"})
	if err != nil {
		t.Fatal(err)
	}
	got := result.(map[string]any)
	if got["status"] != int64(302) || got["body"] != "" || calls.Load() != 1 {
		t.Fatalf("unexpected HEAD result: %#v calls=%d", got, calls.Load())
	}
	for _, path := range []string{"https://other.example/", "//other.example/", "/bad#fragment"} {
		if _, err := c.HeadFunction(context.Background(), fixtureTarget(t, server.URL), []any{path}); err == nil {
			t.Fatalf("accepted invalid path %q", path)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("invalid path reached endpoint")
	}
}

func TestExplicitRequestHeaders(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Probe") != "marker" {
			t.Error("missing explicit header")
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	c := newClient(t, Options{})
	target := fixtureTarget(t, srv.URL)
	for _, fn := range []scribe.Function{c.Function, c.HeadFunction} {
		result, err := fn(context.Background(), target, []any{"/", map[string]any{"X-Probe": "marker"}})
		if err != nil || result.(map[string]any)["status"] != int64(204) {
			t.Fatalf("%v %v", result, err)
		}
	}
	for _, headers := range []any{
		"invalid",
		map[string]any{"X-Test": "bad\r\nInjected: yes"}, map[string]any{"Bad Name": "value"},
		map[string]any{"X-Test": false}, map[string]any{"X-Test": strings.Repeat("a", 8192)},
		map[string]any{"X-Test": "a", "x-test": "b"},
	} {
		result, err := c.Function(context.Background(), target, []any{"/", headers})
		if err == nil || result != nil {
			t.Fatalf("accepted invalid headers: %v", headers)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("invalid request reached socket: %d", calls.Load())
	}
}

func TestPostBodyEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.RequestURI != "/probe" || string(body) != "marker=original" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected request: %s %s %q", r.Method, r.RequestURI, body)
		}
		w.WriteHeader(403)
		w.Write([]byte("policy evidence"))
	}))
	defer srv.Close()
	c := newClient(t, Options{})
	result, err := c.PostFunction(context.Background(), fixtureTarget(t, srv.URL), []any{"/probe", "marker=original", map[string]any{"Content-Type": "application/x-www-form-urlencoded"}})
	if err != nil {
		t.Fatal(err)
	}
	evidence := result.(map[string]any)
	if evidence["status"] != int64(403) || evidence["body"] != "policy evidence" {
		t.Fatalf("%v", evidence)
	}
	for _, args := range [][]any{{"/probe"}, {"/probe", 42}, {"/probe", strings.Repeat("x", (1<<20)+1)}, {"/probe", "", map[string]any{"Bad Name": "elsewhere"}}} {
		if out, err := c.PostFunction(context.Background(), fixtureTarget(t, srv.URL), args); err == nil || out != nil {
			t.Fatalf("accepted invalid POST: %v", err)
		}
	}
}

func TestBodyMethodEvidence(t *testing.T) {
	for _, method := range []string{"PUT", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != method || r.RequestURI != "/probe" || string(body) != "marker=original" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("unexpected request: %s %s %q", r.Method, r.RequestURI, body)
				}
				w.WriteHeader(403)
				w.Write([]byte("policy evidence"))
			}))
			defer srv.Close()
			c := newClient(t, Options{})
			function := c.PutFunction
			if method == "PATCH" {
				function = c.PatchFunction
			}
			result, err := function(context.Background(), fixtureTarget(t, srv.URL), []any{"/probe", "marker=original", map[string]any{"Content-Type": "application/x-www-form-urlencoded"}})
			if err != nil {
				t.Fatal(err)
			}
			evidence := result.(map[string]any)
			if evidence["status"] != int64(403) || evidence["body"] != "policy evidence" {
				t.Fatalf("%v", evidence)
			}
			for _, args := range [][]any{{"/probe"}, {"/probe", 42}, {"/probe", strings.Repeat("x", (1<<20)+1)}, {"/probe", "", map[string]any{"Bad Name": "elsewhere"}}} {
				if out, err := function(context.Background(), fixtureTarget(t, srv.URL), args); err == nil || out != nil {
					t.Fatalf("accepted invalid PUT: %v", err)
				}
			}
		})
	}
}
