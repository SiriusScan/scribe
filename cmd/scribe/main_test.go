package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

func scriptFile(t *testing.T, source string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "check.lua")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIEmitsStructuredResultsWithoutDiagnosticsOnSuccess(t *testing.T) {
	path := scriptFile(t, `return {
  api_version = 1,
  action = function(target, args)
    return {data = {host = target.host, label = args.label, large = args.large}, findings = {
      {id = "fixture", title = "Observed fixture", severity = "info", evidence = "local script"}
    }}
  end
}`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "example.internal", "--port", "443", "--tls", "--args", `{"label":"example","large":9007199254740993}`}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	var result scribe.Result
	decoder := json.NewDecoder(&stdout)
	decoder.UseNumber()
	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("stdout must contain one JSON result: %v: %s", err, stdout.String())
	}
	if result.Status != scribe.Completed || result.ScriptID != "check.lua" || len(result.Output.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	data, ok := result.Output.Data.(map[string]any)
	if !ok || data["host"] != "example.internal" || data["label"] != "example" || data["large"] != json.Number("9007199254740993") {
		t.Fatalf("target and arguments did not reach the script: %#v", result.Output.Data)
	}
}

func TestCLIRejectsInvalidInputsBeforeProducingResults(t *testing.T) {
	path := scriptFile(t, `error("must not execute")`)
	base := []string{"--script", path, "--dialect", "sirius", "--host", "example.internal"}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing explicit dialect", []string{"--script", path, "--host", "example.internal"}},
		{"unknown dialect", append(append([]string{}, base...), "--dialect", "lua")},
		{"negative port", append(append([]string{}, base...), "--port", "-1")},
		{"overflow port", append(append([]string{}, base...), "--port", "65536")},
		{"scheme in host", append(append([]string{}, base...), "--host", "https://example.internal")},
		{"invalid IP", append(append([]string{}, base...), "--ip", "invalid")},
		{"array arguments", append(append([]string{}, base...), "--args", "[]")},
		{"null arguments", append(append([]string{}, base...), "--args", "null")},
		{"trailing JSON", append(append([]string{}, base...), "--args", "{} {}")},
		{"oversized arguments", append(append([]string{}, base...), "--args", strings.Repeat(" ", 64<<10)+"{}")},
		{"zero timeout", append(append([]string{}, base...), "--timeout", "0s")},
		{"zero CPU", append(append([]string{}, base...), "--cpu", "0")},
		{"zero memory", append(append([]string{}, base...), "--memory", "0")},
		{"invalid concurrency", append(append([]string{}, base...), "--concurrency", "257")},
		{"positional argument", append(append([]string{}, base...), "extra")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), tc.args, &stdout, &stderr); code == 0 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestCLIReportsScriptFailureAsExecutionError(t *testing.T) {
	path := scriptFile(t, `return {api_version = 1, action = function() error("probe failed") end}`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "example.internal"}, &stdout, &stderr)
	var result scribe.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("missing structured failure: %v; stderr=%s", err, stderr.String())
	}
	if code == 0 || result.Status != scribe.Failed || len(result.Output.Findings) != 0 || !strings.Contains(result.Error, "probe failed") || stderr.Len() == 0 {
		t.Fatalf("code=%d result=%+v stderr=%s", code, result, stderr.String())
	}
}

func TestCLIRegistersHTTPForTheKnownEndpoint(t *testing.T) {
	var requests atomic.Int32
	var receivedHost atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		receivedHost.Store(r.Host)
		fmt.Fprint(w, "local fixture")
	}))
	defer server.Close()
	ip, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	path := scriptFile(t, `return {
  api_version = 1,
  action = function()
    local response = sirius.call("http.get", "/fixture")
    return {data = {status = response.status, body = response.body}}
  end
}`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "virtual.internal", "--ip", ip, "--port", port}, &stdout, &stderr)
	var result scribe.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("missing result: %v; stderr=%s", err, stderr.String())
	}
	data, ok := result.Output.Data.(map[string]any)
	if code != 0 || result.Status != scribe.Completed || !ok || data["status"] != float64(200) || data["body"] != "local fixture" {
		t.Fatalf("code=%d result=%+v stderr=%s", code, result, stderr.String())
	}
	if requests.Load() != 1 || receivedHost.Load() != net.JoinHostPort("virtual.internal", port) {
		t.Fatalf("requests=%d host=%v", requests.Load(), receivedHost.Load())
	}
}

func TestInsecureTLSCLIAndServe(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "local TLS fixture")
	}))
	defer server.Close()
	ip, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	path := scriptFile(t, `return {api_version=1, action=function()
    return {data=sirius.call("http.get", "/").body}
end}`)
	args := []string{"--script", path, "--dialect", "sirius", "--host", ip, "--port", port, "--tls"}
	assertResult := func(t *testing.T, output []byte, insecure bool) {
		t.Helper()
		var result scribe.Result
		if err := json.Unmarshal(output, &result); err != nil {
			t.Fatalf("missing structured result: %v (%s)", err, output)
		}
		if result.Verdict != scribe.Unknown || len(result.Output.Findings) != 0 {
			t.Fatalf("unexpected verdict or findings: %+v", result)
		}
		if insecure {
			if result.Status != scribe.Completed || result.Output.Data != "local TLS fixture" {
				t.Fatalf("expected successful HTTP response: %+v", result)
			}
		} else if result.Status != scribe.Failed || !strings.Contains(result.Error, "certificate signed by unknown authority") {
			t.Fatalf("expected certificate verification failure: %+v", result)
		}
	}
	postRun := func(t *testing.T, handler http.Handler, args []string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string][]string{"args": args})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("POST", "/run", bytes.NewReader(body)))
		return rec
	}
	for _, tc := range []struct {
		name     string
		flag     []string
		insecure bool
	}{
		{name: "verified by default"},
		{name: "explicit opt-in", flag: []string{"--insecure-tls"}, insecure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			if code := run(context.Background(), append(args, tc.flag...), &out, &diag); (code == 0) != tc.insecure {
				t.Fatalf("CLI code=%d stdout=%s stderr=%s", code, &out, &diag)
			}
			assertResult(t, out.Bytes(), tc.insecure)

			handler := runHandlerWithInsecureTLS(tc.insecure)
			rec := postRun(t, handler, args)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /run returned %d: %s", rec.Code, rec.Body)
			}
			assertResult(t, rec.Body.Bytes(), tc.insecure)
			for _, flag := range []string{"--insecure-tls", "--insecure-tls=false", "-insecure-tls=true"} {
				rec := postRun(t, handler, append(args, flag))
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "must be set at server startup") {
					t.Fatalf("POST /run accepted %s: %d %s", flag, rec.Code, rec.Body)
				}
			}
		})
	}
}

func TestCLIReportsUnsupportedNSEModuleWithoutFallback(t *testing.T) {
	path := scriptFile(t, `local nmap = require "nmap"
hostrule = function() return true end
action = function() return "must not run" end`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "nse", "--host", "example.internal"}, &stdout, &stderr)
	var result scribe.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("missing structured failure: %v; stderr=%s", err, stderr.String())
	}
	if code == 0 || result.Dialect != scribe.NSE || result.Status != scribe.Failed || !strings.Contains(result.Error, "unsupported Lua module") || len(result.Output.Findings) != 0 {
		t.Fatalf("code=%d result=%+v", code, result)
	}
}

func TestCLIBoundsScriptSourceReads(t *testing.T) {
	for _, source := range []string{"", strings.Repeat("x", scribe.MaxSourceBytes+1)} {
		path := scriptFile(t, source)
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "example.internal"}, &stdout, &stderr); code == 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "bytes") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	}
}

func TestVersionWithoutTarget(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &out, &errs); code != 0 || !strings.Contains(out.String(), "scribe ") {
		t.Fatalf("version: %d %s %s", code, out.String(), errs.String())
	}
}

func TestCheckWithoutTarget(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   int
	}{
		{`return {api_version=1,action=function() error("not executed") end}`, 0},
		{`local x=require "unsupported"`, 1},
	} {
		path := scriptFile(t, tc.source)
		var out, errs bytes.Buffer
		if code := run(context.Background(), []string{"--check", "--dialect", "sirius", "--script", path}, &out, &errs); code != tc.want {
			t.Fatalf("check: %d %s %s", code, out.String(), errs.String())
		}
	}
}

func TestCLIRegistersHEADForTheKnownEndpoint(t *testing.T) {
	var requests atomic.Int32
	var receivedHost atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-Probe") != "marker" {
			t.Error("missing Lua request header")
		}
		receivedHost.Store(r.Host)
		fmt.Fprint(w, "local fixture")
	}))
	defer server.Close()
	ip, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	path := scriptFile(t, `return {
  api_version = 1,
  action = function()
    local response = sirius.call("http.head", "/fixture", {["X-Probe"] = "marker"})
    return {data = {status = response.status, body = response.body}}
  end
}`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "virtual.internal", "--ip", ip, "--port", port}, &stdout, &stderr)
	var result scribe.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("missing result: %v; stderr=%s", err, stderr.String())
	}
	data, ok := result.Output.Data.(map[string]any)
	if code != 0 || result.Status != scribe.Completed || !ok || data["status"] != float64(200) || data["body"] != "" {
		t.Fatalf("code=%d result=%+v stderr=%s", code, result, stderr.String())
	}
	if requests.Load() != 1 || receivedHost.Load() != net.JoinHostPort("virtual.internal", port) {
		t.Fatalf("requests=%d host=%v", requests.Load(), receivedHost.Load())
	}
}

func TestCLIRegistersPOSTForTheKnownEndpoint(t *testing.T) {
	var requests atomic.Int32
	var receivedHost atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-Probe") != "marker" {
			t.Error("missing Lua request header")
		}
		receivedHost.Store(r.Host)
		fmt.Fprint(w, "local fixture")
	}))
	defer server.Close()
	ip, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	path := scriptFile(t, `return {
  api_version = 1,
  action = function()
    local response = sirius.call("http.post", "/fixture", "probe=marker", {["X-Probe"] = "marker"})
    return {data = {status = response.status, body = response.body}}
  end
}`)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "virtual.internal", "--ip", ip, "--port", port}, &stdout, &stderr)
	var result scribe.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("missing result: %v; stderr=%s", err, stderr.String())
	}
	data, ok := result.Output.Data.(map[string]any)
	if code != 0 || result.Status != scribe.Completed || !ok || data["status"] != float64(200) || data["body"] != "local fixture" {
		t.Fatalf("code=%d result=%+v stderr=%s", code, result, stderr.String())
	}
	if requests.Load() != 1 || receivedHost.Load() != net.JoinHostPort("virtual.internal", port) {
		t.Fatalf("requests=%d host=%v", requests.Load(), receivedHost.Load())
	}
}

func TestCLIRegistersBodyMethodsForTheKnownEndpoint(t *testing.T) {
	for _, method := range []string{"PUT", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			var requests atomic.Int32
			var receivedHost atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != method || string(body) != "probe=marker" {
					t.Errorf("unexpected PUT request: %s %q %v", r.Method, body, err)
				}
				if r.Header.Get("X-Probe") != "marker" {
					t.Error("missing Lua request header")
				}
				receivedHost.Store(r.Host)
				fmt.Fprint(w, "local fixture")
			}))
			defer server.Close()
			ip, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			path := scriptFile(t, fmt.Sprintf(`return {
  api_version = 1,
  action = function()
    local response = sirius.call("http.%s", "/fixture", "probe=marker", {["X-Probe"] = "marker"})
    return {data = {status = response.status, body = response.body}}
  end
}`, strings.ToLower(method)))
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"--script", path, "--dialect", "sirius", "--host", "virtual.internal", "--ip", ip, "--port", port}, &stdout, &stderr)
			var result scribe.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatalf("missing result: %v; stderr=%s", err, stderr.String())
			}
			data, ok := result.Output.Data.(map[string]any)
			if code != 0 || result.Status != scribe.Completed || !ok || data["status"] != float64(200) || data["body"] != "local fixture" {
				t.Fatalf("code=%d result=%+v stderr=%s", code, result, stderr.String())
			}
			if requests.Load() != 1 || receivedHost.Load() != net.JoinHostPort("virtual.internal", port) {
				t.Fatalf("requests=%d host=%v", requests.Load(), receivedHost.Load())
			}
		})
	}
}

func TestCLIHexExchange(t *testing.T) {
	if os.Getenv("SCRIBE_CLI_HEX_CHILD") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append(os.Args[:1], os.Args[i+1:]...)
				main()
			}
		}
		t.Fatal("missing CLI arguments")
	}
	for _, protocol := range []string{"tcp", "udp"} {
		t.Run(protocol, func(t *testing.T) {
			const request = "\x00\x80\x82\xff"
			const reply = "\xff\x82\x80\x00"
			done := make(chan error, 1)
			var addr net.Addr
			framing := "nil"
			if protocol == "tcp" {
				listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				listener.SetDeadline(time.Now().Add(5 * time.Second))
				addr, framing = listener.Addr(), "4"
				go func() {
					conn, err := listener.AcceptTCP()
					if err != nil {
						done <- err
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(5 * time.Second))
					got := make([]byte, len(request))
					if _, err := io.ReadFull(conn, got); err != nil || string(got) != request {
						done <- fmt.Errorf("TCP request %x: %v", got, err)
						return
					}
					_, err = io.WriteString(conn, reply)
					done <- err
				}()
			} else {
				conn, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				addr = conn.LocalAddr()
				go func() {
					got := make([]byte, len(request)+1)
					n, peer, err := conn.ReadFrom(got)
					if err != nil || string(got[:n]) != request {
						done <- fmt.Errorf("UDP request %x: %v", got[:n], err)
						return
					}
					_, err = conn.WriteTo([]byte(reply), peer)
					done <- err
				}()
			}
			path := scriptFile(t, fmt.Sprintf(`return {api_version = 1, action = function()
  local r = sirius.call("%s.exchange", "008082FF", %s, {encoding = "hex"})
  assert(r.data == nil)
  return {verdict = "unknown", data = r}
end}`, protocol, framing))
			ip, port, err := net.SplitHostPort(addr.String())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIHexExchange$", "--",
				"--script", path, "--dialect", "sirius", "--host", "fixture.internal",
				"--ip", ip, "--port", port, "--protocol", protocol)
			cmd.Env = append(os.Environ(), "SCRIBE_CLI_HEX_CHILD=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil || stderr.Len() != 0 {
				t.Fatalf("CLI exit=%v stderr=%q stdout=%q", err, stderr.String(), stdout)
			}
			var result scribe.Result
			if err := json.Unmarshal(stdout, &result); err != nil {
				t.Fatalf("CLI JSONL: %v: %q", err, stdout)
			}
			data, ok := result.Output.Data.(map[string]any)
			if result.Status != scribe.Completed || result.Verdict != scribe.Unknown || !ok || data["data_hex"] != "ff828000" {
				t.Fatalf("result=%+v", result)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
