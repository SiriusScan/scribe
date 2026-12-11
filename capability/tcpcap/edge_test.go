package tcpcap_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tcpcap"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// Exercise the actual Lua bridge: transport failures cannot produce clean output.
func TestLuaTransportEdges(t *testing.T) {
	for _, mode := range []string{"partial", "timeout", "cancel", "tls"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			release := make(chan struct{})
			defer close(release)
			accepted := make(chan struct{})
			go func() {
				c, e := listener.Accept()
				close(accepted)
				if e != nil {
					return
				}
				defer c.Close()
				if mode == "partial" {
					c.Write([]byte("part"))
				}
				if mode == "tls" {
					c.Write([]byte("invalid TLS\r\n"))
					return
				}
				<-release
			}()
			rt, err := lua54.NewNative(lua54.Options{Functions: map[string]scribe.Function{"tcp.exchange": tcpcap.Function}})
			if err != nil {
				t.Fatal(err)
			}
			engine, err := scribe.New(scribe.Options{}, rt)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if mode == "cancel" {
				go func() { <-accepted; cancel() }()
			}
			task := scribe.Task{Target: scribe.Target{Host: "localhost", IP: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), Protocol: "tcp", TLS: mode == "tls"}, Script: scribe.Script{ID: "edge", Dialect: scribe.Sirius, Source: []byte(`return {api_version=1, action=function() local r=sirius.call("tcp.exchange"); return {verdict="unknown", data=r} end}`)}}
			count := 0
			_ = engine.Run(ctx, []scribe.Task{task}, func(r scribe.Result) error {
				count++
				if mode == "partial" {
					if r.Status != scribe.Completed || r.Output.Verdict != scribe.Unknown {
						t.Fatalf("partial result: %+v", r)
					}
				} else if r.Status != scribe.Failed && r.Status != scribe.Cancelled {
					t.Fatalf("transport failure status: %+v", r)
				}
				if r.Output.Verdict == scribe.NotVulnerable {
					t.Fatal("false clean")
				}
				return nil
			})
			if count != 1 {
				t.Fatalf("terminal records: %d", count)
			}
		})
	}
}

func TestLuaTCPHex(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
			if err := tcpHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\xff"}); err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, c)
			return nil
		})
		runTCPHexLua(t, target, `
local r = sirius.call("tcp.exchange", "008082FF", nil, {encoding = "hex"})
assert(r.data_hex == "ff" and r.eof == false and r.data == nil and r.tls == nil)
`)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("single_exact", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
			if err := tcpHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\xff\x82\x80\x00"}); err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, c)
			return nil
		})
		runTCPHexLua(t, target, `
local r = sirius.call("tcp.exchange", "008082FF", 4, {encoding = "hex"})
assert(r.data_hex == "ff828000" and r.eof == false and r.data == nil and r.tls == nil)
`)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			secure := transport == "tls"
			var listener net.Listener
			var err error
			if secure {
				// Fallback roots are process-wide and can only be set once.
				if os.Getenv("SCRIBE_TCP_HEX_TLS_CHILD") == "" {
					cmd := exec.Command(os.Args[0], "-test.run=^TestLuaTCPHex$/^tls$")
					cmd.Env = append(os.Environ(), "SCRIBE_TCP_HEX_TLS_CHILD=1",
						"GODEBUG="+strings.Trim(os.Getenv("GODEBUG")+",x509usefallbackroots=1", ","))
					if output, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("TLS fixture: %v\n%s", err, output)
					}
					return
				}
				listener = tcpHexTLSListener(t)
			} else {
				listener, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
			}
			target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
				if err := tcpHexFrames(c, []string{"\x00\x80\x82\xff"}, []string{"\x00\xff"}); err != nil {
					return err
				}
				time.Sleep(15 * time.Millisecond)
				if _, err := io.WriteString(c, "\x82\x80"); err != nil {
					return err
				}
				if err := tcpHexFrames(c, []string{"\xff\x82\x80\x00"}, []string{"\x82\xff\x00\x80"}); err != nil {
					return err
				}
				if secure && c.(*tls.Conn).ConnectionState().ServerName != "fixture.internal" {
					return fmt.Errorf("unexpected TLS server name")
				}
				return nil
			})
			target.TLS = secure
			tlsCheck := "assert(r.tls == nil)"
			if secure {
				tlsCheck = `assert(r.tls.version >= 771 and r.tls.subject == "CN=fixture.internal"
  and r.tls.issuer == r.tls.subject and r.tls.cipher_suite ~= ""
  and r.tls.not_before ~= "" and r.tls.not_after ~= "")`
			}
			runTCPHexLua(t, target, `
local r = sirius.call("tcp.exchange", {
  {"008082FF", 0}, {"", "FF82"}, {"", 1}, {"FF828000", -1}
}, {encoding = "hex"})
assert(#r.replies == 4 and r.data_hex == nil)
local expected = {"", "00ff82", "80", "82ff0080"}
for i, reply in ipairs(r.replies) do
  assert(reply.data_hex == expected[i] and reply.data == nil and reply.eof == (i == 4))
end
`+tlsCheck)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func tcpHexTLSListener(t *testing.T) net.Listener {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"fixture.internal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert.Subject.CommonName = "fixture.internal"
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	x509.SetFallbackRoots(pool)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func tcpHexFixture(t *testing.T, listener net.Listener, serve func(net.Conn) error) (scribe.Target, <-chan error) {
	t.Helper()
	t.Cleanup(func() { listener.Close() })
	done := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			err = serve(c)
		}
		done <- err
	}()
	return scribe.Target{Host: "fixture.internal", IP: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), Protocol: "tcp"}, done
}

func tcpHexFrames(c net.Conn, requests, replies []string) error {
	for i, request := range requests {
		got := make([]byte, len(request))
		if _, err := io.ReadFull(c, got); err != nil {
			return err
		}
		if string(got) != request {
			return fmt.Errorf("request %d: got %x, want %x", i, got, request)
		}
		if _, err := io.WriteString(c, replies[i]); err != nil {
			return err
		}
	}
	return nil
}

func runTCPHexLua(t *testing.T, target scribe.Target, body string) {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{Functions: map[string]scribe.Function{"tcp.exchange": tcpcap.Function}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := scribe.New(scribe.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := scribe.Task{Target: target, Script: scribe.Script{ID: "hex", Dialect: scribe.Sirius,
		Source: []byte("return {api_version=1, action=function()\n" + body + "\nreturn {verdict='unknown'} end}")}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	count := 0
	if err := engine.Run(ctx, []scribe.Task{task}, func(r scribe.Result) error {
		count++
		if r.Status != scribe.Completed {
			return fmt.Errorf("Lua exchange: %s", r.Error)
		}
		return nil
	}); err != nil || count != 1 {
		t.Fatalf("Lua results: %d, %v", count, err)
	}
}

func TestTCPHexValidationBeforeDial(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := scribe.Target{Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), Protocol: "tcp"}
	opts := map[string]any{"encoding": "hex"}
	maxPayload := strings.Repeat("80", 65536)
	outbound, declared := make([]any, 8), make([]any, 8)
	for i := range outbound {
		outbound[i] = []any{maxPayload, int64(0)}
		declared[i] = []any{"", int64(65536)}
	}
	outbound[7] = []any{"", "ff"} // Delimiters count even though they are not sent.
	cases := [][]any{
		{"00", nil, map[string]any{}},
		{"00", nil, map[string]any{"encoding": 1}},
		{"00", nil, map[string]any{"encoding": "HEX"}},
		{"00", nil, map[string]any{"encoding": "hex", "extra": true}},
		{"00", opts},
		{[]any{[]any{"00"}}, nil, opts},
		{"0", nil, opts}, {"gg", nil, opts}, {"0x00", nil, opts}, {"00 0", nil, opts},
		{maxPayload + "ff", nil, opts},
		{"", int64(-2), opts}, {"", int64(65537), opts}, {"", float64(1), opts},
		{"", "", opts}, {"", "x0", opts}, {"", strings.Repeat("ff", 257), opts},
		{[]any{}, opts}, {make([]any, 17), opts},
		{[]any{[]any{"00", int64(0)}, []any{"x0"}}, opts},
		{outbound, opts}, {declared, opts},
	}
	for i, args := range cases {
		if got, err := tcpcap.Function(context.Background(), target, args); err == nil || got != nil {
			t.Fatalf("case %d accepted: %v %v", i, got, err)
		}
	}
	listener.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if c, err := listener.AcceptTCP(); err == nil {
		c.Close()
		t.Fatal("invalid exchange opened a connection")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}

func TestTCPHexAtomicFailures(t *testing.T) {
	opts := map[string]any{"encoding": "hex"}
	maxFrame := strings.Repeat("\xff", 65536)
	budgetSteps := make([]any, 8)
	for i := 0; i < 7; i++ {
		budgetSteps[i] = []any{"80", int64(65536)}
	}
	budgetSteps[7] = []any{"80"} // The default read must detect any bytes after the budget is exhausted.
	for _, tc := range []struct {
		name  string
		args  []any
		reply string
		want  string
	}{
		{"short exact", []any{"", int64(4), opts}, "\x00\xff", "unexpected EOF"},
		{"missing delimiter", []any{"", "FF", opts}, "\x00\x82", "EOF"},
		{"EOF overflow", []any{"", int64(-1), opts}, maxFrame + "\x80", "reply exceeds 64 KiB"},
		{"second step", []any{[]any{[]any{"", int64(1)}, []any{"", int64(2)}}, opts}, "\x00\xff", "unexpected EOF"},
		{"aggregate overflow", []any{budgetSteps, opts}, "", "reply exceeds 0 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
				if tc.name == "aggregate overflow" {
					return tcpHexFrames(c, []string{"\x80", "\x80", "\x80", "\x80", "\x80", "\x80", "\x80", "\x80"},
						[]string{maxFrame, maxFrame, maxFrame, maxFrame, maxFrame, maxFrame, maxFrame, "\xff"})
				}
				_, err := io.WriteString(c, tc.reply)
				return err
			})
			if got, err := tcpcap.Function(context.Background(), target, tc.args); err == nil || got != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("result=%v err=%v, want %q", got, err, tc.want)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%t", timeout), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if timeout {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return err
				}
				if !timeout {
					cancel()
				}
				<-ctx.Done()
				return nil
			})
			if got, err := tcpcap.Function(ctx, target, []any{"ff", int64(1), opts}); err == nil || got != nil {
				t.Fatalf("result=%v err=%v", got, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLuaTCPHexAtAggregateLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests, replies := make([]string, 7), make([]string, 7)
	for i := range requests {
		requests[i] = strings.Repeat("\x80", 65536)
		replies[i] = strings.Repeat("\xff", 65536)
	}
	target, done := tcpHexFixture(t, listener, func(c net.Conn) error {
		return tcpHexFrames(c, requests, replies)
	})
	runTCPHexLua(t, target, `
local steps, payload = {}, string.rep("80", 65536)
for i = 1, 7 do steps[i] = {payload, 65536} end
steps[8] = {""} -- EOF with zero remaining budget is valid.
local r = sirius.call("tcp.exchange", steps, {encoding = "hex"})
assert(#r.replies == 8)
for i = 1, 7 do
  assert(#r.replies[i].data_hex == 131072 and r.replies[i].data_hex:sub(-2) == "ff")
end
assert(r.replies[8].data_hex == "" and r.replies[8].eof)
`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
