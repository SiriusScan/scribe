package udpcap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func TestExchange(t *testing.T) {
	for _, reply := range []string{"", "reply\x00bytes"} {
		t.Run(reply, func(t *testing.T) {
			c, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			done := make(chan string, 1)
			go func() {
				b := make([]byte, 32)
				n, a, e := c.ReadFrom(b)
				if e != nil {
					done <- e.Error()
					return
				}
				done <- string(b[:n])
				c.WriteTo([]byte(reply), a)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			target := scribe.Target{Host: "localhost", IP: "127.0.0.1", Protocol: "udp", Port: uint16(c.LocalAddr().(*net.UDPAddr).Port)}
			got, err := Function(ctx, target, []any{"request"})
			if err != nil {
				t.Fatal(err)
			}
			if got.(map[string]any)["data"] != reply {
				t.Fatalf("reply: %#v", got)
			}
			if request := <-done; request != "request" {
				t.Fatal(request)
			}
		})
	}
}

func TestValidationAndCancellation(t *testing.T) {
	target := scribe.Target{Host: "127.0.0.1", Protocol: "udp", Port: 9}
	for _, args := range [][]any{nil, {1}, {"a", "b"}} {
		if got, err := Function(context.Background(), target, args); err == nil || got != nil {
			t.Fatalf("%#v %v", got, err)
		}
	}
	ctx := context.Background()
	if got, err := Function(ctx, target, []any{"x"}); err == nil || got != nil {
		t.Fatalf("%#v %v", got, err)
	}
	target.Protocol = "tcp"
	if _, err := Function(context.Background(), target, []any{"x"}); err == nil {
		t.Fatal("accepted TCP")
	}
}

func TestLuaInvalidPayload(t *testing.T) {
	rt, err := lua54.NewNative(lua54.Options{Functions: map[string]scribe.Function{"udp.exchange": Function}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := scribe.New(scribe.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := scribe.Task{Target: scribe.Target{Host: "127.0.0.1", Port: 9, Protocol: "udp"}, Script: scribe.Script{ID: "udp", Dialect: scribe.Sirius, Source: []byte(`return {api_version=1, action=function() sirius.call("udp.exchange", 42); return {verdict="not_vulnerable"} end}`)}}
	ctx := context.Background()
	count := 0
	_ = engine.Run(ctx, []scribe.Task{task}, func(r scribe.Result) error {
		count++
		if r.Status != scribe.Failed || r.Output.Verdict == scribe.NotVulnerable {
			t.Fatalf("%+v", r)
		}
		return nil
	})
	if count != 1 {
		t.Fatal(count)
	}
}

func TestSession(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		var peer string
		for _, want := range []string{"first", "", "last"} {
			b := make([]byte, 32)
			n, a, e := c.ReadFrom(b)
			if e != nil {
				done <- e
				return
			}
			if string(b[:n]) != want || (peer != "" && peer != a.String()) {
				done <- fmt.Errorf("request or peer mismatch")
				return
			}
			peer = a.String()
			if _, e = c.WriteTo([]byte(want), a); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	target := scribe.Target{Host: "127.0.0.1", Protocol: "udp", Port: uint16(c.LocalAddr().(*net.UDPAddr).Port)}
	got, err := Function(context.Background(), target, []any{[]any{"first", "", "last"}, int64(8)})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"first", "", "last"} {
		if got.([]any)[i].(map[string]any)["data"] != want {
			t.Fatal(got)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// A later timeout must discard the first successful reply.
	go func() {
		b := make([]byte, 32)
		_, a, e := c.ReadFrom(b)
		if e == nil {
			c.WriteTo([]byte("ok"), a)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if got, err := Function(ctx, target, []any{[]any{"one", "two"}}); err == nil || got != nil {
		t.Fatalf("partial success: %v %v", got, err)
	}
}

func TestSessionValidation(t *testing.T) {
	for _, v := range []any{[]any{}, make([]any, 17), []any{"valid", 42}, []any{strings.Repeat("x", 65508)}} {
		if _, _, err := parsePayloads([]any{v}, false); err == nil {
			t.Fatalf("accepted %v", v)
		}
	}
}

func TestReplyLimit(t *testing.T) {
	for _, size := range []int{0, 8, 9, 1000} {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			b := make([]byte, 32)
			_, a, err := c.ReadFrom(b)
			if err == nil {
				c.WriteTo([]byte(strings.Repeat("x", size)), a)
			}
		}()
		target := scribe.Target{Host: "127.0.0.1", Protocol: "udp", Port: uint16(c.LocalAddr().(*net.UDPAddr).Port)}
		got, err := Function(context.Background(), target, []any{"request", int64(8)})
		c.Close()
		<-done
		if size > 8 {
			if err == nil || got != nil {
				t.Fatalf("oversized reply succeeded: %v %v", got, err)
			}
		} else if err != nil || got.(map[string]any)["data"] != strings.Repeat("x", size) {
			t.Fatalf("reply: %v %v", got, err)
		}
	}
	for _, limit := range []any{int64(0), int64(-1), int64(65508), "8", float64(8)} {
		if got, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Protocol: "udp", Port: 9}, []any{"x", limit}); err == nil || got != nil {
			t.Fatalf("accepted %v", limit)
		}
	}
}

func TestLuaUDPHex(t *testing.T) {
	target, done := udpHexFixture(t, []string{"\x00\x80\x82\xff", "\x80\x82\xff\x00", ""},
		[]string{"\xff\x82\x80\x00", "\x00\xff\x82\x80", ""}, false)
	rt, err := lua54.NewNative(lua54.Options{Functions: map[string]scribe.Function{"udp.exchange": Function}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := scribe.New(scribe.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := scribe.Task{Target: target, Script: scribe.Script{ID: "hex", Dialect: scribe.Sirius, Source: []byte(`
return {api_version = 1, action = function()
  local opts = {encoding = "hex"}
  local single = sirius.call("udp.exchange", "008082FF", nil, opts)
  assert(single.data_hex == "ff828000" and single.data == nil)
  local batch = sirius.call("udp.exchange", {"8082FF00", ""}, 4, opts)
  assert(#batch == 2 and batch[1].data_hex == "00ff8280" and batch[2].data_hex == "")
  assert(batch[1].data == nil and batch[2].data == nil)
  return {verdict = "unknown"}
end}
`)}}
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
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func udpHexFixture(t *testing.T, requests, replies []string, stablePeer bool) (scribe.Target, <-chan error) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer conn.Close()
		buffer := make([]byte, 65508)
		var peer string
		for i, request := range requests {
			n, addr, err := conn.ReadFromUDP(buffer)
			if err != nil {
				done <- err
				return
			}
			if string(buffer[:n]) != request || (stablePeer && peer != "" && peer != addr.String()) {
				done <- fmt.Errorf("request %d: got %x from %s, want %x", i, buffer[:n], addr, request)
				return
			}
			peer = addr.String()
			if _, _, err := conn.WriteMsgUDP([]byte(replies[i]), nil, addr); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	return scribe.Target{Host: "fixture.internal", IP: "127.0.0.1", Port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), Protocol: "udp"}, done
}

func TestUDPHexValidationBeforeSending(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := scribe.Target{Host: "127.0.0.1", Port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), Protocol: "udp"}
	opts := map[string]any{"encoding": "hex"}
	maxPayload := strings.Repeat("80", 65507)
	outbound := make([]any, 8)
	declared := make([]any, 8)
	for i := range outbound {
		outbound[i] = maxPayload
		declared[i] = "00"
	}
	cases := [][]any{
		{"00", nil, map[string]any{}},
		{"00", nil, map[string]any{"encoding": true}},
		{"00", nil, map[string]any{"encoding": "text"}},
		{"00", nil, map[string]any{"encoding": "hex", "extra": true}},
		{"00", opts}, {"00", nil},
		{"0", nil, opts}, {"gg", nil, opts}, {"0x00", nil, opts}, {"00 0", nil, opts},
		{maxPayload + "ff", nil, opts},
		{"", int64(0), opts}, {"", int64(65508), opts}, {"", float64(1), opts},
		{[]any{}, nil, opts}, {make([]any, 17), nil, opts},
		{[]any{"00", "x0"}, nil, opts},
		{outbound, nil, opts}, {declared, int64(65507), opts},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i, args := range cases {
		if got, err := Function(ctx, target, args); err == nil || got != nil {
			t.Fatalf("case %d accepted: %v %v", i, got, err)
		}
	}
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := conn.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("invalid exchange sent a datagram")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}

func TestUDPHexAtomicOverflow(t *testing.T) {
	opts := map[string]any{"encoding": "hex"}
	t.Run("second datagram", func(t *testing.T) {
		target, done := udpHexFixture(t, []string{"\x00", "\xff"}, []string{"\x80", "\x00\x82"}, true)
		got, err := Function(context.Background(), target, []any{[]any{"00", "ff"}, int64(1), opts})
		if err == nil || got != nil || !strings.Contains(err.Error(), "reply exceeds 1 bytes") {
			t.Fatalf("result=%v err=%v", got, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("aggregate", func(t *testing.T) {
		requests, replies := make([]string, 8), make([]string, 8)
		payloads := make([]any, 8)
		frame := strings.Repeat("\x80", 65507)
		for i := range requests {
			requests[i], replies[i], payloads[i] = "\x00", frame, "00"
		}
		// Seven full replies leave 203 bytes. The last datagram exceeds it by one.
		replies[7] = frame[:204]
		probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = probe.WriteMsgUDP([]byte(frame), nil, probe.LocalAddr().(*net.UDPAddr))
		probe.Close()
		if errors.Is(err, syscall.EMSGSIZE) {
			t.Skipf("loopback datagram limit is below 65507 bytes: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		target, done := udpHexFixture(t, requests, replies, true)
		got, err := Function(context.Background(), target, []any{payloads, nil, opts})
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err == nil || got != nil || !strings.Contains(err.Error(), "reply exceeds 203 bytes") {
			t.Fatalf("result=%v err=%v", got, err)
		}
	})
}
