package tcpcap_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tcpcap"
)

func TestFunctionRejectsInvalidUTF8Target(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)

	for _, tt := range []struct {
		name   string
		target scribe.Target
	}{
		{"host without IP", scribe.Target{Host: "bad\xff.example", Port: port, Protocol: "tcp"}},
		{"host with IP", scribe.Target{Host: "bad\xff.example", IP: "127.0.0.1", Port: port, Protocol: "tcp"}},
		{"IP", scribe.Target{Host: "localhost", IP: "127.0.0.\xff", Port: port, Protocol: "tcp"}},
		{"protocol", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp\xff"}},
		{"service", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp", Service: "http\xff"}},
		{"state", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "tcp", State: "open\xff"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tcpcap.Function(context.Background(), tt.target, nil)
			if got != nil || err == nil {
				t.Fatalf("Function() = (%#v, %v), want (nil, validation error)", got, err)
			}
			var opErr *net.OpError
			if errors.As(err, &opErr) {
				t.Errorf("Function() returned a network error: %q", opErr)
			}
			message := err.Error()
			if !utf8.ValidString(message) {
				t.Errorf("error is not valid UTF-8: %q", message)
			}
			for i := 0; i < len(message); i++ {
				if message[i] < 0x20 || message[i] > 0x7e {
					t.Errorf("error is not printable ASCII: %q", message)
					break
				}
			}
			if strings.Contains(message, "\xff") {
				t.Errorf("error echoed invalid input: %q", message)
			}
		})
	}

	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("listener accepted a connection for an invalid target")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("AcceptTCP() error = %v, want deadline exceeded", err)
	}
}
