package udpcap_test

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
	"github.com/SiriusScan/scribe/capability/udpcap"
)

func TestFunctionRejectsInvalidUTF8Target(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)

	for _, tt := range []struct {
		name   string
		target scribe.Target
	}{
		{"host without IP", scribe.Target{Host: "bad\xff.example", Port: port, Protocol: "udp"}},
		{"host with IP", scribe.Target{Host: "bad\xff.example", IP: "127.0.0.1", Port: port, Protocol: "udp"}},
		{"IP", scribe.Target{Host: "localhost", IP: "127.0.0.\xff", Port: port, Protocol: "udp"}},
		{"protocol", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "udp\xff"}},
		{"service", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "udp", Service: "dns\xff"}},
		{"state", scribe.Target{Host: "127.0.0.1", Port: port, Protocol: "udp", State: "open\xff"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := udpcap.Function(context.Background(), tt.target, []any{"ping"})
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

	if err := listener.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, _, err := listener.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom() error = %v, want deadline exceeded (no datagram)", err)
	}
}
