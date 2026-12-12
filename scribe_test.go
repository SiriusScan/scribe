package scribe_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/SiriusScan/scribe"
)

func TestTargetValidateUTF8(t *testing.T) {
	for _, tt := range []struct {
		name   string
		target scribe.Target
		field  string
	}{
		{"host", scribe.Target{Host: "bad\xff.example"}, "host"},
		{"IP", scribe.Target{Host: "localhost", IP: "127.0.0.\xff"}, "IP"},
		{"protocol", scribe.Target{Host: "localhost", Protocol: "tcp\xff"}, "protocol"},
		{"service", scribe.Target{Host: "localhost", Service: "http\xff"}, "service"},
		{"state", scribe.Target{Host: "localhost", State: "open\xff"}, "state"},
		{"overlong host sequence", scribe.Target{Host: "bad\xc0\xaf.example"}, "host"},
		{"overlong service sequence", scribe.Target{Host: "localhost", Service: "http\xc0\xaf"}, "service"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.target.Validate()
			if err == nil {
				t.Fatal("Validate() accepted a target with invalid UTF-8")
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
			for _, forbidden := range []string{"\xff", "\xc0\xaf", "bad"} {
				if strings.Contains(message, forbidden) {
					t.Errorf("error echoed invalid input: %q contains %q", message, forbidden)
				}
			}
			if !strings.Contains(message, tt.field) || !strings.Contains(message, "valid UTF-8") {
				t.Errorf("error %q should mention %q and valid UTF-8", message, tt.field)
			}
		})
	}

	for _, tt := range []struct {
		name   string
		target scribe.Target
	}{
		{"valid ASCII", scribe.Target{Host: "example.com", IP: "127.0.0.1", Protocol: "tcp", Service: "http", State: "open"}},
		{"valid non-ASCII UTF-8", scribe.Target{Host: "bücher.example", IP: "127.0.0.1", Protocol: "tcp", Service: "café", State: "open"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.target.Validate(); err != nil {
				t.Fatalf("Validate() rejected a valid target: %v", err)
			}
		})
	}
}
