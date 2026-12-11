package amqpcap

import (
	"bytes"
	"encoding/binary"
	"io"
	"reflect"
	"testing"
	"testing/iotest"
)

func startFrame(properties, mechanisms, locales []byte) []byte {
	var payload bytes.Buffer
	payload.WriteString("\x00\x0a\x00\x0a\x00\x09")
	for _, field := range [][]byte{properties, mechanisms, locales} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		payload.Write(length[:])
		payload.Write(field)
	}
	frame := []byte{1, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(frame[3:], uint32(payload.Len()))
	frame = append(frame, payload.Bytes()...)
	return append(frame, 0xce)
}

func TestReadStart(t *testing.T) {
	wire := startFrame([]byte("\x0ccapabilitiesF\x00\x00\x00\x09\x06notifyt\x01"), []byte("PLAIN AMQPLAIN"), []byte("en_US"))
	got, err := readStart(iotestReader(wire))
	if err != nil || !reflect.DeepEqual(got["offered_mechanisms"], []any{"PLAIN", "AMQPLAIN"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for end := range wire {
		if got, err := readStart(iotestReader(wire[:end])); got != nil || err == nil {
			t.Fatalf("truncated frame at byte %d: got %v, %v", end, got, err)
		}
	}
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"version negotiation", []byte("AMQP\x00\x00\x09\x01")},
		{"invalid field table", startFrame([]byte("\x01xt"), []byte("PLAIN"), []byte("en_US"))},
		{"repeated mechanism", startFrame(nil, []byte("PLAIN PLAIN"), []byte("en_US"))},
		{"invalid mechanism", startFrame(nil, []byte("PLAIN\x00"), []byte("en_US"))},
		{"missing locale", startFrame(nil, []byte("PLAIN"), nil)},
		{"wrong method", altered(wire, 10, 11)},
		{"wrong channel", altered(wire, 2, 1)},
		{"wrong terminator", altered(wire, len(wire)-1, 0)},
		{"oversized frame", altered(wire, 4, 0xff)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := readStart(iotestReader(tc.frame)); got != nil || err == nil {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

func iotestReader(data []byte) io.Reader {
	return iotest.OneByteReader(bytes.NewReader(data))
}

func altered(data []byte, index int, value byte) []byte {
	copy := bytes.Clone(data)
	copy[index] = value
	return copy
}

func TestReadStartRabbitMQIdentity(t *testing.T) {
	props := []byte("\x07productS\x00\x00\x00\x08RabbitMQ\x07versionS\x00\x00\x00\x054.2.3\x04hostS\x00\x00\x00\x06secret")
	for _, tc := range []struct {
		name    string
		props   []byte
		release string
	}{
		{"exact identity", props, "4.2.3"},
		{"different case", bytes.ReplaceAll(props, []byte("RabbitMQ"), []byte("RabbitMq")), ""},
		{"leading zero", bytes.ReplaceAll(props, []byte("4.2.3"), []byte("04.23")), ""},
		{"suffix", bytes.ReplaceAll(props, []byte("4.2.3"), []byte("4.2-b")), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readStart(bytes.NewReader(startFrame(tc.props, []byte("PLAIN"), []byte("en_US"))))
			wantFields := 3
			if tc.release != "" {
				wantFields += 2
			}
			if err != nil || len(got) != wantFields || (tc.release != "" &&
				(got["product"] != "RabbitMQ" || got["release"] != tc.release)) {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}
