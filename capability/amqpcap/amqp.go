// Package amqpcap observes the AMQP 0-9-1 server greeting.
package amqpcap

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/SiriusScan/scribe"
)

const protocolHeader = "AMQP\x00\x00\x09\x01"

var canonicalRelease = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

// Function implements amqp.negotiate. It accepts no arguments and sends only
// the AMQP protocol header to the selected broker. The connection closes after
// reading Connection.Start, without sending Connection.Start-Ok. A complete
// greeting may also supply the pair product="RabbitMQ" and release="x.y.z".
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	service := strings.ToLower(target.Service)
	if ctx == nil || len(args) != 0 || target.Protocol != "tcp" || target.Port == 0 ||
		(service != "amqp" && service != "amqps" && service != "ssl/amqp") {
		return nil, errors.New("AMQP negotiation requires an explicit TCP broker endpoint and no arguments")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	var stream net.Conn = conn
	encrypted := target.TLS || service != "amqp"
	if encrypted {
		secure := tls.Client(conn, &tls.Config{ServerName: target.Host, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		stream = secure
	}
	if _, err := io.WriteString(stream, protocolHeader); err != nil {
		return nil, err
	}
	observation, err := readStart(stream)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	observation["transport_encrypted"] = encrypted
	observation["observed_on"] = time.Now().UTC().Format(time.DateOnly)
	return observation, nil
}

func readStart(r io.Reader) (map[string]any, error) {
	invalid := errors.New("invalid AMQP Connection.Start")
	var header [7]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[3:])
	// Initial frames fit the protocol's 4096-byte minimum frame size.
	if header[0] != 1 || binary.BigEndian.Uint16(header[1:]) != 0 || size < 18 || size > 4096-8 {
		return nil, invalid
	}
	frame := make([]byte, int(size)+1)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, err
	}
	if frame[size] != 0xce || string(frame[:6]) != "\x00\x0a\x00\x0a\x00\x09" {
		return nil, invalid
	}
	payload := fields{data: frame[6:size]}
	properties := make(map[string]string, 2)
	if !table(payload.long(), 0, properties) {
		return nil, invalid
	}
	mechanisms := tokens(payload.long(), true)
	locales := tokens(payload.long(), false)
	if mechanisms == nil || locales == nil || !payload.complete() {
		return nil, invalid
	}
	observation := map[string]any{
		"protocol_version": "0-9-1", "offered_mechanisms": mechanisms, "observation_complete": true,
	}
	release := properties["version"]
	if properties["product"] == "RabbitMQ" && len(release) <= 20 && canonicalRelease.MatchString(release) {
		observation["product"] = "RabbitMQ"
		observation["release"] = release
	}
	return observation, nil
}

func tokens(data []byte, mechanism bool) []any {
	if len(data) == 0 {
		return nil
	}
	list := strings.Split(string(data), " ")
	if len(list) > 32 {
		return nil
	}
	seen := make(map[string]bool, len(list))
	out := make([]any, 0, len(list))
	for _, token := range list {
		if len(token) == 0 || len(token) > 20 || seen[token] {
			return nil
		}
		for _, c := range token {
			if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' ||
				!mechanism && c >= 'a' && c <= 'z' {
				continue
			}
			return nil
		}
		seen[token] = true
		out = append(out, token)
	}
	return out
}

// fields reads the bounded wire data and retains a sticky failure on truncation.
type fields struct {
	data []byte
	bad  bool
}

func (f *fields) take(size uint32) []byte {
	if f.bad || size > uint32(len(f.data)) {
		f.bad = true
		return nil
	}
	part := f.data[:size]
	f.data = f.data[size:]
	return part
}

func (f *fields) octet() byte {
	if b := f.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (f *fields) long() []byte {
	if length := f.take(4); length != nil {
		return f.take(binary.BigEndian.Uint32(length))
	}
	return nil
}

func (f *fields) complete() bool {
	return !f.bad && len(f.data) == 0
}

func table(data []byte, depth int, properties map[string]string) bool {
	if data == nil || depth > 8 {
		return false
	}
	f := fields{data: data}
	seen := map[string]bool{}
	for len(f.data) != 0 {
		name := string(f.take(uint32(f.octet())))
		if name == "" || seen[name] || len(f.data) == 0 {
			return false
		}
		seen[name] = true
		if properties != nil && (name == "product" || name == "version") && f.data[0] == 'S' {
			f.octet()
			if value := f.long(); len(value) <= 20 {
				properties[name] = string(value)
			}
		} else if !f.value(depth) {
			return false
		}
	}
	return f.complete()
}

func (f *fields) value(depth int) bool {
	switch f.octet() {
	case 't':
		return f.octet() <= 1 && !f.bad
	case 'b', 'B':
		f.take(1)
	case 's', 'U', 'u':
		f.take(2)
	case 'I', 'i', 'f':
		f.take(4)
	case 'D':
		f.take(5)
	case 'l', 'L', 'd', 'T':
		f.take(8)
	case 'S', 'x':
		f.long()
	case 'F':
		return table(f.long(), depth+1, nil)
	case 'A':
		data := f.long()
		if data == nil || depth >= 8 {
			return false
		}
		items := fields{data: data}
		for len(items.data) != 0 {
			if !items.value(depth + 1) {
				return false
			}
		}
		return items.complete()
	case 'V':
	default:
		return false
	}
	return !f.bad
}
