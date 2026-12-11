// Package udpcap provides bounded endpoint-local UDP request/reply exchanges.
package udpcap

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	maxDatagramBytes = 65507
	maxBinaryBytes   = 448 << 10
)

// Function sends one string datagram and receives one reply from the supplied
// UDP endpoint. An optional second integer argument limits replies to 1..65507
// bytes, including every reply in a session. Oversized replies fail atomically.
// Both datagrams are bounded to 65507 bytes. The five-second
// deadline is tightened by the caller context. Protocol correlation belongs
// to the script; a reply alone establishes no verdict.
// A trailing {encoding = "hex"} option enables binary payloads and data_hex
// replies. Each direction has a 448 KiB aggregate ceiling.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "udp" || target.Port == 0 || target.TLS {
		return nil, fmt.Errorf("explicit UDP endpoint without TLS required")
	}
	binary := false
	if len(args) == 3 {
		if opts, ok := args[2].(map[string]any); ok {
			encoding, ok := opts["encoding"].(string)
			if len(opts) != 1 || !ok || encoding != "hex" {
				return nil, fmt.Errorf("options must contain only encoding = \"hex\"")
			}
			binary = true
			args = args[:2]
		}
	}
	replyLimit := maxDatagramBytes
	explicitLimit := false
	if len(args) == 2 {
		switch n := args[1].(type) {
		case int64:
			if n < 1 || n > maxDatagramBytes {
				return nil, fmt.Errorf("reply limit must be 1..65507 bytes")
			}
			replyLimit = int(n)
			explicitLimit = true
		case nil:
			if !binary {
				return nil, fmt.Errorf("reply limit must be an integer")
			}
		default:
			return nil, fmt.Errorf("reply limit must be an integer")
		}
		args = args[:1]
	}
	payloads, session, err := parsePayloads(args, binary)
	if err != nil {
		return nil, err
	}
	if binary && explicitLimit && len(payloads)*replyLimit > maxBinaryBytes {
		return nil, fmt.Errorf("declared replies exceed 448 KiB")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	socket, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	conn := socket.(*net.UDPConn)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	buffer := make([]byte, replyLimit+1)
	results := make([]any, 0, len(payloads))
	remaining := maxBinaryBytes
	for _, payload := range payloads {
		ceiling := replyLimit
		if binary {
			ceiling = min(ceiling, remaining)
		}
		// Message writes also send empty datagrams on Windows with Go 1.24.
		if n, _, err := conn.WriteMsgUDP([]byte(payload), nil, nil); err != nil {
			return nil, err
		} else if n != len(payload) {
			return nil, fmt.Errorf("short datagram write")
		}
		n, err := conn.Read(buffer[:ceiling+1])
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if n > ceiling {
			return nil, fmt.Errorf("reply exceeds %d bytes", ceiling)
		}
		if binary {
			remaining -= n
			results = append(results, map[string]any{"data_hex": hex.EncodeToString(buffer[:n])})
		} else {
			results = append(results, map[string]any{"data": string(buffer[:n])})
		}
	}
	if session {
		return results, nil
	}
	return results[0], nil
}

// parsePayloads validates the entire session before any network activity.
func parsePayloads(args []any, binary bool) ([]string, bool, error) {
	if len(args) != 1 {
		return nil, false, fmt.Errorf("udp.exchange requires one payload or payload array")
	}
	values, session := args[0].([]any)
	if !session {
		values = args
	}
	if len(values) < 1 || len(values) > 16 {
		return nil, false, fmt.Errorf("UDP session requires 1..16 payloads")
	}
	payloads := make([]string, len(values))
	remaining := maxBinaryBytes
	for i, value := range values {
		payload, ok := value.(string)
		limit := maxDatagramBytes
		if binary {
			limit *= 2
		}
		if !ok || len(payload) > limit {
			if binary {
				return nil, false, fmt.Errorf("payload must be a hex string of at most 65507 decoded bytes")
			}
			return nil, false, fmt.Errorf("payload must be a string of at most 65507 bytes")
		}
		if binary {
			if len(payload) > 2*remaining {
				return nil, false, fmt.Errorf("outbound bytes exceed 448 KiB")
			}
			data, err := hex.DecodeString(payload)
			if err != nil {
				return nil, false, fmt.Errorf("payload: %w", err)
			}
			remaining -= len(data)
			payload = string(data)
		}
		payloads[i] = payload
	}
	return payloads, session, nil
}
