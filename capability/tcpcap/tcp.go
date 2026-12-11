// Package tcpcap provides bounded, one-connection TCP exchanges.
package tcpcap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/SiriusScan/scribe"
)

const (
	maxExchangeBytes = 64 << 10
	maxBinaryBytes   = 448 << 10
)

// Function connects to the supplied endpoint, optionally sends one string, and
// receives one chunk (at most 64 KiB). An optional second integer argument
// requests exactly that many bytes (1..65536); premature EOF is an error.
// A -1 byte count reads to EOF within 64 KiB; overflow is an error.
// A zero byte count sends only, returning empty data and eof=false.
// A string second argument reads through a 1..256-byte delimiter, inclusive,
// within 64 KiB; missing delimiters are errors.
// One array argument runs 1..16 argument arrays on the same connection and
// returns ordered replies. A failed step discards all replies.
// No arguments performs a banner grab.
// The exchange has a five-second ceiling, tightened by the context deadline.
// Returned data is text (empty on EOF); eof is a boolean. TLS version is a
// numeric protocol identifier, certificate dates are RFC3339 strings.
// A trailing {encoding = "hex"} option enables binary payloads, delimiters,
// and data_hex replies. Each direction has a 448 KiB aggregate ceiling.
// Target.TLS enables a verified TLS handshake and certificate metadata.
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("explicit TCP endpoint required")
	}
	steps, session, binary, err := parsePlan(args)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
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
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	result := map[string]any{}
	var stream net.Conn = conn
	if target.TLS {
		secure := tls.Client(conn, &tls.Config{ServerName: target.Host, MinVersion: tls.VersionTLS12})
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		state := secure.ConnectionState()
		cert := state.PeerCertificates[0]
		result["tls"] = map[string]any{"version": int(state.Version), "cipher_suite": tls.CipherSuiteName(state.CipherSuite), "subject": cert.Subject.String(), "issuer": cert.Issuer.String(), "not_before": cert.NotBefore.Format(time.RFC3339), "not_after": cert.NotAfter.Format(time.RFC3339)}
		stream = secure
	}
	buffered := struct {
		io.Reader
		io.Writer
	}{bufio.NewReaderSize(stream, 4096), stream}
	replies := make([]any, 0, len(steps))
	remaining := maxBinaryBytes
	for _, step := range steps {
		ceiling := maxExchangeBytes
		if binary {
			ceiling = min(ceiling, remaining)
		}
		data, eof, err := step.run(buffered, ceiling, binary)
		if err != nil {
			return nil, err
		}
		if binary {
			remaining -= len(data)
		}
		replies = append(replies, formatReply(data, eof, binary))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if session {
		result["replies"] = replies
		return result, nil
	}
	for k, v := range replies[0].(map[string]any) {
		result[k] = v
	}
	return result, nil
}

// parsePlan validates all steps before dialing.
func parsePlan(args []any) ([]exchangeStep, bool, bool, error) {
	var binary bool
	if len(args) >= 2 {
		if opts, ok := args[len(args)-1].(map[string]any); ok {
			_, session := args[0].([]any)
			if len(args) == 3 && !session || len(args) == 2 && session {
				encoding, ok := opts["encoding"].(string)
				if len(opts) != 1 || !ok || encoding != "hex" {
					return nil, false, false, fmt.Errorf("options must contain only encoding = \"hex\"")
				}
				binary = true
				args = args[:len(args)-1]
			}
		}
	}
	raw := [][]any{args}
	var session bool
	if len(args) == 1 {
		if sequence, ok := args[0].([]any); ok {
			session = true
			if len(sequence) == 0 || len(sequence) > 16 {
				return nil, false, false, fmt.Errorf("session requires 1..16 exchanges")
			}
			raw = make([][]any, 0, len(sequence))
			for _, item := range sequence {
				pair, ok := item.([]any)
				if !ok {
					return nil, false, false, fmt.Errorf("session exchanges must be arrays")
				}
				raw = append(raw, pair)
			}
		}
	}
	steps := make([]exchangeStep, 0, len(raw))
	outbound, exact := maxBinaryBytes, maxBinaryBytes
	for _, args := range raw {
		step, err := parseStep(args, binary, outbound)
		if err != nil {
			return nil, false, false, err
		}
		if binary {
			outbound -= len(step.payload) + len(step.delimiter)
			exact -= max(0, step.readBytes)
			if exact < 0 {
				return nil, false, false, fmt.Errorf("declared replies exceed 448 KiB")
			}
		}
		steps = append(steps, step)
	}
	return steps, session, binary, nil
}

type exchangeStep struct {
	payload   string
	readBytes int
	writeOnly bool
	delimiter string
}

func parseStep(args []any, binary bool, outbound int) (exchangeStep, error) {
	var step exchangeStep
	if len(args) > 2 {
		return step, fmt.Errorf("tcp.exchange accepts a payload and optional byte count")
	}
	if binary && len(args) == 0 {
		return step, fmt.Errorf("binary exchange requires a hex payload")
	}
	if len(args) >= 1 {
		var ok bool
		step.payload, ok = args[0].(string)
		if !ok {
			return step, fmt.Errorf("payload must be a string")
		}
		if binary {
			var err error
			step.payload, err = decodeHex(step.payload, maxExchangeBytes, outbound)
			if err != nil {
				return step, fmt.Errorf("payload: %w", err)
			}
		}
	}
	if len(args) == 2 && !(binary && args[1] == nil) {
		switch v := args[1].(type) {
		case int64:
			if v < -1 || v > maxExchangeBytes {
				return step, fmt.Errorf("read byte count must be an integer from -1 to 65536")
			}
			step.readBytes = int(v)
			step.writeOnly = v == 0
		case string:
			step.delimiter = v
			if binary {
				var err error
				step.delimiter, err = decodeHex(v, 256, outbound-len(step.payload))
				if err != nil {
					return step, fmt.Errorf("read delimiter: %w", err)
				}
			}
			if len(step.delimiter) == 0 || len(step.delimiter) > 256 {
				return step, fmt.Errorf("read delimiter must contain 1 to 256 bytes")
			}
		default:
			return step, fmt.Errorf("read selector must be an integer byte count or string delimiter")
		}
	}
	if len(step.payload) > maxExchangeBytes {
		return step, fmt.Errorf("payload exceeds 64 KiB")
	}
	return step, nil
}

func decodeHex(value string, limit, remaining int) (string, error) {
	if len(value) > 2*limit {
		return "", fmt.Errorf("hex value exceeds %d decoded bytes", limit)
	}
	if len(value) > 2*remaining {
		return "", fmt.Errorf("outbound bytes exceed 448 KiB")
	}
	data, err := hex.DecodeString(value)
	return string(data), err
}

func exchange(stream io.ReadWriter, args []any) (any, error) {
	step, err := parseStep(args, false, 0)
	if err != nil || stream == nil {
		return nil, err
	}
	data, eof, err := step.run(stream, maxExchangeBytes, false)
	if err != nil {
		return nil, err
	}
	return formatReply(data, eof, false), nil
}

func formatReply(data []byte, eof, binary bool) map[string]any {
	if binary {
		return map[string]any{"data_hex": hex.EncodeToString(data), "eof": eof}
	}
	return map[string]any{"data": string(data), "eof": eof}
}

func (step exchangeStep) run(stream io.ReadWriter, ceiling int, binary bool) ([]byte, bool, error) {
	if step.readBytes > ceiling {
		return nil, false, fmt.Errorf("exact reply exceeds remaining binary reply budget")
	}
	for payload := step.payload; len(payload) > 0; {
		n, err := io.WriteString(stream, payload)
		if err != nil {
			return nil, false, err
		}
		if n == 0 {
			return nil, false, io.ErrShortWrite
		}
		payload = payload[n:]
	}
	if step.writeOnly {
		return nil, false, nil
	}
	if step.readBytes == -1 {
		data, err := io.ReadAll(io.LimitReader(stream, int64(ceiling)+1))
		if err != nil {
			return nil, false, err
		}
		if len(data) > ceiling {
			return nil, false, replyOverflow(ceiling)
		}
		return data, true, nil
	}
	bufferSize := ceiling
	switch {
	case step.readBytes > 0:
		bufferSize = step.readBytes
	case binary && step.delimiter == "":
		// Detect overflow within the default single read.
		bufferSize++
	}
	buffer := make([]byte, bufferSize)
	var n int
	var err error
	if step.delimiter != "" {
		// Read only through the delimiter, without consuming subsequent frames.
		for n < len(buffer) {
			var count int
			count, err = io.ReadFull(stream, buffer[n:n+1])
			n += count
			if err != nil {
				break
			}
			if bytes.HasSuffix(buffer[:n], []byte(step.delimiter)) {
				break
			}
		}
		if err == nil && !bytes.HasSuffix(buffer[:n], []byte(step.delimiter)) {
			if ceiling == maxExchangeBytes {
				err = fmt.Errorf("reply delimiter absent within 64 KiB")
			} else {
				err = fmt.Errorf("reply delimiter absent within %d bytes", ceiling)
			}
		}
	} else if step.readBytes > 0 {
		n, err = io.ReadFull(stream, buffer)
	} else {
		n, err = stream.Read(buffer)
	}
	if err != nil && (step.readBytes > 0 || step.delimiter != "" || err != io.EOF) {
		return nil, false, err
	}
	if n > ceiling {
		return nil, false, replyOverflow(ceiling)
	}
	return buffer[:n], err == io.EOF, nil
}

func replyOverflow(ceiling int) error {
	if ceiling == maxExchangeBytes {
		return fmt.Errorf("reply exceeds 64 KiB")
	}
	return fmt.Errorf("reply exceeds %d bytes", ceiling)
}
