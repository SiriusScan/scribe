// Package sshcap provides bounded, zero-auth SSH transport handshake observation.
package sshcap

import (
	"bytes"
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/scribe"
	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHTimeout    = 5 * time.Second
	maxCaptureReadBytes  = 64 << 10
	maxCaptureWriteBytes = 16 << 10
	maxBannerLineBytes   = 255
	maxPreBannerLines    = 20
	maxPreBannerBytes    = 4096
	maxPacketBytes       = 35000
	maxPreKexPackets     = 8
	maxAlgoListItems     = 128
	maxAlgoNameBytes     = 128
	maxErrorBytes        = 160

	msgDisconnect = 1
	msgIgnore     = 2
	msgDebug      = 4
	msgKexInit    = 20

	kexStrictClient = "kex-strict-c-v00@openssh.com"
	kexStrictServer = "kex-strict-s-v00@openssh.com"
	extInfoClient   = "ext-info-c"
	extInfoServer   = "ext-info-s"

	clientVersionBanner = "SSH-2.0-SiriusScribe"
)

var (
	errStopAfterHostKey = errors.New("sshcap: stop after host key verification")

	// Ordinary SSHv2 transport preferences: modern algorithms first (ChaCha20
	// first like OpenSSH default client), with legacy algorithms only as lowest
	// priority fallback when a server offers nothing stronger.
	clientKexAlgos = []string{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group14-sha1",
		"diffie-hellman-group1-sha1",
	}

	clientCiphers = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
		"aes128-cbc",
		"3des-cbc",
	}

	clientMACs = []string{
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512",
		"hmac-sha1",
		"hmac-sha1-96",
	}

	clientHostKeyAlgos = []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSA,
		ssh.KeyAlgoDSA,
		ssh.CertAlgoED25519v01,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA256v01,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoRSAv01,
		ssh.CertAlgoDSAv01,
	}

	aeadCiphers = map[string]bool{
		"aes128-gcm@openssh.com":        true,
		"aes256-gcm@openssh.com":        true,
		"chacha20-poly1305@openssh.com": true,
	}

	kexPseudoAlgos = map[string]bool{
		kexStrictClient: true,
		kexStrictServer: true,
		extInfoClient:   true,
		extInfoServer:   true,
	}
)

// Function performs one bounded, zero-authentication SSHv2 transport handshake
// against the task's TCP endpoint and returns structured facts about the
// server's protocol identification, advertised SSH_MSG_KEXINIT offer, strict
// KEX negotiation state, negotiated transport algorithms, and verified
// exchanged host public key.
//
// It accepts no arguments, never sends user authentication messages, and stops
// immediately upon host key verification (before SSH_MSG_NEWKEYS).
func Function(ctx context.Context, target scribe.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("ssh.handshake requires an explicit TCP endpoint")
	}
	if target.TLS {
		return nil, fmt.Errorf("ssh.handshake requires a plaintext TCP endpoint")
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("ssh.handshake accepts no arguments")
	}

	ctx, cancel := context.WithTimeout(ctx, defaultSSHTimeout)
	defer cancel()

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(target.Port)))

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	tap := &tapConn{Conn: conn}
	var (
		keyMu       sync.Mutex
		capturedKey ssh.PublicKey
	)

	cfg := &ssh.ClientConfig{
		ClientVersion: clientVersionBanner,
		Config: ssh.Config{
			KeyExchanges: append([]string(nil), clientKexAlgos...),
			Ciphers:      append([]string(nil), clientCiphers...),
			MACs:         append([]string(nil), clientMACs...),
		},
		HostKeyAlgorithms: append([]string(nil), clientHostKeyAlgos...),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			keyMu.Lock()
			capturedKey = key
			keyMu.Unlock()
			return errStopAfterHostKey
		},
	}

	sshConn, _, _, hsErr := ssh.NewClientConn(tap, addr, cfg)
	if sshConn != nil {
		_ = sshConn.Close()
	}
	_ = conn.Close()

	readData, writeData, totalRead := tap.snapshot()
	keyMu.Lock()
	hostKey := capturedKey
	keyMu.Unlock()

	kexCompleted := errors.Is(hsErr, errStopAfterHostKey) && hostKey != nil
	return buildObservation(readData, writeData, totalRead, hostKey, kexCompleted, hsErr, ctx.Err()), nil
}

type tapConn struct {
	net.Conn
	mu        sync.Mutex
	readBuf   []byte
	writeBuf  []byte
	totalRead int64
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.totalRead += int64(n)
		if len(t.readBuf) < maxCaptureReadBytes {
			remain := maxCaptureReadBytes - len(t.readBuf)
			if n < remain {
				remain = n
			}
			t.readBuf = append(t.readBuf, p[:remain]...)
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *tapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.mu.Lock()
		if len(t.writeBuf) < maxCaptureWriteBytes {
			remain := maxCaptureWriteBytes - len(t.writeBuf)
			if n < remain {
				remain = n
			}
			t.writeBuf = append(t.writeBuf, p[:remain]...)
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *tapConn) snapshot() (readData, writeData []byte, totalRead int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	readData = append([]byte(nil), t.readBuf...)
	writeData = append([]byte(nil), t.writeBuf...)
	return readData, writeData, t.totalRead
}

type kexInitOffer struct {
	KexAlgos           []string
	ServerHostKeyAlgos []string
	CiphersC2S         []string
	CiphersS2C         []string
	MACsC2S            []string
	MACsS2C            []string
	CompressionC2S     []string
	CompressionS2C     []string
	LanguagesC2S       []string
	LanguagesS2C       []string
	FirstKexFollows    bool
}

type negotiatedAlgos struct {
	Kex            string
	HostKey        string
	CipherC2S      string
	CipherS2C      string
	MACC2S         string
	MACS2C         string
	CompressionC2S string
	CompressionS2C string
}

func buildObservation(readData, writeData []byte, totalRead int64, hostKey ssh.PublicKey, kexCompleted bool, hsErr, ctxErr error) map[string]any {
	result := map[string]any{
		"banner_observed":      false,
		"dual_version_hint":    false,
		"kexinit_complete":     false,
		"first_packet_kexinit": false,
		"kex_completed":        false,
		"bytes_received":       totalRead,
	}

	protoVersion, afterBanner, bannerOK := parseServerVersion(readData)
	if !bannerOK {
		code := "not_ssh"
		msg := "peer did not send a valid SSH identification string"
		if errors.Is(ctxErr, context.DeadlineExceeded) || isTimeoutError(hsErr) {
			code = "timeout"
			msg = "timed out waiting for SSH identification string"
		} else if totalRead == 0 {
			code = "eof"
			msg = "peer closed connection before sending SSH identification"
		}
		result["error_code"] = code
		result["error"] = sanitizeError(msg)
		return result
	}

	result["banner_observed"] = true
	result["protocol_version"] = protoVersion
	result["dual_version_hint"] = protoVersion == "1.99"

	if protoVersion != "2.0" && protoVersion != "1.99" {
		result["error_code"] = "unsupported_protocol_version"
		result["error"] = sanitizeError(fmt.Sprintf("server advertised SSH protocol version %s; only SSHv2 transport handshake is performed", protoVersion))
		return result
	}

	serverOffer, firstPacketKexInit, kexParseErr := parseKexInitFromStream(afterBanner)
	if kexParseErr != nil {
		code := "malformed_kexinit"
		if errors.Is(kexParseErr, errIncompleteStream) {
			if errors.Is(ctxErr, context.DeadlineExceeded) || isTimeoutError(hsErr) {
				code = "timeout"
			} else {
				code = "incomplete_kexinit"
			}
		}
		result["error_code"] = code
		result["error"] = sanitizeError(kexParseErr.Error())
		return result
	}

	result["kexinit_complete"] = true
	result["first_packet_kexinit"] = firstPacketKexInit
	result["server_offer"] = map[string]any{
		"kex_algorithms":             toAnySlice(serverOffer.KexAlgos),
		"server_host_key_algorithms": toAnySlice(serverOffer.ServerHostKeyAlgos),
		"encryption_c2s":             toAnySlice(serverOffer.CiphersC2S),
		"encryption_s2c":             toAnySlice(serverOffer.CiphersS2C),
		"mac_c2s":                    toAnySlice(serverOffer.MACsC2S),
		"mac_s2c":                    toAnySlice(serverOffer.MACsS2C),
		"compression_c2s":            toAnySlice(serverOffer.CompressionC2S),
		"compression_s2c":            toAnySlice(serverOffer.CompressionS2C),
	}

	// Parse the client's actual transmitted SSH_MSG_KEXINIT so strict KEX and
	// negotiated-algorithm computation reflect what actually crossed the wire.
	var clientOffer *kexInitOffer
	if _, afterClientBanner, ok := parseServerVersion(writeData); ok {
		if parsed, _, err := parseKexInitFromStream(afterClientBanner); err == nil {
			clientOffer = parsed
		}
	}

	clientStrict := clientOffer != nil && containsString(clientOffer.KexAlgos, kexStrictClient)
	serverStrict := containsString(serverOffer.KexAlgos, kexStrictServer)
	strictNegotiated := clientStrict && serverStrict && firstPacketKexInit
	result["strict_kex"] = map[string]any{
		"client_offered": clientStrict,
		"server_offered": serverStrict,
		"negotiated":     strictNegotiated,
	}

	var negotiated *negotiatedAlgos
	if clientOffer != nil {
		if agreed, ok := computeNegotiated(clientOffer, serverOffer); ok {
			negotiated = agreed
			negMap := map[string]any{
				"kex_algorithm":      agreed.Kex,
				"host_key_algorithm": agreed.HostKey,
				"cipher_c2s":         agreed.CipherC2S,
				"cipher_s2c":         agreed.CipherS2C,
				"compression_c2s":    agreed.CompressionC2S,
				"compression_s2c":    agreed.CompressionS2C,
			}
			if agreed.MACC2S != "" {
				negMap["mac_c2s"] = agreed.MACC2S
			}
			if agreed.MACS2C != "" {
				negMap["mac_s2c"] = agreed.MACS2C
			}
			result["negotiated"] = negMap
		}
	}

	if kexCompleted && hostKey != nil {
		result["kex_completed"] = true
		sigAlgo := ""
		if negotiated != nil {
			sigAlgo = negotiated.HostKey
		}
		result["host_key"] = extractHostKeyFacts(hostKey, sigAlgo)
		return result
	}

	if hsErr != nil && !errors.Is(hsErr, errStopAfterHostKey) {
		code := "kex_failed"
		if errors.Is(ctxErr, context.DeadlineExceeded) || isTimeoutError(hsErr) {
			code = "timeout"
		}
		result["error_code"] = code
		result["error"] = sanitizeError(hsErr.Error())
	}
	return result
}

func extractHostKeyFacts(key ssh.PublicKey, sigAlgo string) map[string]any {
	underlying := key
	isCert := false
	certType := ""
	if cert, ok := key.(*ssh.Certificate); ok && cert.Key != nil {
		isCert = true
		certType = cert.Type()
		underlying = cert.Key
	}

	facts := map[string]any{
		"exchanged":          true,
		"key_type":           underlying.Type(),
		"is_certificate":     isCert,
		"fingerprint_sha256": ssh.FingerprintSHA256(key),
	}
	if sigAlgo != "" {
		facts["signature_algorithm"] = sigAlgo
	}
	if certType != "" {
		facts["certificate_type"] = certType
	}
	if bits, ok := publicKeyBits(underlying); ok {
		facts["key_bits"] = bits
	}
	return facts
}

func publicKeyBits(key ssh.PublicKey) (int64, bool) {
	cpk, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return 0, false
	}
	switch pub := cpk.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		if pub == nil || pub.N == nil {
			return 0, false
		}
		return int64(pub.N.BitLen()), true
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve == nil {
			return 0, false
		}
		return int64(pub.Curve.Params().BitSize), true
	case ed25519.PublicKey:
		if len(pub) != ed25519.PublicKeySize {
			return 0, false
		}
		return 256, true
	case *ed25519.PublicKey:
		if pub == nil || len(*pub) != ed25519.PublicKeySize {
			return 0, false
		}
		return 256, true
	case *dsa.PublicKey:
		if pub == nil || pub.P == nil {
			return 0, false
		}
		return int64(pub.P.BitLen()), true
	default:
		return 0, false
	}
}

// parseServerVersion extracts the RFC 4253 section 4.2 protocol version from an
// SSH identification stream, skipping bounded pre-banner lines not starting with
// "SSH-". It returns the protocol version, remaining bytes after the version
// line, and true on success.
func parseServerVersion(data []byte) (string, []byte, bool) {
	offset := 0
	lines := 0
	for offset < len(data) && lines < maxPreBannerLines && offset < maxPreBannerBytes {
		nl := bytes.IndexByte(data[offset:], '\n')
		if nl < 0 {
			return "", nil, false
		}
		lineEnd := offset + nl
		line := data[offset:lineEnd]
		nextOffset := lineEnd + 1
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		lines++
		if !bytes.HasPrefix(line, []byte("SSH-")) {
			offset = nextOffset
			continue
		}
		if len(line)+2 > maxBannerLineBytes {
			return "", nil, false
		}
		if !isPrintableBannerLine(line) {
			return "", nil, false
		}
		rest := line[4:]
		dash := bytes.IndexByte(rest, '-')
		if dash <= 0 || dash == len(rest)-1 {
			return "", nil, false
		}
		proto := string(rest[:dash])
		if !isValidProtocolVersion(proto) {
			return "", nil, false
		}
		return proto, data[nextOffset:], true
	}
	return "", nil, false
}

func isPrintableBannerLine(line []byte) bool {
	for _, b := range line {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func isValidProtocolVersion(proto string) bool {
	if len(proto) == 0 || len(proto) > 16 {
		return false
	}
	hasDot := false
	for i := 0; i < len(proto); i++ {
		c := proto[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if c == '.' && i > 0 && i < len(proto)-1 && !hasDot {
			hasDot = true
			continue
		}
		return false
	}
	return hasDot
}

var errIncompleteStream = errors.New("incomplete SSH_MSG_KEXINIT packet")

// parseKexInitFromStream parses unencrypted RFC 4253 section 6 binary packets
// until SSH_MSG_KEXINIT (20) is found, allowing bounded SSH_MSG_IGNORE or
// SSH_MSG_DEBUG packets before it while recording whether KEXINIT was the first
// binary packet (required for strict KEX).
func parseKexInitFromStream(data []byte) (*kexInitOffer, bool, error) {
	offset := 0
	for pktIndex := 0; pktIndex <= maxPreKexPackets; pktIndex++ {
		if len(data)-offset < 5 {
			return nil, false, errIncompleteStream
		}
		packetLen := binary.BigEndian.Uint32(data[offset : offset+4])
		if packetLen < 2 || packetLen > maxPacketBytes {
			return nil, false, fmt.Errorf("invalid SSH packet length %d", packetLen)
		}
		totalLen := 4 + int(packetLen)
		if totalLen%8 != 0 {
			return nil, false, fmt.Errorf("unaligned SSH binary packet length %d", totalLen)
		}
		if len(data)-offset < totalLen {
			return nil, false, errIncompleteStream
		}
		padLen := int(data[offset+4])
		if padLen < 4 {
			return nil, false, fmt.Errorf("invalid SSH padding length %d", padLen)
		}
		payloadLen := int(packetLen) - 1 - padLen
		if payloadLen <= 0 {
			return nil, false, fmt.Errorf("invalid SSH payload length %d", payloadLen)
		}
		payload := data[offset+5 : offset+5+payloadLen]
		offset += totalLen

		switch payload[0] {
		case msgKexInit:
			offer, err := parseKexInitPayload(payload)
			if err != nil {
				return nil, false, err
			}
			return offer, pktIndex == 0, nil
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			return nil, false, errors.New("peer sent SSH_MSG_DISCONNECT before SSH_MSG_KEXINIT")
		default:
			return nil, false, fmt.Errorf("unexpected SSH packet type %d before SSH_MSG_KEXINIT", payload[0])
		}
	}
	return nil, false, errors.New("too many SSH packets before SSH_MSG_KEXINIT")
}

func parseKexInitPayload(payload []byte) (*kexInitOffer, error) {
	// 1 byte msg type + 16 bytes cookie + minimum 10*4 bytes empty name-lists + 1 byte bool + 4 bytes reserved
	if len(payload) < 1+16+40+1+4 || payload[0] != msgKexInit {
		return nil, errors.New("malformed SSH_MSG_KEXINIT payload")
	}
	pos := 1 + 16
	lists := make([][]string, 10)
	for i := 0; i < 10; i++ {
		if pos+4 > len(payload) {
			return nil, errors.New("truncated SSH_MSG_KEXINIT name-list length")
		}
		n := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if n < 0 || pos+n > len(payload) {
			return nil, errors.New("truncated SSH_MSG_KEXINIT name-list body")
		}
		items, err := parseNameList(payload[pos : pos+n])
		if err != nil {
			return nil, err
		}
		lists[i] = items
		pos += n
	}
	if pos+5 != len(payload) {
		return nil, errors.New("malformed SSH_MSG_KEXINIT trailing bytes")
	}
	if len(lists[0]) == 0 || len(lists[1]) == 0 || len(lists[2]) == 0 || len(lists[3]) == 0 {
		return nil, errors.New("SSH_MSG_KEXINIT missing required algorithm list")
	}
	firstFollows := payload[pos] != 0
	return &kexInitOffer{
		KexAlgos:           lists[0],
		ServerHostKeyAlgos: lists[1],
		CiphersC2S:         lists[2],
		CiphersS2C:         lists[3],
		MACsC2S:            lists[4],
		MACsS2C:            lists[5],
		CompressionC2S:     lists[6],
		CompressionS2C:     lists[7],
		LanguagesC2S:       lists[8],
		LanguagesS2C:       lists[9],
		FirstKexFollows:    firstFollows,
	}, nil
}

func parseNameList(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	parts := bytes.Split(raw, []byte(","))
	if len(parts) > maxAlgoListItems {
		return nil, fmt.Errorf("SSH_MSG_KEXINIT name-list exceeds %d entries", maxAlgoListItems)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 || len(p) > maxAlgoNameBytes {
			return nil, errors.New("invalid SSH_MSG_KEXINIT algorithm name length")
		}
		for _, b := range p {
			// RFC 4251 section 6: printable US-ASCII without control chars, spaces or commas.
			if b < 0x21 || b > 0x7e || b == ',' {
				return nil, errors.New("invalid character in SSH_MSG_KEXINIT algorithm name")
			}
		}
		out = append(out, string(p))
	}
	return out, nil
}

func computeNegotiated(client, server *kexInitOffer) (*negotiatedAlgos, bool) {
	if client == nil || server == nil {
		return nil, false
	}
	kex, ok := firstCommon(client.KexAlgos, server.KexAlgos, kexPseudoAlgos)
	if !ok {
		return nil, false
	}
	hostKey, ok := firstCommon(client.ServerHostKeyAlgos, server.ServerHostKeyAlgos, nil)
	if !ok {
		return nil, false
	}
	cipherC2S, ok := firstCommon(client.CiphersC2S, server.CiphersC2S, nil)
	if !ok {
		return nil, false
	}
	cipherS2C, ok := firstCommon(client.CiphersS2C, server.CiphersS2C, nil)
	if !ok {
		return nil, false
	}
	macC2S := ""
	if !aeadCiphers[cipherC2S] {
		macC2S, ok = firstCommon(client.MACsC2S, server.MACsC2S, nil)
		if !ok {
			return nil, false
		}
	}
	macS2C := ""
	if !aeadCiphers[cipherS2C] {
		macS2C, ok = firstCommon(client.MACsS2C, server.MACsS2C, nil)
		if !ok {
			return nil, false
		}
	}
	compC2S, ok := firstCommon(client.CompressionC2S, server.CompressionC2S, nil)
	if !ok {
		return nil, false
	}
	compS2C, ok := firstCommon(client.CompressionS2C, server.CompressionS2C, nil)
	if !ok {
		return nil, false
	}
	return &negotiatedAlgos{
		Kex:            kex,
		HostKey:        hostKey,
		CipherC2S:      cipherC2S,
		CipherS2C:      cipherS2C,
		MACC2S:         macC2S,
		MACS2C:         macS2C,
		CompressionC2S: compC2S,
		CompressionS2C: compS2C,
	}, true
}

func firstCommon(clientList, serverList []string, exclude map[string]bool) (string, bool) {
	serverSet := make(map[string]struct{}, len(serverList))
	for _, s := range serverList {
		if exclude != nil && exclude[s] {
			continue
		}
		serverSet[s] = struct{}{}
	}
	for _, c := range clientList {
		if exclude != nil && exclude[c] {
			continue
		}
		if _, ok := serverSet[c]; ok {
			return c, true
		}
	}
	return "", false
}

func containsString(items []string, needle string) bool {
	for _, item := range items {
		if item == needle {
			return true
		}
	}
	return false
}

func toAnySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sanitizeError(msg string) string {
	clean := strings.TrimSpace(strings.ToValidUTF8(msg, "\uFFFD"))
	if len(clean) <= maxErrorBytes {
		return clean
	}
	end := maxErrorBytes
	for end > 0 && !utf8.RuneStart(clean[end]) {
		end--
	}
	return clean[:end]
}
