package vpn

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tjfoc/gmsm/sm3"
	"github.com/tjfoc/gmsm/sm4"
)

const (
	spaUUID              = "bd8e6db1-8a7f-4d0a-877e-ff824030a281"
	spaTOTPTimeStep      = 28800
	spaTOTPDigits        = 6
	spaTLSExtensionType  = 0xff03
	spaSeedTypeDirect    = 2
	spaVersionSharedCode = 3
	spaVersionStandard   = 4
	spaKnockThrottle     = time.Second
	spaSecondKnockDelay  = 40 * time.Millisecond
	spaSuffix            = "TSPA"
)

var errInvalidSPACode = errors.New("安全码格式错误，请校验后重新输入")

// ValidateSPACode checks the basic syntax of an aTrust SPA security code
// (安全码) before it is stored or used.
func ValidateSPACode(raw string) error {
	seed := normalizeSPACode(raw)
	if seed == "" {
		return errors.New("请输入安全码")
	}
	parsed := parseSPASeed(seed)
	if _, err := spaGenerateTOTPAt(parsed.Seed, time.Now()); err != nil {
		return errInvalidSPACode
	}
	return nil
}

func normalizeSPACode(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "{") {
		var payload struct {
			SPASecret string `json:"spaSecret"`
			Model     int    `json:"model"`
			Data      string `json:"data"`
		}
		if json.Unmarshal([]byte(raw), &payload) == nil && strings.TrimSpace(payload.SPASecret) != "" {
			return strings.TrimSpace(payload.SPASecret)
		}
	}
	return raw
}

type spaSeedData struct {
	Seed     string
	SeedType uint8
	SeedID   string
}

func parseSPASeed(raw string) spaSeedData {
	parts := strings.SplitN(raw, " ", 3)
	if len(parts) == 3 {
		if seedType, err := strconv.Atoi(parts[1]); err == nil {
			return spaSeedData{Seed: parts[0], SeedType: uint8(seedType), SeedID: parts[2]}
		}
	}
	return spaSeedData{Seed: raw, SeedType: spaSeedTypeDirect}
}

func spaPreproc(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch c {
		case '0':
			b[i] = 'O'
		case '1':
			b[i] = 'L'
		case '8':
			b[i] = 'B'
		case '9':
			b[i] = 'X'
		}
	}
	return strings.ToUpper(string(b))
}

func spaGenerateTOTPAt(seed string, now time.Time) (string, error) {
	if len(seed) < 10 || len(seed) > 128 {
		return "", fmt.Errorf("key length:%d is invalid", len(seed))
	}
	step := now.Unix() / spaTOTPTimeStep
	var key []byte
	var err error
	if len(seed) == 16 {
		cleaned := spaPreproc(strings.TrimSpace(seed))
		key, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	} else {
		encoded := base32.StdEncoding.EncodeToString([]byte(seed))
		encoded = strings.TrimSpace(encoded)
		if rem := len(encoded) % 8; rem != 0 {
			encoded += strings.Repeat("=", 8-rem)
		}
		encoded = strings.ToUpper(encoded)
		key, err = base32.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", err
	}
	if len(key) == 0 {
		return "", errors.New("empty totp key")
	}
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(step))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (int(sum[offset]&0x7f)<<24 |
		int(sum[offset+1])<<16 |
		int(sum[offset+2])<<8 |
		int(sum[offset+3])) % 1000000
	return fmt.Sprintf("%0*d", spaTOTPDigits, code), nil
}

func spaTLSClientHelloExtensionData(raw string) ([]byte, error) {
	return spaTLSClientHelloExtensionDataAt(raw, time.Now())
}

func spaTLSClientHelloExtensionDataAt(raw string, now time.Time) ([]byte, error) {
	seed := parseSPASeed(normalizeSPACode(raw))
	totp, err := spaGenerateTOTPAt(seed.Seed, now)
	if err != nil {
		return nil, errInvalidSPACode
	}
	if len(seed.Seed) == 0 || len(seed.Seed) == 16 {
		out := make([]byte, 0, len(totp)+2+len(spaSuffix))
		out = append(out, totp...)
		out = append(out, 0x00, 0x00)
		out = append(out, spaSuffix...)
		return out, nil
	}
	var data []byte
	var dataType byte
	if seed.SeedType == spaSeedTypeDirect {
		sum := sha256.Sum256(append([]byte(seed.Seed), []byte(spaUUID)...))
		data = sum[:]
		dataType = 1
	} else {
		data = []byte(fmt.Sprintf("%s:%d", seed.SeedID, seed.SeedType))
		dataType = 2
	}
	extLen := len(data) + 4
	out := make([]byte, 0, len(totp)+6+len(data)+len(spaSuffix))
	out = append(out, totp...)
	out = append(out, byte(extLen>>8), byte(extLen), 0x00, dataType, byte(len(data)>>8), byte(len(data)))
	out = append(out, data...)
	out = append(out, spaSuffix...)
	return out, nil
}

type spaTag struct {
	Tag  byte
	Data []byte
}

func spaAppendTLV(dst []byte, tag byte, data []byte) []byte {
	dst = append(dst, tag, byte(len(data)>>8), byte(len(data)))
	return append(dst, data...)
}

func spaPKCS7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func spaSM4CBCEncrypt(key, iv, plain []byte) ([]byte, error) {
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := spaPKCS7Pad(plain, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func spaSM3Hash(data []byte) []byte {
	h := sm3.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func spaRandomNonce(deviceHash []byte, now time.Time, random io.Reader) ([]byte, error) {
	if len(deviceHash) != 8 {
		return nil, fmt.Errorf("copy device hash failed, len(%d) != %d", len(deviceHash), 8)
	}
	nonce := make([]byte, 16)
	millis := now.UnixMilli()
	nonce[0] = byte(millis)
	nonce[1] = byte(millis >> 8)
	nonce[2] = byte(millis >> 16)
	if _, err := io.ReadFull(random, nonce[3:8]); err != nil {
		return nil, fmt.Errorf("random failed, err:%v", err)
	}
	copy(nonce[8:16], deviceHash[:8])
	return nonce, nil
}

var spaDTLSClientHelloPrefix = [188]byte{
	0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x09, 0x01, 0x00, 0x00,
	0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfd, 0xfe, 0xfd, 0x6a, 0xb0, 0x5a, 0x30, 0x4e,
	0xe4, 0xd0, 0x10, 0x9a, 0x8f, 0x2c, 0xbc, 0xd8, 0x43, 0xa5, 0x47, 0xd2, 0x53, 0x8b, 0x1c, 0x5d,
	0x7f, 0x3b, 0xa6, 0xdc, 0x6d, 0x4e, 0x51, 0xd5, 0x63, 0xbd, 0x64, 0x00, 0x00, 0x00, 0x04, 0xc0,
	0x30, 0x00, 0xff, 0x01, 0x00, 0x00, 0xcf, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00,
	0x0a, 0x00, 0x34, 0x00, 0x32, 0x00, 0x0e, 0x00, 0x0d, 0x00, 0x19, 0x00, 0x0b, 0x00, 0x0c, 0x00,
	0x18, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x16, 0x00, 0x17, 0x00, 0x08, 0x00, 0x06, 0x00, 0x07, 0x00,
	0x14, 0x00, 0x15, 0x00, 0x04, 0x00, 0x05, 0x00, 0x12, 0x00, 0x13, 0x00, 0x01, 0x00, 0x02, 0x00,
	0x03, 0x00, 0x0f, 0x00, 0x10, 0x00, 0x11, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x20, 0x00,
	0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04,
	0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00,
	0x0f, 0x00, 0x01, 0x01, 0x00, 0x43, 0x00, 0x5e, 0x01, 0x61, 0x70, 0x70,
}

func buildSPAUDPMessage(seedRaw, deviceID, deviceName string) ([]byte, error) {
	return buildSPAUDPMessageAt(seedRaw, deviceID, deviceName, time.Now(), rand.Reader)
}

func buildSPASpaMsgAt(seedRaw, deviceID, deviceName string, now time.Time, random io.Reader) ([]byte, error) {
	seed := parseSPASeed(normalizeSPACode(seedRaw))
	seedBytes := []byte(seed.Seed)
	version := byte(spaVersionStandard)
	if len(seed.Seed) == 16 {
		version = spaVersionSharedCode
	}

	var seedHashTag []byte
	var seedIDTag []byte
	if seed.SeedType == spaSeedTypeDirect {
		sum := sha256.Sum256(append(append([]byte(nil), seedBytes...), []byte(spaUUID)...))
		seedHashTag = sum[:]
	} else {
		seedIDTag = []byte(fmt.Sprintf("%s:%d", seed.SeedID, seed.SeedType))
	}

	var keyMaterial []byte
	if version == spaVersionSharedCode && len(seedBytes) == 16 {
		keyMaterial = append([]byte(nil), seedBytes...)
	} else {
		sum := md5.Sum(seedBytes)
		keyMaterial = sum[:]
	}

	deviceHash := fnv.New64a()
	_, _ = deviceHash.Write([]byte(deviceID))
	deviceHashBytes := deviceHash.Sum(nil)

	nonce, err := spaRandomNonce(deviceHashBytes, now, random)
	if err != nil {
		return nil, err
	}

	extData := spaAppendTLV(nil, 0x0e, []byte(deviceName))
	if seed.SeedType == spaSeedTypeDirect {
		extData = spaAppendTLV(extData, 0x0d, []byte(deviceID))
	}
	encryptedExtData, err := spaSM4CBCEncrypt(keyMaterial, nonce, extData)
	if err != nil {
		return nil, err
	}

	tsBytes := []byte(strconv.FormatInt(now.Unix(), 10))
	if len(tsBytes) > 10 {
		tsBytes = tsBytes[:10]
	}
	timestamp := make([]byte, 10)
	copy(timestamp, tsBytes)

	tags := make([]spaTag, 0, 8)
	tags = append(tags,
		spaTag{Tag: 1, Data: timestamp},
		spaTag{Tag: 2, Data: nonce},
	)
	if len(seedHashTag) > 0 {
		tags = append(tags, spaTag{Tag: 3, Data: seedHashTag})
	}
	if len(seedIDTag) > 0 {
		tags = append(tags, spaTag{Tag: 7, Data: seedIDTag})
	}
	tags = append(tags,
		spaTag{Tag: 4, Data: encryptedExtData},
		spaTag{Tag: 6, Data: deviceHashBytes},
		spaTag{Tag: 0xf0, Data: []byte{0x00, 0x01}},
	)

	msg := make([]byte, 0, 128)
	msg = append(msg, version)
	for _, tag := range tags {
		if tag.Data == nil {
			continue
		}
		msg = spaAppendTLV(msg, tag.Tag, tag.Data)
	}
	macInput := append(append([]byte(nil), msg...), keyMaterial...)
	msg = append(msg, spaSM3Hash(macInput)...)
	return msg, nil
}

func buildSPAUDPMessageAt(seedRaw, deviceID, deviceName string, now time.Time, random io.Reader) ([]byte, error) {
	spaMsg, err := buildSPASpaMsgAt(seedRaw, deviceID, deviceName, now, random)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(spaDTLSClientHelloPrefix)+len(spaMsg))
	copy(out, spaDTLSClientHelloPrefix[:])

	recordLen := len(spaMsg) + 0xaf
	binary.BigEndian.PutUint16(out[0x0b:0x0d], uint16(recordLen))
	fragLen := len(spaMsg) + 0xa3
	out[0x0e], out[0x0f], out[0x10] = byte(fragLen>>16), byte(fragLen>>8), byte(fragLen)
	out[0x16], out[0x17], out[0x18] = byte(fragLen>>16), byte(fragLen>>8), byte(fragLen)
	if _, err := io.ReadFull(random, out[0x1b:0x1b+32]); err != nil {
		return nil, fmt.Errorf("random failed, err:%v", err)
	}
	extLen := len(spaMsg) + 0x75
	binary.BigEndian.PutUint16(out[0x45:0x47], uint16(extLen))
	binary.BigEndian.PutUint16(out[0xb6:0xb8], uint16(len(spaMsg)+4))
	copy(out[0xb8:0xbc], []byte{0x12, 0x34, 0x56, 0x78})
	copy(out[len(spaDTLSClientHelloPrefix):], spaMsg)
	return out, nil
}

func injectSPAClientHello(record, extData []byte) ([]byte, bool, error) {
	if len(record) < 9 || record[0] != 0x16 || record[5] != 0x01 {
		return record, false, nil
	}
	recordLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recordLen != len(record)-5 {
		return nil, true, errors.New("TLS ClientHello 记录长度不匹配")
	}
	pos := 9
	if pos+2+32+1 > len(record) {
		return nil, true, errors.New("TLS ClientHello 格式不完整")
	}
	pos += 2 + 32
	sessionLen := int(record[pos])
	pos++
	if pos+sessionLen+2 > len(record) {
		return nil, true, errors.New("TLS ClientHello 会话长度无效")
	}
	pos += sessionLen
	cipherLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	if pos+cipherLen+1 > len(record) {
		return nil, true, errors.New("TLS ClientHello 套件长度无效")
	}
	pos += cipherLen
	compressLen := int(record[pos])
	pos++
	if pos+compressLen+2 > len(record) {
		return nil, true, errors.New("TLS ClientHello 压缩方式长度无效")
	}
	pos += compressLen
	extLenPos := pos
	extLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	if pos+extLen > len(record) {
		return nil, true, errors.New("TLS ClientHello 扩展长度无效")
	}
	insertAt := pos + extLen
	extTotal := 4 + len(extData)
	if extLen+extTotal > 0xffff {
		return nil, true, errors.New("TLS ClientHello 扩展过长")
	}
	out := make([]byte, 0, len(record)+extTotal)
	out = append(out, record[:insertAt]...)
	out = append(out, byte(spaTLSExtensionType>>8), byte(spaTLSExtensionType&0xff), byte(len(extData)>>8), byte(len(extData)))
	out = append(out, extData...)
	out = append(out, record[insertAt:]...)

	newRecordLen := len(out) - 5
	if newRecordLen > 0xffff {
		return nil, true, errors.New("TLS ClientHello 记录过长")
	}
	binary.BigEndian.PutUint16(out[3:5], uint16(newRecordLen))
	oldHandshakeLen := int(out[6])<<16 | int(out[7])<<8 | int(out[8])
	newHandshakeLen := oldHandshakeLen + extTotal
	if newHandshakeLen > 0xffffff {
		return nil, true, errors.New("TLS ClientHello 握手过长")
	}
	out[6] = byte(newHandshakeLen >> 16)
	out[7] = byte(newHandshakeLen >> 8)
	out[8] = byte(newHandshakeLen)
	binary.BigEndian.PutUint16(out[extLenPos:extLenPos+2], uint16(extLen+extTotal))
	return out, true, nil
}

func spaRandomDeviceID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strings.ToLower(strings.TrimSpace(strconv.FormatInt(time.Now().UnixNano(), 16)))
	}
	return hex.EncodeToString(buf)
}

func aTrustDeviceIDFromClientData(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var payload struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.DeviceID)
}

func ensureATrustClientDataDeviceID(raw []byte, deviceID string) []byte {
	if existing := aTrustDeviceIDFromClientData(raw); existing != "" {
		return raw
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		data, _ := json.Marshal(map[string]string{"device_id": deviceID})
		return data
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		data, _ := json.Marshal(map[string]string{"device_id": deviceID})
		return data
	}
	encodedID, _ := json.Marshal(deviceID)
	fields["device_id"] = encodedID
	data, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return data
}

type spaDialer struct {
	seedRaw        string
	deviceID       string
	deviceName     string
	controllerAddr string
	base           func(context.Context, string, string) (net.Conn, error)
	now            func() time.Time

	mu        sync.Mutex
	lastKnock map[string]time.Time
}

func newSPADialer(seedRaw, deviceID string, base func(context.Context, string, string) (net.Conn, error)) (*spaDialer, error) {
	seedRaw = normalizeSPACode(seedRaw)
	if err := ValidateSPACode(seedRaw); err != nil {
		return nil, err
	}
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		deviceID = spaRandomDeviceID()
	}
	hostname, _ := os.Hostname()
	return &spaDialer{
		seedRaw:    seedRaw,
		deviceID:   deviceID,
		deviceName: hostname,
		base:       base,
		now:        time.Now,
		lastKnock:  make(map[string]time.Time),
	}, nil
}

func (d *spaDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d == nil || !strings.HasPrefix(network, "tcp") {
		if d == nil {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		return d.base(ctx, network, address)
	}
	_ = d.knock(ctx, address)
	conn, err := d.base(ctx, network, address)
	if err != nil && ctx.Err() == nil {
		_ = d.sendKnocks(ctx, address)
		conn, err = d.base(ctx, network, address)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return &spaTLSConn{Conn: conn, dialer: d}, nil
}

func (d *spaDialer) knockAddresses(address string) []string {
	if d.controllerAddr == "" || address == d.controllerAddr {
		return []string{address}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "441" {
		return []string{address}
	}
	alt := net.JoinHostPort(host, "441")
	if alt == address {
		return []string{address}
	}
	// Controller and proxy gateway share the security code but usually use
	// different UDP knock ports (HTTPS port vs 441). If the node address does
	// not use 441 directly, also knock the gateway default port.
	return []string{address, alt}
}

func (d *spaDialer) knock(ctx context.Context, address string) error {
	var firstErr error
	for _, target := range d.knockAddresses(address) {
		d.mu.Lock()
		if d.lastKnock == nil {
			d.lastKnock = make(map[string]time.Time)
		}
		now := d.now()
		last, ok := d.lastKnock[target]
		if ok && now.Sub(last) < spaKnockThrottle {
			d.mu.Unlock()
			continue
		}
		d.lastKnock[target] = now
		d.mu.Unlock()
		if err := d.sendKnock(ctx, target); err != nil {
			d.mu.Lock()
			if d.lastKnock[target] == now {
				delete(d.lastKnock, target)
			}
			d.mu.Unlock()
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (d *spaDialer) sendKnocks(ctx context.Context, address string) error {
	var firstErr error
	for _, target := range d.knockAddresses(address) {
		if err := d.sendKnock(ctx, target); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (d *spaDialer) sendKnock(ctx context.Context, address string) error {
	packet, err := buildSPAUDPMessage(d.seedRaw, d.deviceID, d.deviceName)
	if err != nil {
		return err
	}
	if err := d.sendKnockPacket(ctx, address, packet); err != nil {
		return err
	}
	go func() {
		timer := time.NewTimer(spaSecondKnockDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		secondCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		secondPacket, genErr := buildSPAUDPMessage(d.seedRaw, d.deviceID, d.deviceName)
		if genErr != nil {
			return
		}
		_ = d.sendKnockPacket(secondCtx, address, secondPacket)
	}()
	return nil
}

func (d *spaDialer) sendKnockPacket(ctx context.Context, address string, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := d.base(ctx, "udp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(packet)
	return err
}

type spaTLSConn struct {
	net.Conn
	dialer *spaDialer

	mu   sync.Mutex
	buf  []byte
	done bool
}

func (c *spaTLSConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.Conn.Write(p)
	}
	if len(c.buf) == 0 && len(p) > 0 && p[0] != 0x16 {
		c.done = true
		return c.Conn.Write(p)
	}
	c.buf = append(c.buf, p...)
	if len(c.buf) < 5 {
		return len(p), nil
	}
	if c.buf[0] != 0x16 {
		c.done = true
		buf := c.buf
		c.buf = nil
		if err := writeFull(c.Conn, buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	recordLen := int(binary.BigEndian.Uint16(c.buf[3:5]))
	total := 5 + recordLen
	if recordLen < 4 {
		c.done = true
		buf := c.buf
		c.buf = nil
		if err := writeFull(c.Conn, buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if len(c.buf) < total {
		return len(p), nil
	}
	record := append([]byte(nil), c.buf[:total]...)
	rest := append([]byte(nil), c.buf[total:]...)
	c.buf = nil
	c.done = true
	if extData, err := spaTLSClientHelloExtensionData(c.dialer.seedRaw); err == nil {
		if modified, isClientHello, injectErr := injectSPAClientHello(record, extData); injectErr != nil {
			return 0, injectErr
		} else if isClientHello {
			record = modified
		}
	}
	if err := writeFull(c.Conn, append(record, rest...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func writeFull(w net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
