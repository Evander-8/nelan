package vpn

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tjfoc/gmsm/sm3"
	"github.com/tjfoc/gmsm/sm4"
)

func TestValidateSPACodeAndParseSeed(t *testing.T) {
	for _, good := range []string{"j7vU-uv2V-GrJu", "fc14116030915409", `{"loginAddress":"https://vpn.example.com","spaSecret":"j7vU-uv2V-GrJu"}`} {
		if err := ValidateSPACode(good); err != nil {
			t.Fatalf("ValidateSPACode(%q) = %v", good, err)
		}
	}
	for _, bad := range []string{"", "short", "short123", strings.Repeat("a", 129)} {
		if err := ValidateSPACode(bad); err == nil {
			t.Fatalf("expected ValidateSPACode(%q) to fail", bad)
		}
	}
	seed := parseSPASeed("abc123abcd 5 idA")
	if seed.Seed != "abc123abcd" || seed.SeedID != "idA" || seed.SeedType != 5 {
		t.Fatalf("unexpected parsed seed: %+v", seed)
	}
	fallback := parseSPASeed("j7vU-uv2V-GrJu")
	if fallback.Seed != "j7vU-uv2V-GrJu" || fallback.SeedID != "" || fallback.SeedType != 2 {
		t.Fatalf("unexpected fallback seed: %+v", fallback)
	}
}

func TestSPAGenerateTOTPAt(t *testing.T) {
	now := time.Unix(1700000000, 0)
	seed := "1234567890"
	got, err := spaGenerateTOTPAt(seed, now)
	if err != nil {
		t.Fatal(err)
	}
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(now.Unix()/spaTOTPTimeStep))
	mac := hmac.New(sha1.New, []byte(seed))
	_, _ = mac.Write(counter)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (int(sum[off]&0x7f)<<24 | int(sum[off+1])<<16 | int(sum[off+2])<<8 | int(sum[off+3])) % 1000000
	if want := fmt.Sprintf("%06d", code); got != want {
		t.Fatalf("TOTP = %q, want %q", got, want)
	}

	shared := "fc14116030915409"
	gotShared, err := spaGenerateTOTPAt(shared, now)
	if err != nil {
		t.Fatalf("shared seed TOTP error: %v", err)
	}
	if len(gotShared) != 6 {
		t.Fatalf("shared TOTP = %q", gotShared)
	}
}

func TestSPATLSClientHelloExtensionData(t *testing.T) {
	now := time.Unix(1700000000, 0)
	shared := "fc14116030915409"
	ext, err := spaTLSClientHelloExtensionDataAt(shared, now)
	if err != nil {
		t.Fatal(err)
	}
	totp, _ := spaGenerateTOTPAt(shared, now)
	if string(ext) != totp+"\x00\x00TSPA" {
		t.Fatalf("V1 extension = %q, want %q", ext, totp+"\x00\x00TSPA")
	}

	personal := "j7vU-uv2V-GrJu"
	ext, err = spaTLSClientHelloExtensionDataAt(personal, now)
	if err != nil {
		t.Fatal(err)
	}
	totp, _ = spaGenerateTOTPAt(personal, now)
	if len(ext) != 6+2+1+1+2+32+4 {
		t.Fatalf("unexpected V2 extension length %d", len(ext))
	}
	if string(ext[:6]) != totp || ext[6] != 0 || ext[7] != 36 || ext[8] != 0 || ext[9] != 1 || ext[10] != 0 || ext[11] != 32 {
		t.Fatalf("unexpected V2 extension header: % x", ext[:12])
	}
	sum := sha256.Sum256([]byte(personal + spaUUID))
	if !bytes.Equal(ext[12:44], sum[:]) || string(ext[44:]) != "TSPA" {
		t.Fatalf("unexpected V2 extension payload")
	}

	ext, err = spaTLSClientHelloExtensionDataAt("abc123abcd 5 idA", now)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("idA:5")
	if len(ext) != 6+6+len(data)+4 || ext[9] != 2 || !bytes.Equal(ext[12:12+len(data)], data) {
		t.Fatalf("unexpected seed-id extension: % x", ext)
	}
}

func spaParseMessageTags(t *testing.T, msg []byte) (byte, map[byte][]byte, []byte) {
	t.Helper()
	if len(msg) < 1+32 {
		t.Fatalf("message too short: %d", len(msg))
	}
	version := msg[0]
	prefix := msg[:len(msg)-32]
	mac := msg[len(msg)-32:]
	tags := make(map[byte][]byte)
	pos := 1
	for pos < len(prefix) {
		if pos+3 > len(prefix) {
			t.Fatalf("truncated tag header at %d", pos)
		}
		tag := prefix[pos]
		n := int(binary.BigEndian.Uint16(prefix[pos+1 : pos+3]))
		pos += 3
		if pos+n > len(prefix) {
			t.Fatalf("truncated tag %d payload", tag)
		}
		tags[tag] = prefix[pos : pos+n]
		pos += n
	}
	return version, tags, mac
}

func sm4DecryptForTest(t *testing.T, key, iv, ciphertext []byte) []byte {
	t.Helper()
	block, err := sm4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	if len(out) == 0 {
		t.Fatal("empty plaintext")
	}
	pad := int(out[len(out)-1])
	if pad < 1 || pad > block.BlockSize() || pad > len(out) {
		t.Fatalf("invalid padding %d", pad)
	}
	return out[:len(out)-pad]
}

func parseTLVsForTest(t *testing.T, data []byte) map[byte][]byte {
	t.Helper()
	out := make(map[byte][]byte)
	pos := 0
	for pos < len(data) {
		if pos+3 > len(data) {
			t.Fatalf("truncated ext tlvs")
		}
		tag := data[pos]
		n := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+n > len(data) {
			t.Fatalf("truncated ext tlv %d", tag)
		}
		out[tag] = data[pos : pos+n]
		pos += n
	}
	return out
}

func TestBuildSPAUDPMessage(t *testing.T) {
	now := time.Unix(1700000000, 0)
	deviceID := "0123456789abcdef0123456789abcdef"
	deviceName := "test-host"
	random := bytes.NewReader([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	seed := "j7vU-uv2V-GrJu"

	msg, err := buildSPASpaMsgAt(seed, deviceID, deviceName, now, random)
	if err != nil {
		t.Fatal(err)
	}
	version, tags, mac := spaParseMessageTags(t, msg)
	if version != spaVersionStandard {
		t.Fatalf("version = %d, want %d", version, spaVersionStandard)
	}
	if string(tags[1]) != "1700000000" || len(tags[1]) != 10 {
		t.Fatalf("unexpected timestamp tag %q", tags[1])
	}
	nonce := tags[2]
	if len(nonce) != 16 {
		t.Fatalf("nonce len = %d", len(nonce))
	}
	ms := now.UnixMilli()
	if nonce[0] != byte(ms) || nonce[1] != byte(ms>>8) || nonce[2] != byte(ms>>16) {
		t.Fatalf("nonce time bytes = % x", nonce[:3])
	}
	if !bytes.Equal(nonce[3:8], []byte{1, 2, 3, 4, 5}) {
		t.Fatalf("nonce random bytes = % x", nonce[3:8])
	}
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(deviceID))
	deviceHash := hash.Sum(nil)
	if !bytes.Equal(nonce[8:16], deviceHash) || !bytes.Equal(tags[6], deviceHash) {
		t.Fatalf("device hash mismatch: nonce=%x tag=%x want=%x", nonce[8:16], tags[6], deviceHash)
	}
	sum := sha256.Sum256([]byte(seed + spaUUID))
	if !bytes.Equal(tags[3], sum[:]) {
		t.Fatalf("unexpected seed hash tag")
	}
	if _, ok := tags[7]; ok {
		t.Fatalf("unexpected seed id tag")
	}
	key := md5.Sum([]byte(seed))
	plain := sm4DecryptForTest(t, key[:], nonce, tags[4])
	ext := parseTLVsForTest(t, plain)
	if string(ext[0x0e]) != deviceName || string(ext[0x0d]) != deviceID {
		t.Fatalf("unexpected encrypted ext data: %+v", ext)
	}
	if !bytes.Equal(tags[0xf0], []byte{0, 1}) {
		t.Fatalf("unexpected magic tag: %x", tags[0xf0])
	}
	h := sm3.New()
	_, _ = h.Write(append(append([]byte(nil), msg[:len(msg)-32]...), key[:]...))
	if !bytes.Equal(mac, h.Sum(nil)) {
		t.Fatalf("MAC mismatch")
	}

	// Shared 16-character seed uses version 3 and the seed bytes as key material.
	shared := "fc14116030915409"
	msg, err = buildSPASpaMsgAt(shared, deviceID, deviceName, now, bytes.NewReader([]byte{9, 8, 7, 6, 5}))
	if err != nil {
		t.Fatal(err)
	}
	version, tags, mac = spaParseMessageTags(t, msg)
	if version != spaVersionSharedCode {
		t.Fatalf("shared version = %d, want %d", version, spaVersionSharedCode)
	}
	plain = sm4DecryptForTest(t, []byte(shared), tags[2], tags[4])
	ext = parseTLVsForTest(t, plain)
	if string(ext[0x0e]) != deviceName || string(ext[0x0d]) != deviceID {
		t.Fatalf("unexpected shared encrypted ext data: %+v", ext)
	}
	h = sm3.New()
	_, _ = h.Write(append(append([]byte(nil), msg[:len(msg)-32]...), []byte(shared)...))
	if !bytes.Equal(mac, h.Sum(nil)) {
		t.Fatalf("shared MAC mismatch")
	}
}

func TestBuildSPAUDPMessageFrame(t *testing.T) {
	now := time.Unix(1700000000, 0)
	randomBytes := make([]byte, 37)
	for i := range randomBytes {
		randomBytes[i] = byte(i + 1)
	}
	packet, err := buildSPAUDPMessageAt("j7vU-uv2V-GrJu", "0123456789abcdef0123456789abcdef", "test-host", now, bytes.NewReader(randomBytes))
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) <= len(spaDTLSClientHelloPrefix) {
		t.Fatalf("packet too short: %d", len(packet))
	}
	if packet[0] != 0x16 || packet[1] != 0xfe || packet[2] != 0xfd {
		t.Fatalf("unexpected DTLS header: % x", packet[:3])
	}
	if got, want := int(binary.BigEndian.Uint16(packet[0x0b:0x0d])), len(packet)-13; got != want {
		t.Fatalf("record length = %d, want %d", got, want)
	}
	hlen := len(packet) - 13 - 12
	if got := int(packet[0x0e])<<16 | int(packet[0x0f])<<8 | int(packet[0x10]); got != hlen {
		t.Fatalf("handshake length = %d, want %d", got, hlen)
	}
	if got := int(packet[0x16])<<16 | int(packet[0x17])<<8 | int(packet[0x18]); got != hlen {
		t.Fatalf("fragment length = %d, want %d", got, hlen)
	}
	spaMsgLen := len(packet) - len(spaDTLSClientHelloPrefix)
	if got, want := int(binary.BigEndian.Uint16(packet[0x45:0x47])), spaMsgLen+0x75; got != want {
		t.Fatalf("extension length = %d, want %d", got, want)
	}
	if packet[0xb4] != 0x00 || packet[0xb5] != 0x43 {
		t.Fatalf("unexpected SPA extension type bytes: % x", packet[0xb4:0xb6])
	}
	if got, want := int(binary.BigEndian.Uint16(packet[0xb6:0xb8])), spaMsgLen+4; got != want {
		t.Fatalf("SPA extension length = %d, want %d", got, want)
	}
	if !bytes.Equal(packet[0xb8:0xbc], []byte{0x12, 0x34, 0x56, 0x78}) {
		t.Fatalf("unexpected SPA magic: % x", packet[0xb8:0xbc])
	}
	if !bytes.Equal(packet[0x1b:0x1b+32], randomBytes[5:37]) {
		t.Fatal("DTLS ClientHello random was not copied")
	}
	version, tags, _ := spaParseMessageTags(t, packet[len(spaDTLSClientHelloPrefix):])
	if version != spaVersionStandard || len(tags) == 0 {
		t.Fatalf("unexpected embedded SPA message")
	}
}

func parseClientHelloExtensionsForTest(t *testing.T, record []byte) map[[2]byte][]byte {
	t.Helper()
	if len(record) < 9 || record[0] != 0x16 || record[5] != 0x01 {
		t.Fatalf("not a TLS ClientHello record")
	}
	pos := 9 + 2 + 32
	sidLen := int(record[pos])
	pos += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2 + csLen
	compLen := int(record[pos])
	pos += 1 + compLen
	extLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end != len(record) {
		t.Fatalf("extension end %d != record len %d", end, len(record))
	}
	out := make(map[[2]byte][]byte)
	for pos < end {
		if pos+4 > end {
			t.Fatalf("truncated extension header")
		}
		typ := [2]byte{record[pos], record[pos+1]}
		n := int(binary.BigEndian.Uint16(record[pos+2 : pos+4]))
		pos += 4
		if pos+n > end {
			t.Fatalf("truncated extension %x", typ)
		}
		out[typ] = record[pos : pos+n]
		pos += n
	}
	return out
}

func captureGoClientHello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tlsConn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, ServerName: "vpn.example.com"})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	go func() {
		_ = tlsConn.HandshakeContext(ctx)
	}()
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatalf("read record header: %v", err)
	}
	body := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatalf("read record body: %v", err)
	}
	return append(header, body...)
}

func TestInjectSPAClientHello(t *testing.T) {
	record := captureGoClientHello(t)
	extData, err := spaTLSClientHelloExtensionDataAt("j7vU-uv2V-GrJu", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	modified, isClientHello, err := injectSPAClientHello(record, extData)
	if err != nil || !isClientHello {
		t.Fatalf("inject error=%v isClientHello=%v", err, isClientHello)
	}
	if int(binary.BigEndian.Uint16(modified[3:5])) != len(modified)-5 {
		t.Fatalf("record length not updated")
	}
	hsLen := int(modified[6])<<16 | int(modified[7])<<8 | int(modified[8])
	if hsLen != len(modified)-9 {
		t.Fatalf("handshake length = %d, want %d", hsLen, len(modified)-9)
	}
	exts := parseClientHelloExtensionsForTest(t, modified)
	got, ok := exts[[2]byte{0xff, 0x03}]
	if !ok {
		t.Fatalf("SPA extension not found; extensions=%v", len(exts))
	}
	if !bytes.Equal(got, extData) {
		t.Fatalf("SPA extension data mismatch")
	}
}

func spaExtractMsgForTest(t *testing.T, packet []byte) []byte {
	t.Helper()
	if len(packet) <= len(spaDTLSClientHelloPrefix) || packet[0] != 0x16 || packet[1] != 0xfe || packet[2] != 0xfd {
		t.Fatalf("not a DTLS SPA packet: len=%d", len(packet))
	}
	if got, want := int(binary.BigEndian.Uint16(packet[0x0b:0x0d])), len(packet)-13; got != want {
		t.Fatalf("record length = %d, want %d", got, want)
	}
	if packet[0xb4] != 0x00 || packet[0xb5] != 0x43 {
		t.Fatalf("unexpected SPA extension type: % x", packet[0xb4:0xb6])
	}
	return packet[len(spaDTLSClientHelloPrefix):]
}

func TestSPADialerKnocksAndInjectsExtension(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	addr := tcpListener.Addr().String()
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("cannot bind UDP on same port: %v", err)
	}
	defer udpConn.Close()

	seed := "fc14116030915409"
	spa, err := newSPADialer(seed, "0123456789abcdef0123456789abcdef", (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	serverErr := make(chan error, 1)
	go func() {
		conn, err := tcpListener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			serverErr <- err
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
		if _, err := io.ReadFull(conn, body); err != nil {
			serverErr <- err
			return
		}
		exts := parseClientHelloExtensionsForTest(t, append(header, body...))
		got, ok := exts[[2]byte{0xff, 0x03}]
		if !ok {
			serverErr <- fmt.Errorf("missing SPA extension")
			return
		}
		want, _ := spaTLSClientHelloExtensionDataAt(seed, time.Now())
		if !bytes.Equal(got, want) {
			serverErr <- fmt.Errorf("unexpected SPA extension data")
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := spa.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("DialContext error: %v", err)
	}
	defer conn.Close()

	_ = udpConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n, _, err := udpConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("did not receive UDP SPA packet: %v", err)
	}
	version, tags, _ := spaParseMessageTags(t, spaExtractMsgForTest(t, buf[:n]))
	if version != spaVersionSharedCode || len(tags) == 0 {
		t.Fatalf("unexpected UDP SPA packet version=%d tags=%d", version, len(tags))
	}

	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "vpn.example.com"})
	hsCtx, hsCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer hsCancel()
	_ = tlsConn.HandshakeContext(hsCtx)
	if err := <-serverErr; err != nil {
		t.Fatalf("server check failed: %v", err)
	}
}

func TestSPACancelStopsPendingSecondPacket(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dials := make(chan struct{}, 2)
	dialer, err := newSPADialer("fc14116030915409", "device", func(context.Context, string, string) (net.Conn, error) {
		dials <- struct{}{}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(io.Discard, b)
		}()
		return a, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dialer.sendKnock(ctx, "gateway.example.test:443"); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-dials
	select {
	case <-dials:
		t.Fatal("canceling detection started a second packet with a detached context")
	case <-time.After(3 * spaSecondKnockDelay):
	}
}

func TestSPAFailedSendDoesNotSuppressImmediateRetry(t *testing.T) {
	calls := 0
	d, err := newSPADialer("fc14116030915409", "device", func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, net.ErrClosed
	})
	if err != nil {
		t.Fatal(err)
	}
	d.now = func() time.Time { return time.Unix(42, 0) }
	for range 2 {
		if err := d.knock(t.Context(), "gateway.example.test:443"); err == nil {
			t.Fatal("unsent packet was treated as a recent success")
		}
	}
	if calls != 2 {
		t.Fatalf("dial attempts = %d, want 2", calls)
	}
}

func TestSPASeedKeyMaterialMatchesPreprocLookup(t *testing.T) {
	// Ensure standard base32 decoding of a 16-character security code succeeds
	// after the ambiguous-character preprocessing used by the official client.
	clean := spaPreproc("fc14116030915409")
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean); err != nil {
		t.Fatalf("decode preprocessed shared code: %v", err)
	}
}
