package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test helpers: synthesize a valid .ncm file (the inverse of the decrypt logic)
// ---------------------------------------------------------------------------

// aesECBEncrypt encrypts plaintext with AES-128-ECB + PKCS#7 padding.
func aesECBEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(append([]byte{}, plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	return out, nil
}

func xorConst(b []byte, v byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ v
	}
	return out
}

// buildNCM assembles a minimal valid NCM container.
func buildNCM(t *testing.T, rc4Key, audio []byte, metaJSON string, cover []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(NCM_MAGIC)
	buf.Write([]byte{0, 0}) // 2-byte gap

	keyBlobRaw, err := aesECBEncrypt([]byte(CORE_KEY), append([]byte("neteasecloudmusic"), rc4Key...))
	if err != nil {
		t.Fatal(err)
	}
	keyBlob := xorConst(keyBlobRaw, 0x64)
	if err := binary.Write(&buf, binary.LittleEndian, uint32(len(keyBlob))); err != nil {
		t.Fatal(err)
	}
	buf.Write(keyBlob)

	var metaBlob []byte
	if metaJSON != "" {
		metaRaw, err := aesECBEncrypt([]byte(META_KEY), append([]byte("music:"), []byte(metaJSON)...))
		if err != nil {
			t.Fatal(err)
		}
		metaBlob = xorConst([]byte("163 key(Don't modify):"+base64.StdEncoding.EncodeToString(metaRaw)), 0x63)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint32(len(metaBlob))); err != nil {
		t.Fatal(err)
	}
	buf.Write(metaBlob)

	buf.Write(make([]byte, 9)) // CRC32 + gap
	if err := binary.Write(&buf, binary.LittleEndian, uint32(len(cover))); err != nil {
		t.Fatal(err)
	}
	buf.Write(cover)

	// Audio: plaintext XOR keystream (RC4 stream is symmetric).
	encAudio := append([]byte{}, audio...)
	newNCMRC4(rc4Key).decrypt(encAudio, 0)
	buf.Write(encAudio)
	return buf.Bytes()
}

func fakeMP3Audio(size int) []byte {
	audio := make([]byte, size)
	audio[0], audio[1] = 0xFF, 0xFB // MPEG frame sync
	for i := 2; i < size; i++ {
		audio[i] = byte((i*31 + 7) % 251)
	}
	return audio
}

// ---------------------------------------------------------------------------
// RC4 keystream
// ---------------------------------------------------------------------------

func TestRC4KeystreamPeriodicity(t *testing.T) {
	key := []byte("test-rc4-key-1234")
	c := newNCMRC4(key)

	// Reference implementation: byte-by-byte PRGA (original algorithm).
	ref := func(buf []byte, baseOffset int64) []byte {
		var s [256]byte
		for i := range s {
			s[i] = byte(i)
		}
		var j byte
		for i := range s {
			j += s[byte(i)] + key[i%len(key)]
			s[byte(i)], s[j] = s[j], s[byte(i)]
		}
		out := append([]byte{}, buf...)
		for k := 0; k < len(out); k++ {
			off := baseOffset + int64(k)
			j := byte((off + 1) & 0xFF)
			a := s[j]
			b := s[(int(a)+int(j))%256]
			ks := s[(int(a)+int(b))%256]
			out[k] ^= ks
		}
		return out
	}

	data := make([]byte, 1000)
	for i := range data {
		data[i] = byte(i * 13)
	}

	for _, off := range []int64{0, 1, 255, 256, 257, 65536, 123456} {
		got := append([]byte{}, data...)
		c.decrypt(got, off)
		want := ref(data, off)
		if !bytes.Equal(got, want) {
			t.Fatalf("offset %d: optimized decrypt differs from reference", off)
		}
	}
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

func TestParseNCMHeaderRejectsBadMagic(t *testing.T) {
	r := bytes.NewReader([]byte("NOTNCM!!"))
	if _, err := parseNCMHeader(r); err == nil {
		t.Fatal("expected error for invalid magic")
	}
}

// ---------------------------------------------------------------------------
// End-to-end decrypt round trip (mp3 with metadata + cover)
// ---------------------------------------------------------------------------

func TestDecryptFileRoundTrip(t *testing.T) {
	audio := fakeMP3Audio(200_000)
	metaJSON := `{"musicName":"Test Song","artist":[["Some Artist",123]],"album":"Test Album","format":"mp3","bitrate":320000,"duration":100}`
	cover := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{0xAB}, 128)...)
	ncm := buildNCM(t, []byte("0123456789abcdef"), audio, metaJSON, cover)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.ncm")
	if err := os.WriteFile(inPath, ncm, 0644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	os.MkdirAll(outDir, 0755)

	res, err := decryptFile(inPath, outDir, "", nil)
	if err != nil {
		t.Fatalf("decryptFile: %v", err)
	}
	if res.format != "mp3" {
		t.Fatalf("format = %q, want mp3", res.format)
	}
	if !strings.Contains(res.outputPath, "Some Artist - Test Song") {
		t.Fatalf("output name %q should contain 'Artist - Title'", filepath.Base(res.outputPath))
	}
	got, err := os.ReadFile(res.outputPath)
	if err != nil {
		t.Fatal(err)
	}
	// ID3v2 header prepended; audio must follow intact.
	if len(got) < 10 || string(got[:3]) != "ID3" {
		t.Fatal("output missing ID3v2 header")
	}
	size := int(got[6])<<21 | int(got[7])<<14 | int(got[8])<<7 | int(got[9])
	audioStart := 10 + size
	if audioStart > len(got) {
		t.Fatalf("ID3 size %d exceeds file length %d", size, len(got))
	}
	if !bytes.Equal(got[audioStart:], audio) {
		t.Fatal("decrypted audio does not match original plaintext")
	}
	// Cover should be embedded (APIC frame).
	if !bytes.Contains(got, cover) {
		t.Fatal("cover art missing from output")
	}
	// Metadata frames present.
	if !bytes.Contains(got, []byte("TIT2")) || !bytes.Contains(got, []byte("TPE1")) || !bytes.Contains(got, []byte("TALB")) {
		t.Fatal("metadata frames missing from output")
	}
}

// ---------------------------------------------------------------------------
// FLAC tag writer: structure, isLast flags, audio preservation
// ---------------------------------------------------------------------------

func fakeFLAC(size int) []byte {
	var buf bytes.Buffer
	buf.WriteString("fLaC")
	// STREAMINFO (type 0, len 34), marked last.
	si := bytes.Repeat([]byte{0x11}, 34)
	hdr := []byte{0x80, 0x00, 0x00, 34} // 0x80 = isLast flag
	buf.Write(hdr)
	buf.Write(si)
	audio := make([]byte, size)
	for i := range audio {
		audio[i] = byte(i % 251)
	}
	buf.Write(audio)
	return buf.Bytes()
}

func TestWriteFLACMeta(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "song.flac")
	flac := fakeFLAC(50_000)
	if err := os.WriteFile(path, flac, 0644); err != nil {
		t.Fatal(err)
	}

	meta := &songMeta{MusicName: "FLAC Song", Artist: "FLAC Artist", Album: "FLAC Album"}
	cover := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{0xCD}, 100)...)
	if err := writeFLACMeta(path, meta, cover); err != nil {
		t.Fatalf("writeFLACMeta: %v", err)
	}

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[:4]) != "fLaC" {
		t.Fatal("missing fLaC magic")
	}
	// Walk blocks: STREAMINFO (isLast cleared), VORBIS_COMMENT (not last), PICTURE (last).
	i := 4
	types := []byte{}
	for i+4 <= len(out) {
		blockType := out[i] & 0x7F
		isLast := out[i]&0x80 != 0
		blockLen := int(out[i+1])<<16 | int(out[i+2])<<8 | int(out[i+3])
		types = append(types, blockType)
		i += 4 + blockLen
		if isLast {
			break
		}
	}
	if len(types) != 3 || types[0] != 0 || types[1] != 4 || types[2] != 6 {
		t.Fatalf("unexpected block types: %v", types)
	}
	// Audio must be byte-identical to the original.
	if !bytes.Equal(out[i:], flac[4+4+34:]) {
		t.Fatal("FLAC audio data corrupted after tag rewrite")
	}
	if !bytes.Contains(out, cover) {
		t.Fatal("cover art missing from FLAC output")
	}
	if !bytes.Contains(out, []byte("TITLE=FLAC Song")) || !bytes.Contains(out, []byte("ARTIST=FLAC Artist")) {
		t.Fatal("vorbis comments missing")
	}
}

func TestWriteFLACMetaNoCover(t *testing.T) {
	// Regression: the isLast flag must be set on the Vorbis Comment block
	// header, and the last byte of the comment data must not be corrupted.
	dir := t.TempDir()
	path := filepath.Join(dir, "song.flac")
	flac := fakeFLAC(10_000)
	if err := os.WriteFile(path, flac, 0644); err != nil {
		t.Fatal(err)
	}
	meta := &songMeta{MusicName: "No Cover"}
	if err := writeFLACMeta(path, meta, nil); err != nil {
		t.Fatalf("writeFLACMeta: %v", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// STREAMINFO (isLast cleared) + VORBIS_COMMENT (isLast set).
	if out[4]&0x80 != 0 {
		t.Fatal("STREAMINFO should not be last")
	}
	// Vorbis comment header is at offset 4 + 4 + 34 = 42.
	if out[42]&0x80 == 0 || out[42]&0x7F != 4 {
		t.Fatal("Vorbis Comment block must be marked last")
	}
	// The final byte of the file must be the last audio byte, untouched.
	if out[len(out)-1] != flac[len(flac)-1] {
		t.Fatal("last byte of file was corrupted (isLast flag bug)")
	}
}

// ---------------------------------------------------------------------------
// ID3v2 writer
// ---------------------------------------------------------------------------

func TestWriteID3v2(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "song.mp3")
	audio := fakeMP3Audio(30_000)
	if err := os.WriteFile(path, audio, 0644); err != nil {
		t.Fatal(err)
	}
	meta := &songMeta{MusicName: "ID3 Song", Artist: "ID3 Artist", Album: "ID3 Album"}
	cover := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{0xEE}, 64)...)
	if err := writeID3v2(path, meta, cover); err != nil {
		t.Fatalf("writeID3v2: %v", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[:3]) != "ID3" {
		t.Fatal("missing ID3 magic")
	}
	size := int(out[6])<<21 | int(out[7])<<14 | int(out[8])<<7 | int(out[9])
	if !bytes.Equal(out[10+size:], audio) {
		t.Fatal("audio corrupted after ID3v2 prepend")
	}
	for _, frame := range []string{"TIT2", "TPE1", "TALB", "APIC"} {
		if !bytes.Contains(out[:10+size], []byte(frame)) {
			t.Fatalf("frame %s missing", frame)
		}
	}
}

// ---------------------------------------------------------------------------
// Hash cache
// ---------------------------------------------------------------------------

func TestFileSHA256Cache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.bin")
	os.WriteFile(path, []byte("hello world"), 0644)

	h1, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("hash should be stable")
	}
	os.WriteFile(path, []byte("hello world!"), 0644) // size change invalidates
	h3, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h1 {
		t.Fatal("hash cache not invalidated after file change")
	}
}

// ---------------------------------------------------------------------------
// safeJoin
// ---------------------------------------------------------------------------

func TestSafeJoin(t *testing.T) {
	base := filepath.Join(string(filepath.Separator), "tmp", "sandbox")
	cases := []struct {
		in string
		ok bool
	}{
		{"data/file.ncm", true},
		{"data/sub/file.ncm", true},
		{"..", false},
		{"../etc/passwd", false},
		{"data/../../etc/passwd", false},
		{filepath.Join(string(filepath.Separator), "etc", "passwd"), false},
		{string(filepath.Separator) + "etc" + string(filepath.Separator) + "passwd", false}, // rooted (volume-relative)
		{"", false},
	}
	for _, c := range cases {
		_, err := safeJoin(base, c.in)
		if (err == nil) != c.ok {
			t.Errorf("safeJoin(%q): got err=%v, want ok=%v", c.in, err, c.ok)
		}
	}
}

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------

func TestDetectFormat(t *testing.T) {
	cases := []struct {
		data []byte
		want string
	}{
		{[]byte{0xFF, 0xFB, 0x90, 0x00}, "mp3"},
		{[]byte("ID3\x03\x00\x00\x00"), "mp3"},
		{[]byte("fLaC\x00\x00\x00\x22"), "flac"},
		{[]byte{0x00, 0x00, 0x00, 0x00, 'f', 't', 'y', 'p'}, "m4a"},
		{[]byte("RIFF....WAVE"), "wav"},
		{[]byte("OggS\x00\x02"), "ogg"},
		{[]byte("FORM....AIFF"), "aiff"},
		{[]byte("MAC "), "ape"},
		{[]byte("random"), ""},
	}
	for _, c := range cases {
		if got := detectFormat(c.data); got != c.want {
			t.Errorf("detectFormat(%x) = %q, want %q", c.data, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
// secureJoin (symlink hardening)
// ---------------------------------------------------------------------------

func TestSecureJoin(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	sandbox := filepath.Join(dir, "sandbox")
	if err := os.MkdirAll(filepath.Join(sandbox, "data"), 0755); err != nil {
		t.Fatal(err)
	}

	// Normal paths still work.
	p, err := secureJoin(sandbox, "data/song.ncm")
	if err != nil || p != filepath.Join(sandbox, "data", "song.ncm") {
		t.Fatalf("secureJoin normal: %v %v", p, err)
	}
	// Non-existing target (mkdir/rename): resolves the existing ancestor.
	p, err = secureJoin(sandbox, "data/newdir")
	if err != nil || p != filepath.Join(sandbox, "data", "newdir") {
		t.Fatalf("secureJoin mkdir target: %v %v", p, err)
	}

	// Symlink pointing outside the sandbox must be rejected.
	link := filepath.Join(sandbox, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("cannot create symlinks on this platform: %v", err)
	}
	if _, err := secureJoin(sandbox, "escape"); err == nil {
		t.Fatal("secureJoin allowed a symlink escaping the sandbox")
	}
	if _, err := secureJoin(sandbox, "escape/sub"); err == nil {
		t.Fatal("secureJoin allowed traversal through an escaping symlink")
	}
	// A symlink that stays inside the sandbox is fine.
	inside := filepath.Join(sandbox, "data", "inside")
	if err := os.Symlink(filepath.Join(sandbox, "data"), inside); err != nil {
		t.Fatal(err)
	}
	if _, err := secureJoin(sandbox, "data/inside/song.ncm"); err != nil {
		t.Fatalf("secureJoin rejected an inside symlink: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Full HTTP API integration (httptest, runs on every platform)
// ---------------------------------------------------------------------------

func TestHTTPIntegration(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		t.Fatal(err)
	}

	s := newServer(dataDir, outDir, 2, 0, "127.0.0.1", MODE_LOCAL, "")
	s.pool.start()
	defer s.pool.stop()

	ts := httptest.NewServer(buildMux(s))
	defer ts.Close()

	audio := fakeMP3Audio(50_000)
	metaJSON := `{"musicName":"HTTP Song","artist":[["HTTP Artist",1]],"album":"HTTP Album","format":"mp3"}`
	ncm := buildNCM(t, []byte("0123456789abcdef"), audio, metaJSON, nil)
	if err := os.WriteFile(filepath.Join(dataDir, "http.ncm"), ncm, 0644); err != nil {
		t.Fatal(err)
	}

	do := func(method, path, body string) (int, interface{}) {
		t.Helper()
		var rd *bytes.Reader
		if body != "" {
			rd = bytes.NewReader([]byte(body))
		} else {
			rd = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, ts.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m interface{}
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	asMap := func(v interface{}) map[string]interface{} {
		t.Helper()
		m, ok := v.(map[string]interface{})
		if !ok {
			t.Fatalf("expected JSON object, got %#v", v)
		}
		return m
	}
	asList := func(v interface{}) []interface{} {
		t.Helper()
		l, ok := v.([]interface{})
		if !ok {
			t.Fatalf("expected JSON array, got %#v", v)
		}
		return l
	}

	// info
	code, v := do("GET", "/api/info", "")
	m := asMap(v)
	if code != 200 || int(m["mode"].(float64)) != MODE_LOCAL {
		t.Fatalf("info: %d %v", code, m)
	}

	// list: one file, not decrypted
	_, v = do("GET", "/api/list", "")
	files := asList(v)
	if len(files) != 1 {
		t.Fatalf("list: %v", files)
	}
	f0 := files[0].(map[string]interface{})
	if f0["name"] != "http.ncm" || f0["decrypted"] != false {
		t.Fatalf("list entry: %v", f0)
	}

	// decrypt
	code, v = do("POST", "/api/decrypt", `{"files":["http.ncm"]}`)
	m = asMap(v)
	if code != 200 || int(m["count"].(float64)) != 1 {
		t.Fatalf("decrypt: %d %v", code, m)
	}

	// poll until decrypted (worker runs async)
	deadline := time.Now().Add(10 * time.Second)
	decrypted := false
	for time.Now().Before(deadline) {
		_, v = do("GET", "/api/list", "")
		files = asList(v)
		if len(files) == 1 && files[0].(map[string]interface{})["decrypted"] == true {
			decrypted = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !decrypted {
		t.Fatal("file never became decrypted")
	}

	// outputs: the metadata-based name
	_, v = do("GET", "/api/outputs", "")
	outs := asList(v)
	if len(outs) != 1 {
		t.Fatalf("outputs: %v", outs)
	}
	outName := outs[0].(map[string]interface{})["name"].(string)
	if outName != "HTTP Artist - HTTP Song.mp3" {
		t.Fatalf("output name: %q", outName)
	}

	// output bytes: ID3v2 header + original audio intact
	got, err := os.ReadFile(filepath.Join(outDir, outName))
	if err != nil {
		t.Fatal(err)
	}
	size := int(got[6])<<21 | int(got[7])<<14 | int(got[8])<<7 | int(got[9])
	if !bytes.Equal(got[10+size:], audio) {
		t.Fatal("HTTP-decrypted audio mismatch")
	}

	// decrypt again: skipped (count 0, skipped list populated)
	_, v = do("POST", "/api/decrypt", `{"files":["http.ncm"]}`)
	m = asMap(v)
	if int(m["count"].(float64)) != 0 {
		t.Fatalf("second decrypt should skip: %v", m)
	}
	if sk, ok := m["skipped"].([]interface{}); !ok || len(sk) != 1 {
		t.Fatalf("expected skipped list: %v", m)
	}

	// clean: source deleted (DB-based check with metadata-named output)
	code, v = do("POST", "/api/clean", `{"files":["http.ncm"]}`)
	m = asMap(v)
	if code != 200 || int(m["deleted"].(float64)) != 1 {
		t.Fatalf("clean: %d %v", code, m)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "http.ncm")); !os.IsNotExist(err) {
		t.Fatal("source file should be gone after clean")
	}

	// list: now empty
	_, v = do("GET", "/api/list", "")
	if len(asList(v)) != 0 {
		t.Fatalf("list after clean: %v", v)
	}
}

// ---------------------------------------------------------------------------
// Combination tests: sequences of operations that are each fine in isolation
// but must stay correct when chained (upload→decrypt→clean→re-upload,
// concurrent uploads of the same name, SSE isolation between users, etc.)
// ---------------------------------------------------------------------------

func startServerMode(t *testing.T) (*server, *httptest.Server, string, string) {
	t.Helper()
	dir := t.TempDir()
	// Deliberately include a "users" segment in the server dir: the old
	// path-derived username extraction would mis-identify users here.
	serverDir := filepath.Join(dir, "users", "ncm-server")
	s := newServer("", "", 2, 0, "127.0.0.1", MODE_SERVER, serverDir)
	s.pool.start()
	t.Cleanup(s.pool.stop)
	ts := httptest.NewServer(buildMux(s))
	t.Cleanup(ts.Close)
	return s, ts, serverDir, dir
}

func apiDo(t *testing.T, ts *httptest.Server, method, path, body, token string) (int, interface{}) {
	t.Helper()
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m interface{}
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func registerAndLogin(t *testing.T, ts *httptest.Server, user, pass string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	code, v := apiDo(t, ts, "POST", "/api/register", string(body), "")
	if code != 200 {
		t.Fatalf("register %s: %d %v", user, code, v)
	}
	code, v = apiDo(t, ts, "POST", "/api/login", string(body), "")
	m := v.(map[string]interface{})
	if code != 200 || m["token"] == nil {
		t.Fatalf("login %s: %d %v", user, code, v)
	}
	return m["token"].(string)
}

// multipartUpload uploads content as multipart/form-data (the format the
// server's /api/upload expects).
func multipartUpload(t *testing.T, ts *httptest.Server, token, filename string, content []byte) map[string]interface{} {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, err := w.CreateFormFile("files", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatal(err)
	}
	w.Close()
	req, err := http.NewRequest("POST", ts.URL+"/api/upload", &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&m)
	return m
}

// TestUploadDecryptCleanCycle chains upload → decrypt → clean → re-upload →
// decrypt and checks the DB/hash-cache state stays consistent throughout.
func TestUploadDecryptCleanCycle(t *testing.T) {
	_, ts, serverDir, _ := startServerMode(t)
	tok := registerAndLogin(t, ts, "cycle", "pass1234")

	audio := fakeMP3Audio(20_000)
	ncm := buildNCM(t, []byte("cycle-key-12345678"), audio,
		`{"musicName":"Cycle Song","artist":[["Cycle Artist",1]],"format":"mp3"}`, nil)

	// upload
	up := multipartUpload(t, ts, tok, "cycle.ncm", ncm)
	if int(up["count"].(float64)) != 1 {
		t.Fatalf("upload: %v", up)
	}

	// decrypt → wait decrypted → clean
	code, v := apiDo(t, ts, "POST", "/api/decrypt", `{"files":["cycle.ncm"]}`, tok)
	if code != 200 || int(v.(map[string]interface{})["count"].(float64)) != 1 {
		t.Fatalf("decrypt: %d %v", code, v)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_, v = apiDo(t, ts, "GET", "/api/list", "", tok)
		if len(v.([]interface{})) == 1 && v.([]interface{})[0].(map[string]interface{})["decrypted"] == true {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	code, v = apiDo(t, ts, "POST", "/api/clean", `{"files":["cycle.ncm"]}`, tok)
	if code != 200 || int(v.(map[string]interface{})["deleted"].(float64)) != 1 {
		t.Fatalf("clean: %d %v", code, v)
	}
	// DB must be empty after clean
	db := loadDecryptDB(filepath.Join(serverDir, "users", "cycle", "output"))
	if len(db) != 0 {
		t.Fatalf("DB not empty after clean: %d entries", len(db))
	}

	// re-upload the same content → must be treated as new (not "exists")
	up = multipartUpload(t, ts, tok, "cycle.ncm", ncm)
	if int(up["count"].(float64)) != 1 {
		t.Fatalf("re-upload should succeed after clean: %v", up)
	}
	// and decrypt works again
	code, v = apiDo(t, ts, "POST", "/api/decrypt", `{"files":["cycle.ncm"]}`, tok)
	if code != 200 || int(v.(map[string]interface{})["count"].(float64)) != 1 {
		t.Fatalf("re-decrypt: %d %v", code, v)
	}
}

// TestConcurrentSameNameUpload races two uploads of the same filename and
// verifies the surviving file is never a byte-interleaved corruption.
func TestConcurrentSameNameUpload(t *testing.T) {
	s, ts, serverDir, _ := startServerMode(t)
	_ = s
	tok := registerAndLogin(t, ts, "racer", "pass1234")

	contentA := bytes.Repeat([]byte{0x41}, 100_000) // "AAAA..."
	contentB := bytes.Repeat([]byte{0x42}, 100_000) // "BBBB..."
	upload := func(content []byte) map[string]interface{} {
		return multipartUpload(t, ts, tok, "race.ncm", content)
	}
	var wg sync.WaitGroup
	results := make([]map[string]interface{}, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i == 0 {
				results[i] = upload(contentA)
			} else {
				results[i] = upload(contentB)
			}
		}(i)
	}
	wg.Wait()

	// One must win ("uploaded"), the other reports "exists".
	actions := map[string]int{}
	for _, r := range results {
		files, ok := r["files"].([]interface{})
		if !ok {
			t.Fatalf("upload response missing files: %v", r)
		}
		for _, f := range files {
			actions[f.(map[string]interface{})["action"].(string)]++
		}
	}
	if actions["uploaded"] != 1 || actions["exists"] != 1 {
		t.Fatalf("expected 1 uploaded + 1 exists, got %v", actions)
	}
	// The surviving file must be exactly one of the two payloads.
	got, err := os.ReadFile(filepath.Join(serverDir, "users", "racer", "data", "race.ncm"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, contentA) && !bytes.Equal(got, contentB) {
		t.Fatalf("file corrupted by concurrent upload: %d bytes, neither payload", len(got))
	}
}

// TestSSEIsolationBetweenUsers verifies decrypt progress events only reach the
// owning user, even when the server dir path contains a "users" segment.
func TestSSEIsolationBetweenUsers(t *testing.T) {
	_, ts, serverDir, _ := startServerMode(t)
	tokA := registerAndLogin(t, ts, "alice", "pass1234")
	tokB := registerAndLogin(t, ts, "bob", "pass1234")

	// subscribe both users to /api/events
	sub := func(token string) (io.ReadCloser, chan string) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/events", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("events status: %d", resp.StatusCode)
		}
		events := make(chan string, 32)
		go func() {
			sc := bufio.NewReader(resp.Body)
			var lines []string
			for {
				line, err := sc.ReadString('\n')
				if err != nil {
					close(events)
					return
				}
				if strings.HasPrefix(line, "event: ") {
					lines = []string{}
				} else if strings.HasPrefix(line, "data: ") {
					lines = append(lines, strings.TrimPrefix(line, "data: "))
				} else if line == "\n" && len(lines) > 0 {
					events <- strings.Join(lines, "\n")
					lines = nil
				}
			}
		}()
		return resp.Body, events
	}
	bodyA, evA := sub(tokA)
	defer bodyA.Close()
	bodyB, evB := sub(tokB)
	defer bodyB.Close()

	// alice uploads + decrypts
	audio := fakeMP3Audio(10_000)
	ncm := buildNCM(t, []byte("sse-key-123456789"), audio,
		`{"musicName":"SSE Song","artist":[["SSE Artist",1]],"format":"mp3"}`, nil)
	up := multipartUpload(t, ts, tokA, "sse.ncm", ncm)
	if int(up["count"].(float64)) != 1 {
		t.Fatalf("upload: %v", up)
	}
	code, v := apiDo(t, ts, "POST", "/api/decrypt", `{"files":["sse.ncm"]}`, tokA)
	if code != 200 || int(v.(map[string]interface{})["count"].(float64)) != 1 {
		t.Fatalf("decrypt: %d %v", code, v)
	}

	// alice must eventually see the complete event (earlier events are
	// progress updates); bob must never see any of them.
	completeAt := time.Now().Add(10 * time.Second)
	sawComplete := false
	for time.Now().Before(completeAt) {
		select {
		case ev := <-evA:
			if strings.Contains(ev, `"state":"complete"`) {
				sawComplete = true
			}
		case ev := <-evB:
			t.Fatalf("bob received alice's event: %s", ev)
		case <-time.After(100 * time.Millisecond):
		}
		if sawComplete {
			break
		}
	}
	if !sawComplete {
		t.Fatal("alice never received the complete event")
	}

	// output must exist in alice's sandbox
	outName := "SSE Artist - SSE Song.mp3"
	if _, err := os.Stat(filepath.Join(serverDir, "users", "alice", "output", outName)); err != nil {
		t.Fatalf("alice output missing: %v", err)
	}
}

// TestUploadThenRenameThenDelete chains mkdir → mv → rm in the sandbox.
func TestUploadThenRenameThenDelete(t *testing.T) {
	_, ts, serverDir, _ := startServerMode(t)
	tok := registerAndLogin(t, ts, "mover", "pass1234")

	ncm := buildNCM(t, []byte("mv-key-1234567890"), fakeMP3Audio(5000),
		`{"musicName":"M","artist":[["A",1]],"format":"mp3"}`, nil)
	up := multipartUpload(t, ts, tok, "mv.ncm", ncm)
	if int(up["count"].(float64)) != 1 {
		t.Fatalf("upload: %v", up)
	}

	// mkdir /data/sub
	code, v := apiDo(t, ts, "POST", "/api/mkdir", `{"path":"/data/sub"}`, tok)
	if code != 200 {
		t.Fatalf("mkdir: %d %v", code, v)
	}
	// mv /data/mv.ncm → /data/sub/mv.ncm
	code, v = apiDo(t, ts, "POST", "/api/mv", `{"from":"/data/mv.ncm","to":"/data/sub/mv.ncm"}`, tok)
	if code != 200 {
		t.Fatalf("mv: %d %v", code, v)
	}
	if _, err := os.Stat(filepath.Join(serverDir, "users", "mover", "data", "sub", "mv.ncm")); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}
	// ls /data/sub shows it
	code, v = apiDo(t, ts, "GET", "/api/ls?path=/data/sub", "", tok)
	if code != 200 || len(v.(map[string]interface{})["items"].([]interface{})) != 1 {
		t.Fatalf("ls after mv: %d %v", code, v)
	}
	// rm the directory recursively
	code, v = apiDo(t, ts, "POST", "/api/rm", `{"path":"/data/sub","recursive":true}`, tok)
	if code != 200 {
		t.Fatalf("rm: %d %v", code, v)
	}
	if _, err := os.Stat(filepath.Join(serverDir, "users", "mover", "data", "sub")); !os.IsNotExist(err) {
		t.Fatal("sub dir should be gone")
	}
	// mv a non-existent file → clean error, not a crash
	code, v = apiDo(t, ts, "POST", "/api/mv", `{"from":"/data/nope.ncm","to":"/data/sub/x.ncm"}`, tok)
	if code != 200 {
		t.Fatalf("mv missing should still be handled: %d", code)
	}
	if m := v.(map[string]interface{}); m["error"] == nil {
		t.Fatalf("expected error for missing source: %v", v)
	}
}

// ---------------------------------------------------------------------------
// Meta parsing
// ---------------------------------------------------------------------------

func TestParseSongMeta(t *testing.T) {
	m := parseSongMeta([]byte(`{"musicName":"N","artist":[["A",1]],"album":"Al","format":"mp3","bitrate":1,"duration":2}`))
	if m == nil || m.MusicName != "N" || m.Artist != "A" || m.Album != "Al" {
		t.Fatalf("unexpected meta: %+v", m)
	}
	if got := m.displayName(); got != "A - N" {
		t.Fatalf("displayName = %q", got)
	}
	// String artist form
	m2 := parseSongMeta([]byte(`{"musicName":"N","artist":"Plain"}`))
	if m2 == nil || m2.Artist != "Plain" {
		t.Fatalf("unexpected string-artist meta: %+v", m2)
	}
}
