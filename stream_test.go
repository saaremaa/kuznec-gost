package kuznec

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/iotest"
	"time"
)

var streamKey = bytes.Repeat([]byte{7}, KeySize)

func testData(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*7 + i>>8)
	}
	return p
}

func encrypt(t *testing.T, data []byte, o *StreamOptions) []byte {
	t.Helper()
	var out bytes.Buffer
	n, err := EncryptStream(&out, bytes.NewReader(data), streamKey, o)
	if err != nil || n != int64(out.Len()) {
		t.Fatal(n, err)
	}
	return out.Bytes()
}

// decrypt проверяет обе формы расшифрования и что они согласны.
func decrypt(t *testing.T, sealed []byte, o *StreamOptions) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	_, err := DecryptStream(&out, bytes.NewReader(sealed), streamKey, o)
	r, err2 := NewDecryptReader(bytes.NewReader(sealed), streamKey, o)
	var got []byte
	if err2 == nil {
		got, err2 = io.ReadAll(r)
	}
	if !errors.Is(err2, err) || !bytes.Equal(got, out.Bytes()) {
		t.Fatalf("DecryptStream %v (%d), reader %v (%d)", err, out.Len(), err2, len(got))
	}
	return out.Bytes(), err
}

func TestStreamRoundTrip(t *testing.T) {
	smallChunks(t, 64)
	for _, workers := range []int{0, 4} {
		o := &StreamOptions{ChunkSize: 64, Workers: workers}
		for _, size := range []int{0, 1, 63, 64, 65, 255, 256, 257, 1000, 5000} {
			data := testData(size)
			sealed := encrypt(t, data, o)
			if want := streamHeaderSize + size + (size/64+1)*streamTagSize; len(sealed) != want {
				t.Fatalf("size %d: length %d, want %d", size, len(sealed), want)
			}
			// Расшифрование не зависит от числа горутин.
			got, err := decrypt(t, sealed, &StreamOptions{Workers: 4 - workers})
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("workers %d size %d: %v", workers, size, err)
			}
			// Тот же формат через EncryptWriter, по частям.
			var out bytes.Buffer
			w, err := NewEncryptWriter(&out, streamKey, o)
			if err != nil {
				t.Fatal(err)
			}
			for p := data; len(p) > 0; {
				n := min(len(p), 37)
				if m, err := w.Write(p[:n]); m != n || err != nil {
					t.Fatal(m, err)
				}
				p = p[n:]
			}
			if err := errors.Join(w.Close(), w.Close()); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte{1}); err == nil {
				t.Fatal("write after close")
			}
			got, err = decrypt(t, out.Bytes(), o)
			if err != nil || !bytes.Equal(got, data) || out.Len() != len(sealed) {
				t.Fatalf("writer size %d: %v", size, err)
			}
		}
	}
}

// Любая обрезка и любой изменённый байт обнаруживаются.
func TestStreamTamper(t *testing.T) {
	smallChunks(t, 32)
	o := &StreamOptions{ChunkSize: 32, Workers: 2}
	data := testData(100)
	sealed := encrypt(t, data, o)
	check := func(name string, i int, bad []byte) {
		got, err := decrypt(t, bad, o)
		if err == nil {
			t.Fatalf("%s %d accepted", name, i)
		}
		if !bytes.HasPrefix(data, got) {
			t.Fatalf("%s %d: released unauthenticated data", name, i)
		}
	}
	for i := range sealed {
		check("truncated at", i, sealed[:i])
		bad := append([]byte(nil), sealed...)
		bad[i] ^= 1
		check("flipped", i, bad)
	}
	check("appended", 1, append(append([]byte(nil), sealed...), 0))
	check("appended", 48, append(append([]byte(nil), sealed...), sealed[streamHeaderSize:][:48]...))
	swapped := append([]byte(nil), sealed...)
	a, b := swapped[streamHeaderSize:][:48], swapped[streamHeaderSize+48:][:48]
	tmp := append([]byte(nil), a...)
	copy(a, b)
	copy(b, tmp)
	check("reordered", 0, swapped)
	other := encrypt(t, data, o)
	if bytes.Equal(other[8:streamHeaderSize], sealed[8:streamHeaderSize]) {
		t.Fatal("salt repeated")
	}
	check("spliced", 0, append(append([]byte(nil), sealed[:streamHeaderSize+48]...), other[streamHeaderSize+48:]...))
	if _, err := DecryptStream(io.Discard, bytes.NewReader(sealed), make([]byte, KeySize), o); err != ErrStreamAuth {
		t.Fatal("wrong key:", err)
	}
}

type failWriter struct{ left int }

var errDisk = errors.New("disk full")

func (w *failWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		return 0, errDisk
	}
	w.left -= len(p)
	return len(p), nil
}

func TestStreamErrors(t *testing.T) {
	smallChunks(t, 64)
	o := &StreamOptions{ChunkSize: 64, Workers: 2}
	data := testData(2000)
	sealed := encrypt(t, data, o)
	before := runtime.NumGoroutine()

	// Обрыв источника, в том числе io.ErrUnexpectedEOF, - не конец данных.
	for _, cause := range []error{errDisk, io.ErrUnexpectedEOF} {
		src := func(p []byte) io.Reader {
			return io.MultiReader(bytes.NewReader(p), iotest.ErrReader(cause))
		}
		var out bytes.Buffer
		if _, err := EncryptStream(&out, src(data), streamKey, o); err != cause {
			t.Fatal("encrypt:", err)
		}
		if _, err := decrypt(t, out.Bytes(), o); err == nil {
			t.Fatal("partial stream accepted")
		}
		if _, err := DecryptStream(io.Discard, src(sealed[:500]), streamKey, o); err != cause {
			t.Fatal("decrypt:", err)
		}
	}
	for _, room := range []int{0, streamHeaderSize, 700} {
		if _, err := EncryptStream(&failWriter{room}, bytes.NewReader(data), streamKey, o); err != errDisk {
			t.Fatal("encrypt write:", err)
		}
		if _, err := DecryptStream(&failWriter{room}, bytes.NewReader(sealed), streamKey, o); err != errDisk {
			t.Fatal("decrypt write:", err)
		}
		if _, err := XORCopy(&failWriter{room / 2}, bytes.NewReader(data), newTestCTR(t)); err != errDisk {
			t.Fatal("xorcopy write:", err)
		}
	}
	for i := 0; runtime.NumGoroutine() > before; i++ {
		if i > 100 {
			t.Fatal("goroutine leak")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var out bytes.Buffer
	w, err := NewEncryptWriter(&out, streamKey, o)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.CloseWithError(errDisk)
	if w.Close() != errDisk {
		t.Fatal("Close after CloseWithError")
	}
	if _, err := decrypt(t, out.Bytes(), o); err != ErrStreamTruncated {
		t.Fatal("aborted stream:", err)
	}

	for _, bad := range []*StreamOptions{{ChunkSize: -1}, {ChunkSize: MaxStreamChunkSize + 1}, {NewBlock: NewMagma}} {
		if _, err := EncryptStream(io.Discard, bytes.NewReader(data), streamKey, bad); err == nil {
			t.Fatal("bad options accepted")
		}
	}
	huge := append([]byte(nil), sealed...)
	huge[4] = 0xff
	if _, err := decrypt(t, huge, o); err != ErrStreamHeader {
		t.Fatal("huge chunk:", err)
	}
	if _, err := EncryptStream(io.Discard, bytes.NewReader(data), streamKey[:5], o); err == nil {
		t.Fatal("short key accepted")
	}
}

func newTestCTR(t *testing.T) *ctrACPKM {
	t.Helper()
	s, err := NewCTRACPKMParallel(streamKey, make([]byte, 8), 4096, 4)
	if err != nil {
		t.Fatal(err)
	}
	return s.(*ctrACPKM)
}

func TestXORCopy(t *testing.T) {
	for _, size := range []int{0, 1, 1<<20 - 1, 1 << 20, 3<<20 + 5} {
		data := testData(size)
		want := make([]byte, size)
		newTestCTR(t).XORKeyStream(want, data)
		var out bytes.Buffer
		n, err := XORCopy(&out, iotest.HalfReader(bytes.NewReader(data)), newTestCTR(t))
		if err != nil || n != int64(size) || !bytes.Equal(out.Bytes(), want) {
			t.Fatal(size, n, err)
		}
	}
	// Паника потока в горутине конвейера возвращается как ошибка.
	s := newTestCTR(t)
	s.exhausted, s.bufPos = true, len(s.buf)
	if _, err := XORCopy(io.Discard, bytes.NewReader(testData(100)), s); err != ErrMessageTooLong {
		t.Fatal(err)
	}
}

func TestStreamFiles(t *testing.T) {
	dir := t.TempDir()
	plain, enc, dec := filepath.Join(dir, "p"), filepath.Join(dir, "e"), filepath.Join(dir, "d")
	data := testData(200000)
	if err := os.WriteFile(plain, data, 0o600); err != nil {
		t.Fatal(err)
	}
	o := &StreamOptions{Workers: -1, NewBlock: NewCipherConstantTime}
	if err := EncryptFile(enc, plain, streamKey, o); err != nil {
		t.Fatal(err)
	}
	if err := DecryptFile(dec, enc, streamKey, o); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dec); !bytes.Equal(got, data) {
		t.Fatal("mismatch")
	}
	// Испорченный вход не трогает существующий результат и не оставляет мусора.
	sealed, _ := os.ReadFile(enc)
	os.WriteFile(enc, sealed[:len(sealed)-1], 0o600)
	if err := DecryptFile(dec, enc, streamKey, o); err == nil {
		t.Fatal("accepted")
	}
	if got, _ := os.ReadFile(dec); !bytes.Equal(got, data) {
		t.Fatal("destination damaged")
	}
	if list, _ := os.ReadDir(dir); len(list) != 3 {
		t.Fatal("temporary file left:", list)
	}
	// dst == src.
	if err := EncryptFile(plain, plain, streamKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := DecryptFile(plain, plain, streamKey, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(plain); !bytes.Equal(got, data) {
		t.Fatal("in place mismatch")
	}
	if DecryptFile(dec, filepath.Join(dir, "none"), streamKey, nil) == nil {
		t.Fatal("missing source")
	}
}

func BenchmarkEncryptStream(b *testing.B) {
	data := make([]byte, 8<<20)
	for name, workers := range map[string]int{"seq": 0, "par": -1} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				EncryptStream(io.Discard, bytes.NewReader(data), streamKey, &StreamOptions{Workers: workers})
			}
		})
	}
}
