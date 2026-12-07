package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math/rand"
	"testing"
)

func TestGCMACPKMRFC8645(t *testing.T) {
	key := make([]byte, 16)
	aead, err := NewGCMACPKMWith(aes.NewCipher, key, 32, 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	if aead.NonceSize() != 12 || aead.Overhead() != 16 {
		t.Fatalf("NonceSize = %d, Overhead = %d", aead.NonceSize(), aead.Overhead())
	}

	nonce := make([]byte, 12)
	ad := mustHex("112233")
	pt := make([]byte, 48)
	sealed := aead.Seal(nil, nonce, pt, ad)

	want := mustHex("0388dace60b6a392f328c2b971b2fe78" +
		"f795aaab494b5923f7fd89ff948bc1e0" +
		"d6b31246e9ce9ff13ab3427ee89196ad" +
		"b00f155a60a36551868b53a2a41b7b66")
	expectHex(t, "Seal", sealed, hx(want))

	back, err := aead.Open(nil, nonce, sealed, ad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, pt) {
		t.Fatalf("Open = %x, want %x", back, pt)
	}

	// Check the intermediate GHASH value from the RFC.
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var h [16]byte
	block.Encrypt(h[:], make([]byte, 16))
	s := ghash(h[:], ad, want[:48])
	expectHex(t, "GHASH", s[:], "e8ede9949add5530b0f44ef500fc3e3c")

	// The first two blocks use K^1 and the third uses K^2.
	k2, err := ACPKM(block, key)
	if err != nil {
		t.Fatal(err)
	}
	expectHex(t, "K2", k2, "151a9fb0b6acc5976afb5031d1dec841")
}

func TestGCMACPKMRoundTrip(t *testing.T) {
	aead, err := NewGCMACPKM(gostKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(21))
	for _, nonceSize := range []int{8, 9, 10, 11, 12} {
		a, err := NewGCMACPKMWith(NewCipher, gostKey, 32, nonceSize, 16)
		if err != nil {
			t.Fatalf("nonce size %d: %v", nonceSize, err)
		}
		for i := 0; i < 10; i++ {
			nonce := randBytes(r, nonceSize)
			ad := randBytes(r, r.Intn(40))
			pt := randBytes(r, r.Intn(200))
			sealed := a.Seal(nil, nonce, pt, ad)
			back, err := a.Open(nil, nonce, sealed, ad)
			if err != nil {
				t.Fatalf("nonce size %d: Open: %v", nonceSize, err)
			}
			if !bytes.Equal(back, pt) {
				t.Fatalf("nonce size %d: Open = %x, want %x", nonceSize, back, pt)
			}
		}
	}

	// Default constructor works too.
	nonce := randBytes(r, aead.NonceSize())
	pt := randBytes(r, 77)
	sealed := aead.Seal(nil, nonce, pt, nil)
	if _, err := aead.Open(nil, nonce, sealed, nil); err != nil {
		t.Fatal(err)
	}
}

func TestGCMACPKMTamper(t *testing.T) {
	aead, err := NewGCMACPKM(gostKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	nonce := mustHex("0102030405060708090a0b0c")
	ad := []byte("header")
	pt := []byte("secret message")
	sealed := aead.Seal(nil, nonce, pt, ad)

	for i := range sealed {
		bad := append([]byte(nil), sealed...)
		bad[i] ^= 1
		if _, err := aead.Open(nil, nonce, bad, ad); !errors.Is(err, ErrGCMACPKMOpen) {
			t.Fatalf("tampered byte %d accepted (err = %v)", i, err)
		}
	}

	if _, err := aead.Open(nil, nonce, sealed, []byte("other")); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Fatalf("wrong AAD accepted (err = %v)", err)
	}
	if _, err := aead.Open(nil, nonce, sealed[:len(sealed)-1], ad); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Fatalf("truncated tag accepted (err = %v)", err)
	}
}

func TestGCMACPKMEmptyAndAppend(t *testing.T) {
	aead, err := NewGCMACPKM(gostKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())

	sealed := aead.Seal(nil, nonce, nil, nil)
	if len(sealed) != aead.Overhead() {
		t.Fatalf("empty Seal length = %d, want %d", len(sealed), aead.Overhead())
	}
	back, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 0 {
		t.Fatalf("empty Open = %x", back)
	}

	prefix := []byte("prefix")
	out := aead.Seal(prefix, nonce, []byte("data"), []byte("aad"))
	if !bytes.Equal(out[:len(prefix)], prefix) {
		t.Fatalf("Seal did not preserve dst prefix: %x", out)
	}
	pt, err := aead.Open(nil, nonce, out[len(prefix):], []byte("aad"))
	if err != nil || !bytes.Equal(pt, []byte("data")) {
		t.Fatalf("Open = (%x, %v)", pt, err)
	}

	// In-place: dst and plaintext share storage.
	buf := append([]byte(nil), []byte("in-place data")...)
	ct := aead.Seal(buf[:0], nonce, buf, []byte("aad"))
	pt, err = aead.Open(ct[:0], nonce, ct, []byte("aad"))
	if err != nil || !bytes.Equal(pt, []byte("in-place data")) {
		t.Fatalf("in-place Open = (%x, %v)", pt, err)
	}
}

func TestGCMACPKMConstantTimeCipher(t *testing.T) {
	a, err := NewGCMACPKMWith(NewCipher, gostKey, 32, 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewGCMACPKMWith(NewCipherConstantTime, gostKey, 32, 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce := mustHex("0102030405060708090a0b0c")
	ad := []byte("header")
	pt := []byte("the quick brown fox jumps over the lazy dog")
	x := a.Seal(nil, nonce, pt, ad)
	y := b.Seal(nil, nonce, pt, ad)
	if !bytes.Equal(x, y) {
		t.Fatalf("constant-time cipher produced %x, want %x", y, x)
	}
}

func TestGCMACPKMErrors(t *testing.T) {
	key := make([]byte, 16)

	for _, tc := range []struct {
		name      string
		newBlock  func([]byte) (cipher.Block, error)
		key       []byte
		section   int
		nonceSize int
		tagSize   int
	}{
		{"nil constructor", nil, key, 32, 12, 16},
		{"empty key", aes.NewCipher, nil, 32, 12, 16},
		{"bad block size", func([]byte) (cipher.Block, error) { return fakeBlock{8}, nil }, key, 16, 8, 8},
		{"zero section", aes.NewCipher, key, 0, 12, 16},
		{"odd section", aes.NewCipher, key, 17, 12, 16},
		{"short nonce", aes.NewCipher, key, 32, 7, 16},
		{"long nonce", aes.NewCipher, key, 32, 13, 16},
		{"short tag", aes.NewCipher, key, 32, 12, 3},
		{"long tag", aes.NewCipher, key, 32, 12, 17},
	} {
		if _, err := NewGCMACPKMWith(tc.newBlock, tc.key, tc.section, tc.nonceSize, tc.tagSize); err == nil {
			t.Errorf("%s: constructor succeeded", tc.name)
		}
	}

	if _, err := NewGCMACPKMWith(func([]byte) (cipher.Block, error) { return nil, nil }, key, 32, 12, 16); err == nil {
		t.Error("nil block from constructor accepted")
	}

	aead, err := NewGCMACPKM(gostKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "wrong nonce size", func() {
		aead.Seal(nil, make([]byte, 11), nil, nil)
	})
	mustPanic(t, "wrong nonce size on Open", func() {
		_, _ = aead.Open(nil, make([]byte, 13), nil, nil)
	})

	// Open with a ciphertext shorter than the tag.
	if _, err := aead.Open(nil, make([]byte, 12), make([]byte, 15), nil); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Errorf("short ciphertext: err = %v, want ErrGCMACPKMOpen", err)
	}
}

func TestGCMACPKMInternalSizeChecks(t *testing.T) {
	g := &gcmACPKM{blockSize: 16, nonceSize: 12}
	max := g.maxBytes()
	if uint64(int(max)) != max {
		t.Skip("int is too small for the size check")
	}

	mustPanic(t, "Seal input too large", func() { g.checkSizesSeal(int(max), 0) })
	mustPanic(t, "Seal sum too large", func() {
		g.checkSizesSeal(int(max/2)+1, int(max/2)+1)
	})
	g.checkSizesSeal(1, 1)

	if err := g.checkSizesOpen(int(max), 0); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Errorf("checkSizesOpen(max, 0) = %v, want ErrGCMACPKMOpen", err)
	}
	if err := g.checkSizesOpen(int(max/2)+1, int(max/2)+1); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Errorf("checkSizesOpen(max/2+1, max/2+1) = %v, want ErrGCMACPKMOpen", err)
	}
	if err := g.checkSizesOpen(1, 1); err != nil {
		t.Errorf("checkSizesOpen(1, 1) = %v", err)
	}
}

func TestGCMACPKMOpenSizeCheck(t *testing.T) {
	g := &gcmACPKM{blockSize: 2, nonceSize: 1, tagSize: 1}
	if _, err := g.Open(nil, []byte{0}, make([]byte, 300), nil); !errors.Is(err, ErrGCMACPKMOpen) {
		t.Errorf("Open oversized = %v, want ErrGCMACPKMOpen", err)
	}
}

func TestGCMACPKMReKeyErrors(t *testing.T) {
	boom := errors.New("boom")
	calls := 0
	failing := func(key []byte) (cipher.Block, error) {
		calls++
		if calls > 1 {
			return nil, boom
		}
		return NewCipher(key)
	}
	a, err := NewGCMACPKMWith(failing, gostKey, 32, 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "re-key error", func() {
		a.Seal(nil, make([]byte, 12), make([]byte, 33), nil)
	})

	calls = 0
	nilBlock := func(key []byte) (cipher.Block, error) {
		calls++
		if calls > 1 {
			return nil, nil
		}
		return NewCipher(key)
	}
	b, err := NewGCMACPKMWith(nilBlock, gostKey, 32, 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "nil re-key block", func() {
		b.Seal(nil, make([]byte, 12), make([]byte, 33), nil)
	})

	// ACPKM itself fails when the section cipher has an unusable block size.
	g := &gcmACPKM{
		block:         fakeBlock{0},
		key:           []byte{1},
		blockSize:     16,
		sectionBlocks: 1,
		nonceSize:     12,
		newBlock:      NewCipher,
	}
	mustPanic(t, "ACPKM error", func() {
		g.gctr(make([]byte, 16), make([]byte, 32))
	})
}

func TestGCMACPKMConstructorError(t *testing.T) {
	boom := errors.New("boom")
	_, err := NewGCMACPKMWith(func([]byte) (cipher.Block, error) {
		return nil, boom
	}, gostKey, 32, 12, 16)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
}

func TestGCMACPKMReference(t *testing.T) {
	// Cross-check the optimized gcmMul against a straightforward bit-by-bit
	// implementation.
	r := rand.New(rand.NewSource(23))
	for i := 0; i < 100; i++ {
		var x, y, got [16]byte
		copy(x[:], randBytes(r, 16))
		copy(y[:], randBytes(r, 16))
		gcmMul(&got, &x, &y)
		if want := refGCMul(x, y); got != want {
			t.Fatalf("gcmMul(%x, %x) = %x, want %x", x, y, got, want)
		}
	}
}

func refGCMul(x, y [16]byte) [16]byte {
	var z, v [16]byte
	v = y
	for i := 0; i < 128; i++ {
		if (x[i/8]>>(7-uint(i%8)))&1 != 0 {
			for j := range z {
				z[j] ^= v[j]
			}
		}
		lsb := v[15] & 1
		for j := 15; j > 0; j-- {
			v[j] = (v[j] >> 1) | (v[j-1] << 7)
		}
		v[0] >>= 1
		if lsb != 0 {
			v[0] ^= 0xe1
		}
	}
	return z
}

func BenchmarkGCMACPKMSeal1K(b *testing.B) {
	aead, _ := NewGCMACPKM(gostKey, 32)
	nonce := make([]byte, aead.NonceSize())
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		_ = aead.Seal(nil, nonce, buf, nil)
	}
}
