package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"math/rand"
	"strings"
	"testing"
)

// Тестовые векторы из ГОСТ Р 34.13-2015, приложение A (Kuznyechik), в том
// виде, в каком они воспроизводятся в наборе тестов PyGOST.
var (
	gostKey   = mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	gostPlain = mustHex("1122334455667700ffeeddccbbaa9988" +
		"00112233445566778899aabbcceeff0a" +
		"112233445566778899aabbcceeff0a00" +
		"2233445566778899aabbcceeff0a0011")
	gostIV = mustHex("1234567890abcef0a1b2c3d4e5f0011223344556677889901213141516171819")

	gostECB = mustHex("7f679d90bebc24305a468d42b9d4edcd" +
		"b429912c6e0032f9285452d76718d08b" +
		"f0ca33549d247ceef3f5a5313bd4b157" +
		"d0b09ccde830b9eb3a02c4c5aa8ada98")
	gostCTR = mustHex("f195d8bec10ed1dbd57b5fa240bda1b8" +
		"85eee733f6a13e5df33ce4b33c45dee4" +
		"a5eae88be6356ed3d5e877f13564a3a5" +
		"cb91fab1f20cbab6d1c6d15820bdba73")
	gostOFB = mustHex("81800a59b1842b24ff1f795e897abd95" +
		"ed5b47a7048cfab48fb521369d9326bf" +
		"66a257ac3ca0b8b1c80fe7fc10288a13" +
		"203ebbc066138660a0292243f6903150")
	gostCBC = mustHex("689972d4a085fa4d90e52e3d6d7dcc27" +
		"2826e661b478eca6af1e8e448d5ea5ac" +
		"fe7babf1e91999e85640e8b0f49d90d0" +
		"167688065a895c631a2d9a1560b63970")
	gostCFB = mustHex("81800a59b1842b24ff1f795e897abd95" +
		"ed5b47a7048cfab48fb521369d9326bf" +
		"79f2a8eb5cc68d38842d264e97a238b5" +
		"4ffebecd4e922de6c75bd9dd44fbf4d1")
)

func TestGOSTECB(t *testing.T) {
	block := newCipher(t, gostKey)

	enc, err := NewECBEncrypter(block)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(gostPlain))
	enc.CryptBlocks(ct, gostPlain)
	expectHex(t, "ECB ciphertext", ct, hx(gostECB))

	dec, err := NewECBDecrypter(block)
	if err != nil {
		t.Fatal(err)
	}
	pt := make([]byte, len(ct))
	dec.CryptBlocks(pt, ct)
	expectHex(t, "ECB plaintext", pt, hx(gostPlain))
}

func TestGOSTCTRVector(t *testing.T) {
	stream, err := NewCTR(newCipher(t, gostKey), gostIV[:8])
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(gostPlain))
	stream.XORKeyStream(ct, gostPlain)
	expectHex(t, "CTR ciphertext", ct, hx(gostCTR))
}

func TestGOSTCBCVector(t *testing.T) {
	block := newCipher(t, gostKey)

	enc, err := NewCBCEncrypter(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(gostPlain))
	enc.CryptBlocks(ct, gostPlain)
	expectHex(t, "CBC ciphertext", ct, hx(gostCBC))

	dec, err := NewCBCDecrypter(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	pt := make([]byte, len(ct))
	dec.CryptBlocks(pt, ct)
	expectHex(t, "CBC plaintext", pt, hx(gostPlain))
}

func TestGOSTCFBVector(t *testing.T) {
	block := newCipher(t, gostKey)

	enc, err := NewCFBEncrypter(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(gostPlain))
	enc.XORKeyStream(ct, gostPlain)
	expectHex(t, "CFB ciphertext", ct, hx(gostCFB))

	dec, err := NewCFBDecrypter(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	pt := make([]byte, len(ct))
	dec.XORKeyStream(pt, ct)
	expectHex(t, "CFB plaintext", pt, hx(gostPlain))
}

func TestGOSTOFBVector(t *testing.T) {
	block := newCipher(t, gostKey)
	stream, err := NewOFB(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(gostPlain))
	stream.XORKeyStream(ct, gostPlain)
	expectHex(t, "OFB ciphertext", ct, hx(gostOFB))

	stream, err = NewOFB(block, gostIV)
	if err != nil {
		t.Fatal(err)
	}
	pt := make([]byte, len(ct))
	stream.XORKeyStream(pt, ct)
	expectHex(t, "OFB plaintext", pt, hx(gostPlain))
}

func TestGOSTModesMatchCryptoCipher(t *testing.T) {
	key := mustHex("000102030405060708090a0b0c0d0e0f")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := mustHex("101112131415161718191a1b1c1d1e1f")
	msg := mustHex("00112233445566778899aabbccddeeff" +
		"ffeeddccbbaa99887766554433221100" +
		"0123456789abcdeffedcba9876543210")

	t.Run("CBC", func(t *testing.T) {
		want := make([]byte, len(msg))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(want, msg)

		enc, err := NewCBCEncrypter(block, iv)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		enc.CryptBlocks(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("CBC = %x, want %x", got, want)
		}

		dec, err := NewCBCDecrypter(block, iv)
		if err != nil {
			t.Fatal(err)
		}
		back := make([]byte, len(want))
		dec.CryptBlocks(back, want)
		if !bytes.Equal(back, msg) {
			t.Fatalf("CBC decrypt = %x, want %x", back, msg)
		}
	})

	t.Run("CFB", func(t *testing.T) {
		want := make([]byte, len(msg))
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(want, msg)

		enc, err := NewCFBEncrypter(block, iv)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		enc.XORKeyStream(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("CFB = %x, want %x", got, want)
		}

		dec, err := NewCFBDecrypter(block, iv)
		if err != nil {
			t.Fatal(err)
		}
		back := make([]byte, len(want))
		dec.XORKeyStream(back, want)
		if !bytes.Equal(back, msg) {
			t.Fatalf("CFB decrypt = %x, want %x", back, msg)
		}
	})

	t.Run("OFB", func(t *testing.T) {
		want := make([]byte, len(msg))
		cipher.NewOFB(block, iv).XORKeyStream(want, msg)

		stream, err := NewOFB(block, iv)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		stream.XORKeyStream(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("OFB = %x, want %x", got, want)
		}
	})
}

func TestGOSTModesReference(t *testing.T) {
	r := rand.New(rand.NewSource(42))
	for _, n := range []int{8, 16} {
		var block cipher.Block
		var err error
		if n == 8 {
			block, err = des.NewCipher(randBytes(r, 8))
			if err != nil {
				t.Fatal(err)
			}
		} else {
			block, err = aes.NewCipher(randBytes(r, 16))
			if err != nil {
				t.Fatal(err)
			}
		}

		for iter := 0; iter < 20; iter++ {
			iv := randBytes(r, n*(1+r.Intn(3)))
			msg := randBytes(r, r.Intn(5*n))

			enc, err := NewCBCEncrypter(block, iv)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg)-len(msg)%n)
			enc.CryptBlocks(got, msg[:len(got)])
			if want := refCBC(block, iv, msg[:len(got)], false); !bytes.Equal(got, want) {
				t.Fatalf("CBC n=%d: %x, want %x", n, got, want)
			}

			cfbEnc, err := NewCFBEncrypter(block, iv)
			if err != nil {
				t.Fatal(err)
			}
			cfb := make([]byte, len(msg))
			cfbEnc.XORKeyStream(cfb, msg)
			if want := refCFB(block, iv, msg, false); !bytes.Equal(cfb, want) {
				t.Fatalf("CFB n=%d: %x, want %x", n, cfb, want)
			}

			cfbDec, err := NewCFBDecrypter(block, iv)
			if err != nil {
				t.Fatal(err)
			}
			back := make([]byte, len(cfb))
			cfbDec.XORKeyStream(back, cfb)
			if !bytes.Equal(back, msg) {
				t.Fatalf("CFB decrypt n=%d: %x, want %x", n, back, msg)
			}

			ofb, err := NewOFB(block, iv)
			if err != nil {
				t.Fatal(err)
			}
			stream := make([]byte, len(msg))
			ofb.XORKeyStream(stream, msg)
			if want := refOFB(block, iv, msg); !bytes.Equal(stream, want) {
				t.Fatalf("OFB n=%d: %x, want %x", n, stream, want)
			}
		}
	}
}

func TestGOSTModesSplitAndInPlace(t *testing.T) {
	block := newCipher(t, gostKey)
	iv := gostIV
	msg := randBytes(rand.New(rand.NewSource(7)), 5*BlockSize+7)

	// CFB, разбитый на неравные фрагменты, должен совпадать с одним вызовом.
	whole, err := NewCFBEncrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(msg))
	whole.XORKeyStream(want, msg)

	split, err := NewCFBEncrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	for off, step := 0, 1; off < len(msg); step++ {
		end := off + step
		if end > len(msg) {
			end = len(msg)
		}
		split.XORKeyStream(got[off:end], msg[off:end])
		off = end
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("split CFB = %x, want %x", got, want)
	}

	// Расшифрование CFB на месте.
	buf := append([]byte(nil), want...)
	dec, err := NewCFBDecrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	dec.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, msg) {
		t.Fatalf("in-place CFB = %x, want %x", buf, msg)
	}

	// Расшифрование CBC на месте.
	ct := make([]byte, len(gostPlain))
	enc, err := NewCBCEncrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	enc.CryptBlocks(ct, gostPlain)
	cbcDec, err := NewCBCDecrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	cbcDec.CryptBlocks(ct, ct)
	if !bytes.Equal(ct, gostPlain) {
		t.Fatalf("in-place CBC = %x, want %x", ct, gostPlain)
	}
}

func TestGOSTModesErrors(t *testing.T) {
	block := newCipher(t, gostKey)

	for _, n := range []int{0, 1, 15, 17} {
		if _, err := NewCBCEncrypter(block, make([]byte, n)); !errors.As(err, new(IVSizeError)) {
			t.Errorf("CBC IV size %d: err = %v, want IVSizeError", n, err)
		}
		// CFB принимает любой регистр m >= n.
		if _, err := NewCFBEncrypter(block, make([]byte, n)); n < BlockSize && !errors.As(err, new(IVSizeError)) {
			t.Errorf("CFB IV size %d: err = %v, want IVSizeError", n, err)
		}
		if _, err := NewOFB(block, make([]byte, n)); !errors.As(err, new(IVSizeError)) {
			t.Errorf("OFB IV size %d: err = %v, want IVSizeError", n, err)
		}
	}

	if _, err := NewECBEncrypter(nil); err == nil {
		t.Error("NewECBEncrypter(nil) succeeded")
	}
	if _, err := NewCBCEncrypter(nil, make([]byte, 16)); err == nil {
		t.Error("NewCBCEncrypter(nil, ...) succeeded")
	}
	if _, err := NewCFBEncrypter(nil, make([]byte, 16)); err == nil {
		t.Error("NewCFBEncrypter(nil, ...) succeeded")
	}
	if _, err := NewOFB(nil, make([]byte, 16)); err == nil {
		t.Error("NewOFB(nil, ...) succeeded")
	}
	if _, err := NewECBEncrypter(fakeBlock{0}); err == nil {
		t.Error("NewECBEncrypter(block size 0) succeeded")
	}
	if _, err := NewCBCEncrypter(fakeBlock{0}, nil); err == nil {
		t.Error("NewCBCEncrypter(block size 0) succeeded")
	}
	if _, err := NewCFBEncrypter(fakeBlock{0}, nil); err == nil {
		t.Error("NewCFBEncrypter(block size 0) succeeded")
	}
	if got := (IVSizeError(3)).Error(); !strings.Contains(got, "3") {
		t.Errorf("IVSizeError.Error() = %q", got)
	}

	ecb, err := NewECBEncrypter(block)
	if err != nil {
		t.Fatal(err)
	}
	if ecb.BlockSize() != BlockSize {
		t.Errorf("ECB BlockSize = %d", ecb.BlockSize())
	}
	cbc, err := NewCBCEncrypter(block, make([]byte, BlockSize))
	if err != nil {
		t.Fatal(err)
	}
	if cbc.BlockSize() != BlockSize {
		t.Errorf("CBC BlockSize = %d", cbc.BlockSize())
	}

	enc, err := NewCBCEncrypter(block, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "CBC partial block", func() {
		enc.CryptBlocks(make([]byte, 15), make([]byte, 15))
	})
	mustPanic(t, "CBC short dst", func() {
		enc.CryptBlocks(make([]byte, 16), make([]byte, 32))
	})

	mustPanic(t, "ECB partial block", func() {
		ecb.CryptBlocks(make([]byte, 15), make([]byte, 15))
	})
	mustPanic(t, "ECB short dst", func() {
		ecb.CryptBlocks(make([]byte, 16), make([]byte, 32))
	})

	ofb, err := NewOFB(block, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "OFB short dst", func() {
		ofb.XORKeyStream(make([]byte, 1), make([]byte, 2))
	})
}

func TestPadding(t *testing.T) {
	for _, tc := range []struct {
		in   string
		size int
		want string
	}{
		{"", 16, "80000000000000000000000000000000"},
		{"0011", 16, "00118000000000000000000000000000"},
		{"00112233445566778899aabbccddeeff", 16,
			"00112233445566778899aabbccddeeff" +
				"80000000000000000000000000000000"},
	} {
		got := PadISO7816(mustHex(tc.in), tc.size)
		expectHex(t, "PadISO7816", got, tc.want)
		back, err := UnpadISO7816(got, tc.size)
		if err != nil {
			t.Fatal(err)
		}
		expectHex(t, "UnpadISO7816", back, tc.in)
	}

	if got := PadZero(mustHex("0011"), 16); !bytes.Equal(got, mustHex("00110000000000000000000000000000")) {
		t.Errorf("PadZero = %x", got)
	}
	if got := PadZero(mustHex("00112233445566778899aabbccddeeff"), 16); len(got) != 16 {
		t.Errorf("PadZero aligned length = %d", len(got))
	}
	if got := PadAuto(mustHex("00112233445566778899aabbccddeeff"), 16); len(got) != 16 {
		t.Errorf("PadAuto aligned length = %d", len(got))
	}
	if got := PadAuto(mustHex("0011"), 16); len(got) != 16 {
		t.Errorf("PadAuto length = %d", len(got))
	}

	for _, bad := range []string{
		"",
		"00",
		"000000000000000000000000000000",
		"00000000000000000000000000000000",
		"00000000000000000000000000008001",
	} {
		if _, err := UnpadISO7816(mustHex(bad), 16); !errors.Is(err, ErrInvalidPadding) {
			t.Errorf("UnpadISO7816(%q) = %v, want ErrInvalidPadding", bad, err)
		}
	}

	mustPanic(t, "PadZero block size 0", func() { PadZero(nil, 0) })
	mustPanic(t, "PadISO7816 block size 0", func() { PadISO7816(nil, 0) })
	mustPanic(t, "PadAuto block size 0", func() { PadAuto(nil, 0) })
	mustPanic(t, "UnpadISO7816 block size 0", func() { UnpadISO7816(nil, 0) })
}

func refSplit(b []byte, n int) [][]byte {
	r := make([][]byte, 0, len(b)/n)
	for len(b) >= n {
		r = append(r, append([]byte(nil), b[:n]...))
		b = b[n:]
	}
	return r
}

func refCBC(block cipher.Block, iv, pt []byte, decrypt bool) []byte {
	n := block.BlockSize()
	r := refSplit(iv, n)
	out := make([]byte, len(pt))
	for i := 0; i < len(pt); i += n {
		if decrypt {
			blk := append([]byte(nil), pt[i:i+n]...)
			block.Decrypt(out[i:i+n], blk)
			for j := 0; j < n; j++ {
				out[i+j] ^= r[0][j]
			}
			r = append(r[1:], blk)
		} else {
			x := make([]byte, n)
			for j := 0; j < n; j++ {
				x[j] = pt[i+j] ^ r[0][j]
			}
			block.Encrypt(out[i:i+n], x)
			r = append(r[1:], append([]byte(nil), out[i:i+n]...))
		}
	}
	return out
}

func refCFB(block cipher.Block, iv, pt []byte, decrypt bool) []byte {
	n := block.BlockSize()
	r := refSplit(iv, n)
	out := make([]byte, len(pt))
	for i := 0; i < len(pt); i += n {
		ks := make([]byte, n)
		block.Encrypt(ks, r[0])
		end := i + n
		if end > len(pt) {
			end = len(pt)
		}
		fb := make([]byte, n)
		for j := i; j < end; j++ {
			if decrypt {
				fb[j-i] = pt[j]
				out[j] = pt[j] ^ ks[j-i]
			} else {
				out[j] = pt[j] ^ ks[j-i]
				fb[j-i] = out[j]
			}
		}
		r = append(r[1:], fb)
	}
	return out
}

func refOFB(block cipher.Block, iv, data []byte) []byte {
	n := block.BlockSize()
	r := refSplit(iv, n)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += n {
		ks := make([]byte, n)
		block.Encrypt(ks, r[0])
		r = append(r[1:], ks)
		end := i + n
		if end > len(data) {
			end = len(data)
		}
		for j := i; j < end; j++ {
			out[j] = data[j] ^ ks[j-i]
		}
	}
	return out
}

func BenchmarkECB1K(b *testing.B) {
	block := newCipher(b, gostKey)
	mode, _ := NewECBEncrypter(block)
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		mode.CryptBlocks(buf, buf)
	}
}

func BenchmarkCBC1K(b *testing.B) {
	block := newCipher(b, gostKey)
	mode, _ := NewCBCEncrypter(block, gostIV[:BlockSize])
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		mode.CryptBlocks(buf, buf)
	}
}

func BenchmarkCFB1K(b *testing.B) {
	block := newCipher(b, gostKey)
	stream, _ := NewCFBEncrypter(block, gostIV[:BlockSize])
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		stream.XORKeyStream(buf, buf)
	}
}

func BenchmarkOFB1K(b *testing.B) {
	block := newCipher(b, gostKey)
	stream, _ := NewOFB(block, gostIV[:BlockSize])
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		stream.XORKeyStream(buf, buf)
	}
}
