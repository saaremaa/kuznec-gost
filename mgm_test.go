package kuznec

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"math/rand"
	"testing"
)

// RFC 9058, приложение A.1.1.
const (
	mgmKey1 = "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"
	mgmICN1 = "1122334455667700ffeeddccbbaa9988"
	mgmAAD1 = "" +
		"02020202020202020101010101010101" +
		"04040404040404040303030303030303" +
		"ea0505050505050505"
	mgmPlain1 = "" +
		"1122334455667700ffeeddccbbaa9988" +
		"00112233445566778899aabbcceeff0a" +
		"112233445566778899aabbcceeff0a00" +
		"2233445566778899aabbcceeff0a0011" +
		"aabbcc"
	mgmCipher1 = "" +
		"a9757b8147956e9055b8a33de89f42fc" +
		"8075d2212bf9fd5bd3f7069aadc16b39" +
		"497ab15915a6ba85936b5d0ea9f6851c" +
		"c60c14d4d3f883d0ab94420695c76deb" +
		"2c7552"
	mgmTag1 = "cf5d656f40c34f5c46e8bb0e29fcdb4c"
)

// RFC 9058, приложение A.1.2.
const (
	mgmKey2 = "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88"
	mgmICN2 = "1122334455667700ffeeddccbbaa9988"
	mgmAAD2 = "01010101010101010101010101010101"
	mgmTag2 = "7901e9ea2085cd247ed249695f9f8a85"
)

func newMGM(t testing.TB, key []byte, tagSize int) cipher.AEAD {
	t.Helper()
	block, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := NewMGM(block, tagSize)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

func TestMGMRFC9058Example1(t *testing.T) {
	key := mustHex(mgmKey1)
	nonce := mustHex(mgmICN1)
	aad := mustHex(mgmAAD1)
	pt := mustHex(mgmPlain1)
	wantCT := mustHex(mgmCipher1)
	wantTag := mustHex(mgmTag1)

	aead := newMGM(t, key, 16)
	sealed := aead.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(sealed[:len(wantCT)], wantCT) {
		t.Fatalf("ciphertext:\n got  %x\n want %x", sealed[:len(wantCT)], wantCT)
	}
	if !bytes.Equal(sealed[len(wantCT):], wantTag) {
		t.Fatalf("tag:\n got  %x\n want %x", sealed[len(wantCT):], wantTag)
	}

	back, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(back, pt) {
		t.Fatalf("plaintext:\n got  %x\n want %x", back, pt)
	}

	// Безтабличный шифр должен быть совместим с MGM.
	block, err := NewCipherConstantTime(key)
	if err != nil {
		t.Fatal(err)
	}
	aeadCT, err := NewMGM(block, 16)
	if err != nil {
		t.Fatal(err)
	}
	sealedCT := aeadCT.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(sealedCT, sealed) {
		t.Fatalf("constant-time MGM differs:\n got  %x\n want %x", sealedCT, sealed)
	}
	back, err = aeadCT.Open(nil, nonce, sealed, aad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("constant-time Open = (%x, %v)", back, err)
	}
}

func TestMGMRFC9058Example2(t *testing.T) {
	key := mustHex(mgmKey2)
	nonce := mustHex(mgmICN2)
	aad := mustHex(mgmAAD2)
	wantTag := mustHex(mgmTag2)

	aead := newMGM(t, key, 16)
	sealed := aead.Seal(nil, nonce, nil, aad)
	if !bytes.Equal(sealed, wantTag) {
		t.Fatalf("tag:\n got  %x\n want %x", sealed, wantTag)
	}

	back, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(back) != 0 {
		t.Fatalf("plaintext = %x, want empty", back)
	}
}

// TestMGMRFC9058Intermediate проверяет первые несколько значений счётчика и
// аутентификации из RFC 9058, приложение A.1.1.
func TestMGMRFC9058Intermediate(t *testing.T) {
	block := newCipher(t, mustHex(mgmKey1))
	nonce := mustHex(mgmICN1)

	// Y_1 = E_K(0^1 || ICN), затем incr_r для Y_2.
	y := append([]byte{}, nonce...)
	y[0] &= 0x7f
	block.Encrypt(y, y)
	expectHex(t, "Y_1", y, "7f679d90bebc24305a468d42b9d4edcd")
	ks := make([]byte, BlockSize)
	block.Encrypt(ks, y)
	expectHex(t, "E_K(Y_1)", ks, "b85748c512f31990aa567ef15335db74")
	incCounter(y[BlockSize/2:])
	expectHex(t, "Y_2", y, "7f679d90bebc24305a468d42b9d4edce")

	// Z_1 = E_K(1^1 || ICN), затем incr_l для Z_2.
	z := append([]byte{}, nonce...)
	z[0] |= 0x80
	block.Encrypt(z, z)
	expectHex(t, "Z_1", z, "7fc245a8586e6602a7bbdb2786bdc66f")
	h := make([]byte, BlockSize)
	block.Encrypt(h, z)
	expectHex(t, "H_1", h, "8db187d653830ea4bc446476952c300b")
	incCounter(z[:BlockSize/2])
	expectHex(t, "Z_2", z, "7fc245a8586e6603a7bbdb2786bdc66f")

	var sum [BlockSize]byte
	mul128Xor(sum[:], h, mustHex("02020202020202020101010101010101"))
	expectHex(t, "H_1 (x) A_1", sum[:], "4cf427f4adb75cf4c0da39d5ab48cf38")
}

func TestMGMEmptyPlaintextAndAAD(t *testing.T) {
	aead := newMGM(t, rfcKey, 16)
	nonce := mustHex(mgmICN1)

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Seal with empty plaintext and AAD did not panic")
			}
		}()
		aead.Seal(nil, nonce, nil, nil)
	}()

	// Open должен отвергать ту же комбинацию, а не аутентифицировать её.
	if _, err := aead.Open(nil, nonce, make([]byte, aead.Overhead()), nil); !errors.Is(err, ErrMGMOpen) {
		t.Errorf("Open with empty plaintext and AAD = %v, want ErrMGMOpen", err)
	}
}

func TestMGMNonceValidation(t *testing.T) {
	aead := newMGM(t, rfcKey, 16)
	pt := []byte("data")

	cases := []struct {
		name  string
		nonce []byte
	}{
		{"short", make([]byte, BlockSize-1)},
		{"long", make([]byte, BlockSize+1)},
		{"nil", nil},
		{"high bit", append([]byte{0x80}, make([]byte, BlockSize-1)...)},
	}
	for _, tc := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s nonce: Seal did not panic", tc.name)
				}
			}()
			aead.Seal(nil, tc.nonce, pt, nil)
		}()
		func() {
			defer func() {
				if recover() == nil && tc.name != "high bit" {
					t.Errorf("%s nonce: Open did not panic", tc.name)
				}
			}()
			if tc.name == "high bit" {
				return // Open возвращает ошибку, см. TestMGMOpenHighBitNonce
			}
			aead.Open(nil, tc.nonce, make([]byte, aead.Overhead()), nil)
		}()
	}
}

func TestMGMTooShortCiphertext(t *testing.T) {
	aead := newMGM(t, rfcKey, 16)
	nonce := mustHex(mgmICN1)
	for n := 0; n < aead.Overhead(); n++ {
		if _, err := aead.Open(nil, nonce, make([]byte, n), []byte("aad")); !errors.Is(err, ErrMGMOpen) {
			t.Errorf("Open with %d-byte ciphertext = %v, want ErrMGMOpen", n, err)
		}
	}
}

func TestMGMTamper(t *testing.T) {
	aead := newMGM(t, rfcKey, 16)
	nonce := mustHex(mgmICN1)
	aad := mustHex(mgmAAD1)
	pt := mustHex(mgmPlain1)
	sealed := aead.Seal(nil, nonce, pt, aad)

	check := func(name string, ct, ad, nonce []byte) {
		t.Helper()
		if _, err := aead.Open(nil, nonce, ct, ad); !errors.Is(err, ErrMGMOpen) {
			t.Errorf("%s: Open = %v, want ErrMGMOpen", name, err)
		}
	}

	for i := range sealed {
		bad := append([]byte{}, sealed...)
		bad[i] ^= 1
		check("ciphertext byte", bad, aad, nonce)
	}

	badAAD := append([]byte{}, aad...)
	badAAD[0] ^= 1
	check("AAD", sealed, badAAD, nonce)

	badNonce := append([]byte{}, nonce...)
	badNonce[len(badNonce)-1] ^= 1
	check("nonce", sealed, aad, badNonce)

	check("truncated", sealed[:len(sealed)-1], aad, nonce)
}

func TestMGMInPlaceAndAppend(t *testing.T) {
	aead := newMGM(t, rfcKey, 16)
	nonce := mustHex(mgmICN1)
	aad := mustHex(mgmAAD1)
	pt := mustHex(mgmPlain1)
	want := aead.Seal(nil, nonce, pt, aad)

	// Seal в память открытого текста. Резервируем достаточно ёмкости, чтобы
	// Seal действительно повторно использовал буфер, а не выделял новый.
	buf := make([]byte, len(pt), len(pt)+aead.Overhead())
	copy(buf, pt)
	got := aead.Seal(buf[:0], nonce, buf, aad)
	if !bytes.Equal(got, want) {
		t.Fatalf("in-place Seal:\n got  %x\n want %x", got, want)
	}

	// Open в память шифртекста.
	ct := append([]byte{}, want...)
	back, err := aead.Open(ct[:0], nonce, ct, aad)
	if err != nil {
		t.Fatalf("in-place Open: %v", err)
	}
	if !bytes.Equal(back, pt) {
		t.Fatalf("in-place Open:\n got  %x\n want %x", back, pt)
	}

	// Добавление в непустой приёмник сохраняет его префикс.
	prefix := []byte("prefix:")
	dst := append([]byte{}, prefix...)
	got = aead.Seal(dst, nonce, pt, aad)
	if !bytes.HasPrefix(got, prefix) {
		t.Fatal("Seal did not preserve the destination prefix")
	}
	if !bytes.Equal(got[len(prefix):], want) {
		t.Fatal("Seal with prefix produced different output")
	}

	dst = append([]byte{}, prefix...)
	back, err = aead.Open(dst, nonce, want, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(back, prefix) || !bytes.Equal(back[len(prefix):], pt) {
		t.Fatal("Open with prefix produced different output")
	}
}

func TestMGMTagSizes(t *testing.T) {
	key := mustHex(mgmKey1)
	nonce := mustHex(mgmICN1)
	aad := mustHex(mgmAAD1)
	pt := mustHex(mgmPlain1)
	fullTag := mustHex(mgmTag1)

	for tagSize := 4; tagSize <= BlockSize; tagSize++ {
		aead := newMGM(t, key, tagSize)
		if aead.Overhead() != tagSize {
			t.Errorf("tagSize %d: Overhead = %d", tagSize, aead.Overhead())
		}
		if aead.NonceSize() != BlockSize {
			t.Errorf("tagSize %d: NonceSize = %d", tagSize, aead.NonceSize())
		}
		sealed := aead.Seal(nil, nonce, pt, aad)
		tag := sealed[len(sealed)-tagSize:]
		if !bytes.Equal(tag, fullTag[:tagSize]) {
			t.Errorf("tagSize %d: tag = %x, want %x", tagSize, tag, fullTag[:tagSize])
		}
		back, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil || !bytes.Equal(back, pt) {
			t.Errorf("tagSize %d: Open = (%x, %v)", tagSize, back, err)
		}

		bad := append([]byte{}, sealed...)
		bad[len(bad)-1] ^= 1
		if _, err := aead.Open(nil, nonce, bad, aad); !errors.Is(err, ErrMGMOpen) {
			t.Errorf("tagSize %d: tampered tag accepted", tagSize)
		}
	}
}

func TestMGMTagSizeErrors(t *testing.T) {
	block, err := NewCipher(rfcKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{-1, 0, 1, 3, 17, 32} {
		aead, err := NewMGM(block, n)
		if aead != nil || err == nil {
			t.Errorf("NewMGM(tagSize=%d) = (%v, %v), want error", n, aead, err)
			continue
		}
		var tse TagSizeError
		if !errors.As(err, &tse) || int(tse) != n {
			t.Errorf("NewMGM(tagSize=%d) error = %#v, want TagSizeError(%d)", n, err, n)
		}
	}
	if _, err := NewMGM(nil, 16); err == nil {
		t.Error("NewMGM(nil) accepted")
	}
}

func TestMGMRandomRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(30))
	for i := 0; i < 100; i++ {
		key := randBytes(r, KeySize)
		nonce := randBytes(r, BlockSize)
		nonce[0] &= 0x7f
		tagSize := 4 + r.Intn(BlockSize-3)
		ptLen := r.Intn(4*BlockSize + 1)
		adLen := r.Intn(4*BlockSize + 1)
		if ptLen == 0 && adLen == 0 {
			adLen = 1
		}
		pt := randBytes(r, ptLen)
		aad := randBytes(r, adLen)

		aead := newMGM(t, key, tagSize)
		sealed := aead.Seal(nil, nonce, pt, aad)
		if len(sealed) != ptLen+tagSize {
			t.Fatalf("sealed length = %d, want %d", len(sealed), ptLen+tagSize)
		}
		back, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("key %x nonce %x pt %x aad %x: Open = (%x, %v)",
				key, nonce, pt, aad, back, err)
		}

		bad := append([]byte{}, sealed...)
		bad[r.Intn(len(bad))] ^= 1
		if _, err := aead.Open(nil, nonce, bad, aad); !errors.Is(err, ErrMGMOpen) {
			t.Fatalf("tampered ciphertext accepted")
		}
	}
}

func TestMGMGF128(t *testing.T) {
	// RFC 9058, A.1.1: H_1 (x) A_1 - первое значение "текущей суммы".
	h := mustHex("8db187d653830ea4bc446476952c300b")
	a := mustHex("02020202020202020101010101010101")
	var got [16]byte
	mul128Xor(got[:], h, a)
	expectHex(t, "H_1 (x) A_1", got[:], "4cf427f4adb75cf4c0da39d5ab48cf38")

	// Умножение коммутативно и дистрибутивно относительно XOR.
	r := rand.New(rand.NewSource(31))
	for i := 0; i < 100; i++ {
		x := randBytes(r, 16)
		y := randBytes(r, 16)
		z := randBytes(r, 16)

		var xy, yx, xz [16]byte
		mul128Xor(xy[:], x, y)
		mul128Xor(yx[:], y, x)
		if !bytes.Equal(xy[:], yx[:]) {
			t.Fatalf("multiplication is not commutative for %x, %x", x, y)
		}

		mul128Xor(xz[:], x, z)
		var lhs, rhs [16]byte
		yPlusZ := make([]byte, 16)
		for j := range yPlusZ {
			yPlusZ[j] = y[j] ^ z[j]
		}
		mul128Xor(lhs[:], x, yPlusZ)
		rhs = xy
		for j := range rhs {
			rhs[j] ^= xz[j]
		}
		if !bytes.Equal(lhs[:], rhs[:]) {
			t.Fatalf("multiplication is not distributive for %x, %x, %x", x, y, z)
		}
	}
}

func TestMGMBlockSizeErrors(t *testing.T) {
	for _, n := range []int{0, 1, 4, 7, 9, 15, 17, 32} {
		if aead, err := NewMGM(fakeBlock{n}, 4); aead != nil || err == nil {
			t.Errorf("NewMGM(blockSize=%d) = (%v, %v), want error", n, aead, err)
		}
	}
	if _, err := NewMGM(fakeBlock{8}, 4); err != nil {
		t.Errorf("NewMGM(blockSize=8): %v", err)
	}
}

func TestMGMInternalSizeChecks(t *testing.T) {
	m := &mgm{blockSize: 8, tagSize: 8}
	max := int(m.maxBytes())

	mustPanic(t, "Seal with maximum size", func() { m.checkSizesSeal(max, 0) })
	mustPanic(t, "Seal with empty plaintext and AAD", func() { m.checkSizesSeal(0, 0) })
	if err := m.checkSizesOpen(max, 0); !errors.Is(err, ErrMGMOpen) {
		t.Errorf("checkSizesOpen(max, 0) = %v, want ErrMGMOpen", err)
	}
	if err := m.checkSizesOpen(0, 0); !errors.Is(err, ErrMGMOpen) {
		t.Errorf("checkSizesOpen(0, 0) = %v, want ErrMGMOpen", err)
	}
}

func TestMGM64BitBlock(t *testing.T) {
	block, err := des.NewCipher([]byte("12345678"))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := NewMGM(block, 8)
	if err != nil {
		t.Fatal(err)
	}
	if aead.NonceSize() != 8 || aead.Overhead() != 8 {
		t.Fatalf("NonceSize = %d, Overhead = %d", aead.NonceSize(), aead.Overhead())
	}

	nonce := mustHex("0123456789abcdef")
	aad := []byte("associated data")
	pt := []byte("plaintext spanning more than one 64-bit block")
	full := aead.Seal(nil, nonce, pt, aad)
	if len(full) != len(pt)+8 {
		t.Fatalf("sealed length = %d, want %d", len(full), len(pt)+8)
	}
	fullTag := full[len(pt):]

	back, err := aead.Open(nil, nonce, full, aad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("Open = (%x, %v)", back, err)
	}

	for tagSize := 4; tagSize <= 8; tagSize++ {
		a, err := NewMGM(block, tagSize)
		if err != nil {
			t.Fatal(err)
		}
		sealed := a.Seal(nil, nonce, pt, aad)
		if !bytes.Equal(sealed[len(sealed)-tagSize:], fullTag[:tagSize]) {
			t.Errorf("tagSize %d: tag = %x, want %x",
				tagSize, sealed[len(sealed)-tagSize:], fullTag[:tagSize])
		}
		back, err := a.Open(nil, nonce, sealed, aad)
		if err != nil || !bytes.Equal(back, pt) {
			t.Errorf("tagSize %d: Open = (%x, %v)", tagSize, back, err)
		}

		bad := append([]byte{}, sealed...)
		bad[len(bad)-1] ^= 1
		if _, err := a.Open(nil, nonce, bad, aad); !errors.Is(err, ErrMGMOpen) {
			t.Errorf("tagSize %d: tampered ciphertext accepted", tagSize)
		}
	}
}

func TestMGMGF64(t *testing.T) {
	r := rand.New(rand.NewSource(32))
	one := mustHex("0000000000000001")
	for i := 0; i < 100; i++ {
		x := randBytes(r, 8)
		y := randBytes(r, 8)
		z := randBytes(r, 8)

		var xy, yx, xz [8]byte
		mul64Xor(xy[:], x, y)
		mul64Xor(yx[:], y, x)
		if !bytes.Equal(xy[:], yx[:]) {
			t.Fatalf("multiplication is not commutative for %x, %x", x, y)
		}

		mul64Xor(xz[:], x, z)
		var lhs, rhs [8]byte
		yPlusZ := make([]byte, 8)
		for j := range yPlusZ {
			yPlusZ[j] = y[j] ^ z[j]
		}
		mul64Xor(lhs[:], x, yPlusZ)
		rhs = xy
		for j := range rhs {
			rhs[j] ^= xz[j]
		}
		if !bytes.Equal(lhs[:], rhs[:]) {
			t.Fatalf("multiplication is not distributive for %x, %x, %x", x, y, z)
		}

		var id [8]byte
		mul64Xor(id[:], x, one)
		if !bytes.Equal(id[:], x) {
			t.Fatalf("1 is not the identity for %x", x)
		}

		var zero [8]byte
		mul64Xor(zero[:], x, make([]byte, 8))
		if zero != [8]byte{} {
			t.Fatalf("multiplication by zero gave %x", zero)
		}
	}
}

func BenchmarkMGMSeal1K(b *testing.B) {
	aead := newMGM(b, rfcKey, 16)
	nonce := mustHex(mgmICN1)
	pt := make([]byte, 1024)
	aad := make([]byte, 32)
	dst := make([]byte, 0, len(pt)+aead.Overhead())
	b.SetBytes(int64(len(pt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst = aead.Seal(dst[:0], nonce, pt, aad)
	}
}

func BenchmarkMGMOpen1K(b *testing.B) {
	aead := newMGM(b, rfcKey, 16)
	nonce := mustHex(mgmICN1)
	pt := make([]byte, 1024)
	aad := make([]byte, 32)
	sealed := aead.Seal(nil, nonce, pt, aad)
	dst := make([]byte, 0, len(pt))
	b.SetBytes(int64(len(pt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := aead.Open(dst[:0], nonce, sealed, aad); err != nil {
			b.Fatal(err)
		}
	}
}
