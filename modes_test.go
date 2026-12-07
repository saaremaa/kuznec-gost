package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math/rand"
	"strings"
	"testing"
)

// fakeBlock is a cipher.Block stub used to exercise parameter validation.
type fakeBlock struct{ size int }

func (b fakeBlock) BlockSize() int          { return b.size }
func (b fakeBlock) Encrypt(dst, src []byte) {}
func (b fakeBlock) Decrypt(dst, src []byte) {}

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: expected panic", name)
		}
	}()
	f()
}

// RFC 8645, appendix A.2.1.  The RFC uses AES-256 for this example; the key
// is the same as the RFC 7801 Kuznyechik key.
const (
	rfc8645KeyHex = "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"
	rfc8645ICNHex = "1234567890abcef0"
	rfc8645Plain  = "" +
		"1122334455667700ffeeddccbbaa9988" +
		"00112233445566778899aabbcceeff0a" +
		"112233445566778899aabbcceeff0a00" +
		"2233445566778899aabbcceeff0a0011" +
		"33445566778899aabbcceeff0a001122" +
		"445566778899aabbcceeff0a00112233" +
		"5566778899aabbcceeff0a0011223344"
	rfc8645Cipher = "" +
		"ec5ccbde8c18d3b8725668d0a737f458" +
		"1989e74232629d60997de24bc0e39fb8" +
		"f5aaba0be364f053eef0bc15c2764cea" +
		"9e7cc376bd8719c9770fca2de2a37cb5" +
		"5b2b771bf83a0517be042d8228fe2a95" +
		"844e9f08fdf7b8944cb7aab7de3c67b4" +
		"56b843fc3231de46d5ab14f8ac09c739"

	rfc8645K2 = "f680d1212fa43df4ec3a91de2ab16f1b36b0488a4fc12e0998d2e4a888e84f3d"
	rfc8645K3 = "8eb97e43271a42f1ca8ee25f5cc7c83b1ace9e5ed06aa53b57b96acf365d24b8"
	rfc8645K4 = "c5716cc96798bc2d4a1787b78adf94ace816f80bdbbcad7d6078129c0cb402f5"
)

func TestACPkmRFC8645(t *testing.T) {
	key := mustHex(rfc8645KeyHex)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	k2, err := ACPKM(block, key)
	if err != nil {
		t.Fatal(err)
	}
	expectHex(t, "K^2", k2, rfc8645K2)

	block2, err := aes.NewCipher(k2)
	if err != nil {
		t.Fatal(err)
	}
	k3, err := ACPKM(block2, k2)
	if err != nil {
		t.Fatal(err)
	}
	expectHex(t, "K^3", k3, rfc8645K3)

	block3, err := aes.NewCipher(k3)
	if err != nil {
		t.Fatal(err)
	}
	k4, err := ACPKM(block3, k3)
	if err != nil {
		t.Fatal(err)
	}
	expectHex(t, "K^4", k4, rfc8645K4)
}

func TestACPKMKeyLengths(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	for _, n := range []int{1, 15, 16, 17, 20, 31, 32} {
		key := make([]byte, n)
		got, err := ACPKM(block, key)
		if err != nil {
			t.Fatalf("ACPKM key length %d: %v", n, err)
		}
		if len(got) != n {
			t.Fatalf("ACPKM key length %d: got %d bytes", n, len(got))
		}

		var want []byte
		for i := 0; i < (n+BlockSize-1)/BlockSize; i++ {
			d := make([]byte, BlockSize)
			for j := range d {
				d[j] = byte(0x80 + i*BlockSize + j)
			}
			ct := make([]byte, BlockSize)
			block.Encrypt(ct, d)
			want = append(want, ct...)
		}
		if !bytes.Equal(got, want[:n]) {
			t.Fatalf("ACPKM key length %d:\\n got  %x\\n want %x", n, got, want[:n])
		}
	}

	if _, err := ACPKM(block, make([]byte, 129)); err == nil {
		t.Error("ACPKM accepted a key longer than the D constant")
	}
}

func TestCTRACPKMRFC8645(t *testing.T) {
	key := mustHex(rfc8645KeyHex)
	icn := mustHex(rfc8645ICNHex)
	pt := mustHex(rfc8645Plain)
	want := mustHex(rfc8645Cipher)

	stream, err := NewCTRACPKMWith(aes.NewCipher, key, icn, 32)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(pt))
	stream.XORKeyStream(got, pt)
	if !bytes.Equal(got, want) {
		t.Fatalf("CTR-ACPKM ciphertext:\n got  %x\n want %x", got, want)
	}

	stream, err = NewCTRACPKMWith(aes.NewCipher, key, icn, 32)
	if err != nil {
		t.Fatal(err)
	}
	back := make([]byte, len(want))
	stream.XORKeyStream(back, want)
	if !bytes.Equal(back, pt) {
		t.Fatalf("CTR-ACPKM decryption:\n got  %x\n want %x", back, pt)
	}
}

// refACPKM is an independent implementation of the ACPKM transformation
// built on the reference cipher from kuznec_test.go.
func refACPKM(key []byte) []byte {
	n := BlockSize
	j := (len(key) + n - 1) / n
	rk := refRoundKeys(key)
	out := make([]byte, 0, j*n)
	for i := 0; i < j; i++ {
		d := make([]byte, n)
		for k := range d {
			d[k] = byte(0x80 + i*n + k)
		}
		ct, _ := refEncrypt(rk, d)
		out = append(out, ct...)
	}
	return out[:len(key)]
}

// refCTRACPKM encrypts pt using the reference cipher and a straightforward
// reading of RFC 8645, section 6.2.2.
func refCTRACPKM(key, icn []byte, sectionSize int, pt []byte) []byte {
	n := BlockSize
	sectionBlocks := sectionSize / n

	ctr := make([]byte, n)
	copy(ctr, icn)

	curKey := append([]byte{}, key...)
	rk := refRoundKeys(curKey)

	out := make([]byte, len(pt))
	for j := 0; j < len(pt); j += n {
		blockNo := j / n
		if blockNo > 0 && blockNo%sectionBlocks == 0 {
			curKey = refACPKM(curKey)
			rk = refRoundKeys(curKey)
		}
		ks, _ := refEncrypt(rk, ctr)
		end := j + n
		if end > len(pt) {
			end = len(pt)
		}
		for i := j; i < end; i++ {
			out[i] = pt[i] ^ ks[i-j]
		}
		incCounter(ctr[len(icn):])
	}
	return out
}

func TestCTRACPKMMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(20))
	sections := []int{16, 32, 48, 64, 80}
	for i := 0; i < 40; i++ {
		key := randBytes(r, KeySize)
		icnLen := 4 + r.Intn(9) // 4..12
		icn := randBytes(r, icnLen)
		section := sections[r.Intn(len(sections))]
		n := r.Intn(8*BlockSize + 1)
		pt := randBytes(r, n)

		want := refCTRACPKM(key, icn, section, pt)

		stream, err := NewCTRACPKM(key, icn, section)
		if err != nil {
			t.Fatalf("NewCTRACPKM: %v", err)
		}
		got := make([]byte, n)
		stream.XORKeyStream(got, pt)
		if !bytes.Equal(got, want) {
			t.Fatalf("key %x icn %x section %d len %d:\n got  %x\n want %x",
				key, icn, section, n, got, want)
		}

		// The table-free cipher must produce the same stream.
		stream, err = NewCTRACPKMWith(NewCipherConstantTime, key, icn, section)
		if err != nil {
			t.Fatalf("NewCTRACPKMWith: %v", err)
		}
		gotCT := make([]byte, n)
		stream.XORKeyStream(gotCT, pt)
		if !bytes.Equal(gotCT, want) {
			t.Fatalf("constant-time cipher: key %x icn %x section %d len %d:\n got  %x\n want %x",
				key, icn, section, n, gotCT, want)
		}
	}
}

func TestCTRACPKMStreamSemantics(t *testing.T) {
	key, icn := rfcKey, mustHex("0102030405060708")
	section := 32
	pt := make([]byte, 5*BlockSize+7)
	for i := range pt {
		pt[i] = byte(i)
	}

	one, err := NewCTRACPKM(key, icn, section)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(pt))
	one.XORKeyStream(want, pt)

	// Split calls must produce the same stream.
	split, err := NewCTRACPKM(key, icn, section)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(pt))
	split.XORKeyStream(got[:3], pt[:3])
	split.XORKeyStream(got[3:BlockSize+1], pt[3:BlockSize+1])
	split.XORKeyStream(got[BlockSize+1:], pt[BlockSize+1:])
	if !bytes.Equal(got, want) {
		t.Fatalf("split stream:\n got  %x\n want %x", got, want)
	}

	// In-place operation.
	buf := append([]byte{}, pt...)
	one, _ = NewCTRACPKM(key, icn, section)
	one.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, want) {
		t.Fatalf("in-place:\n got  %x\n want %x", buf, want)
	}

	// src must not be modified.
	src := append([]byte{}, pt...)
	one, _ = NewCTRACPKM(key, icn, section)
	one.XORKeyStream(make([]byte, len(pt)), src)
	if !bytes.Equal(src, pt) {
		t.Error("XORKeyStream modified src")
	}

	// Empty input is a no-op.
	one, _ = NewCTRACPKM(key, icn, section)
	one.XORKeyStream(nil, nil)
}

func TestCTRACPKMErrors(t *testing.T) {
	icn := mustHex("0102030405060708")

	if _, err := NewCTRACPKM(make([]byte, KeySize-1), icn, 32); err == nil {
		t.Error("short key accepted")
	}

	for _, n := range []int{0, -16, 15, 17, 31} {
		_, err := NewCTRACPKM(rfcKey, icn, n)
		if err == nil {
			t.Errorf("section size %d accepted", n)
			continue
		}
		var sse SectionSizeError
		if !errors.As(err, &sse) || int(sse) != n {
			t.Errorf("section size %d: error = %#v, want SectionSizeError(%d)", n, err, n)
		}
	}

	for _, n := range []int{0, 1, 3, 4, 8, 12, 13, 16} {
		_, err := NewCTRACPKM(rfcKey, make([]byte, n), 32)
		valid := n >= 4 && n <= 12
		if valid && err != nil {
			t.Errorf("ICN size %d rejected: %v", n, err)
		}
		if !valid && err == nil {
			t.Errorf("ICN size %d accepted", n)
		}
	}

	if _, err := NewCTRACPKMWith(nil, rfcKey, icn, 32); err == nil {
		t.Error("nil constructor accepted")
	}

	boom := errors.New("boom")
	if _, err := NewCTRACPKMWith(func([]byte) (cipher.Block, error) {
		return nil, boom
	}, rfcKey, icn, 32); !errors.Is(err, boom) {
		t.Errorf("constructor error = %v, want %v", err, boom)
	}

	if _, err := NewCTRACPKMWith(func([]byte) (cipher.Block, error) {
		return nil, nil
	}, rfcKey, icn, 32); err == nil {
		t.Error("constructor returning a nil block was accepted")
	}

	if _, err := ACPKM(nil, rfcKey); err == nil {
		t.Error("ACPKM accepted a nil block")
	}
	block, _ := aes.NewCipher(make([]byte, 16))
	if _, err := ACPKM(block, nil); err == nil {
		t.Error("ACPKM accepted an empty key")
	}
}

// refCTR is a straightforward reference implementation of GOST CTR.
func refCTR(key, icn, pt []byte) []byte {
	n := BlockSize
	ctr := make([]byte, n)
	copy(ctr, icn)
	rk := refRoundKeys(key)
	out := make([]byte, len(pt))
	for j := 0; j < len(pt); j += n {
		ks, _ := refEncrypt(rk, ctr)
		end := j + n
		if end > len(pt) {
			end = len(pt)
		}
		for i := j; i < end; i++ {
			out[i] = pt[i] ^ ks[i-j]
		}
		incCounter(ctr[len(icn):])
	}
	return out
}

func TestCTRMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(21))
	for i := 0; i < 40; i++ {
		key := randBytes(r, KeySize)
		icn := randBytes(r, 4+r.Intn(9))
		pt := randBytes(r, r.Intn(6*BlockSize+1))

		s, err := NewCTR(newCipher(t, key), icn)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(pt))
		s.XORKeyStream(got, pt)
		if want := refCTR(key, icn, pt); !bytes.Equal(got, want) {
			t.Fatalf("key %x icn %x:\n got  %x\n want %x", key, icn, got, want)
		}
	}
}

func TestCTRMatchesStdlib(t *testing.T) {
	key := make([]byte, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	icn := mustHex("0102030405060708")
	iv := make([]byte, BlockSize)
	copy(iv, icn)

	pt := make([]byte, 5*BlockSize+3)
	for i := range pt {
		pt[i] = byte(i)
	}
	want := make([]byte, len(pt))
	cipher.NewCTR(block, iv).XORKeyStream(want, pt)

	s, err := NewCTR(block, icn)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(pt))
	s.XORKeyStream(got, pt)
	if !bytes.Equal(got, want) {
		t.Fatalf("GOST CTR differs from crypto/cipher CTR:\n got  %x\n want %x", got, want)
	}
}

func TestCTRStreamSemantics(t *testing.T) {
	key := rfcKey
	icn := mustHex("0102030405060708")
	pt := make([]byte, 4*BlockSize+5)
	for i := range pt {
		pt[i] = byte(i)
	}

	one, err := NewCTR(newCipher(t, key), icn)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(pt))
	one.XORKeyStream(want, pt)

	split, _ := NewCTR(newCipher(t, key), icn)
	got := make([]byte, len(pt))
	split.XORKeyStream(got[:7], pt[:7])
	split.XORKeyStream(got[7:], pt[7:])
	if !bytes.Equal(got, want) {
		t.Fatalf("split stream:\n got  %x\n want %x", got, want)
	}

	buf := append([]byte{}, pt...)
	one, _ = NewCTR(newCipher(t, key), icn)
	one.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, want) {
		t.Fatalf("in-place:\n got  %x\n want %x", buf, want)
	}

	one, _ = NewCTR(newCipher(t, key), icn)
	one.XORKeyStream(nil, nil)
}

func TestCTRErrors(t *testing.T) {
	if _, err := NewCTR(nil, make([]byte, 8)); err == nil {
		t.Error("nil block accepted")
	}
	for _, n := range []int{0, 1, 3, 4, 8, 12, 13, 16} {
		_, err := NewCTR(newCipher(t, rfcKey), make([]byte, n))
		valid := n >= 4 && n <= 12
		if valid && err != nil {
			t.Errorf("ICN size %d rejected: %v", n, err)
		}
		if !valid && err == nil {
			t.Errorf("ICN size %d accepted", n)
		}
	}
}

func TestCTRACPKMEmptyMessage(t *testing.T) {
	s, err := NewCTRACPKM(rfcKey, mustHex("0102030405060708"), 32)
	if err != nil {
		t.Fatal(err)
	}
	s.XORKeyStream(nil, nil)
	s.XORKeyStream(make([]byte, 0), make([]byte, 0))
}

func TestModeErrorStrings(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"section size", SectionSizeError(17), "invalid section size 17"},
		{"ICN", ICNError(3), "invalid initial counter nonce size 3"},
		{"tag size", TagSizeError(2), "invalid MGM tag size 2"},
	}
	for _, tc := range cases {
		if got := tc.err.Error(); !strings.Contains(got, tc.want) {
			t.Errorf("%s error = %q, want it to contain %q", tc.name, got, tc.want)
		}
	}
}

func TestModeParameterValidation(t *testing.T) {
	icn := mustHex("0102030405060708")

	for _, n := range []int{0, 65} {
		if _, err := NewCTR(fakeBlock{n}, icn); err == nil {
			t.Errorf("NewCTR accepted a %d-byte block", n)
		}
		if _, err := NewCTRACPKMWith(func([]byte) (cipher.Block, error) {
			return fakeBlock{n}, nil
		}, rfcKey, icn, 32); err == nil {
			t.Errorf("NewCTRACPKMWith accepted a %d-byte block", n)
		}
	}
	for _, n := range []int{0, 129} {
		if _, err := ACPKM(fakeBlock{n}, rfcKey); err == nil {
			t.Errorf("ACPKM accepted a %d-byte block", n)
		}
	}

	if _, err := NewCTRACPKMWith(func([]byte) (cipher.Block, error) {
		return fakeBlock{16}, nil
	}, nil, icn, 32); err == nil {
		t.Error("NewCTRACPKMWith accepted an empty key")
	}
}

func TestCTRShortDstPanics(t *testing.T) {
	icn := mustHex("0102030405060708")
	stream, err := NewCTR(newCipher(t, rfcKey), icn)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "CTR short dst", func() {
		stream.XORKeyStream(make([]byte, 1), make([]byte, 2))
	})

	acpkm, err := NewCTRACPKM(rfcKey, icn, 32)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "CTR-ACPKM short dst", func() {
		acpkm.XORKeyStream(make([]byte, 1), make([]byte, 2))
	})
}

func TestCTRACPKMRekeyError(t *testing.T) {
	boom := errors.New("boom")
	calls := 0
	newBlock := func(key []byte) (cipher.Block, error) {
		calls++
		if calls > 1 {
			return nil, boom
		}
		return NewCipher(key)
	}

	stream, err := NewCTRACPKMWith(newBlock, rfcKey, mustHex("0102030405060708"), 32)
	if err != nil {
		t.Fatal(err)
	}

	// The section size is two blocks, so generating the third block
	// triggers a re-key and the constructor failure.
	func() {
		defer func() {
			if r := recover(); r != boom {
				t.Fatalf("panic = %v, want %v", r, boom)
			}
		}()
		stream.XORKeyStream(make([]byte, 3*BlockSize), make([]byte, 3*BlockSize))
	}()

	// The stream remembers the error and refuses to continue.
	func() {
		defer func() {
			if r := recover(); r != boom {
				t.Fatalf("second panic = %v, want %v", r, boom)
			}
		}()
		stream.XORKeyStream(make([]byte, BlockSize), make([]byte, BlockSize))
	}()
}

func TestCTRACPKMNilRekeyBlock(t *testing.T) {
	calls := 0
	newBlock := func(key []byte) (cipher.Block, error) {
		calls++
		if calls > 1 {
			return nil, nil
		}
		return NewCipher(key)
	}

	stream, err := NewCTRACPKMWith(newBlock, rfcKey, mustHex("0102030405060708"), 32)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "nil re-key block", func() {
		stream.XORKeyStream(make([]byte, 3*BlockSize), make([]byte, 3*BlockSize))
	})
}

func BenchmarkCTRACPKM1K(b *testing.B) {
	icn := mustHex("0102030405060708")
	s, err := NewCTRACPKM(rfcKey, icn, 32)
	if err != nil {
		b.Fatal(err)
	}
	pt := make([]byte, 1024)
	dst := make([]byte, len(pt))
	b.SetBytes(int64(len(pt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.XORKeyStream(dst, pt)
	}
}
