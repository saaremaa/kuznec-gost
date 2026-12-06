package kuznec

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
)

// ---------------------------------------------------------------------------
// Тестовые векторы: ГОСТ Р 34.12-2015, приложение A.2 (Magma).
// ---------------------------------------------------------------------------

var (
	magmaKey    = mustHex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	magmaPlain  = mustHex("fedcba9876543210")
	magmaCipher = mustHex("4ee901e5c2d8ca3d")
)

// magmaRoundKeys - это K_1..K_32 из A.2.3.
var magmaRoundKeys = [magmaRounds]uint32{
	0xffeeddcc, 0xbbaa9988, 0x77665544, 0x33221100,
	0xf0f1f2f3, 0xf4f5f6f7, 0xf8f9fafb, 0xfcfdfeff,
	0xffeeddcc, 0xbbaa9988, 0x77665544, 0x33221100,
	0xf0f1f2f3, 0xf4f5f6f7, 0xf8f9fafb, 0xfcfdfeff,
	0xffeeddcc, 0xbbaa9988, 0x77665544, 0x33221100,
	0xf0f1f2f3, 0xf4f5f6f7, 0xf8f9fafb, 0xfcfdfeff,
	0xfcfdfeff, 0xf8f9fafb, 0xf4f5f6f7, 0xf0f1f2f3,
	0x33221100, 0x77665544, 0xbbaa9988, 0xffeeddcc,
}

// magmaEncRounds[i] - это (a1, a0) после G[K_{i+1}]...G[K_1] (A.2.4).
var magmaEncRounds = [31][2]uint32{
	{0x76543210, 0x28da3b14}, {0x28da3b14, 0xb14337a5}, {0xb14337a5, 0x633a7c68},
	{0x633a7c68, 0xea89c02c}, {0xea89c02c, 0x11fe726d}, {0x11fe726d, 0xad0310a4},
	{0xad0310a4, 0x37d97f25}, {0x37d97f25, 0x46324615}, {0x46324615, 0xce995f2a},
	{0xce995f2a, 0x93c1f449}, {0x93c1f449, 0x4811c7ad}, {0x4811c7ad, 0xc4b3edca},
	{0xc4b3edca, 0x44ca5ce1}, {0x44ca5ce1, 0xfef51b68}, {0xfef51b68, 0x2098cd86},
	{0x2098cd86, 0x4f15b0bb}, {0x4f15b0bb, 0xe32805bc}, {0xe32805bc, 0xe7116722},
	{0xe7116722, 0x89cadf21}, {0x89cadf21, 0xbac8444d}, {0xbac8444d, 0x11263a21},
	{0x11263a21, 0x625434c3}, {0x625434c3, 0x8025c0a5}, {0x8025c0a5, 0xb0d66514},
	{0xb0d66514, 0x47b1d5f4}, {0x47b1d5f4, 0xc78e6d50}, {0xc78e6d50, 0x80251e99},
	{0x80251e99, 0x2b96eca6}, {0x2b96eca6, 0x05ef4401}, {0x05ef4401, 0x239a4577},
	{0x239a4577, 0xc2d8ca3d},
}

// magmaDecRounds[i] - это (a1, a0) после G[K_{31-i}]...G[K_32] (A.2.5).
var magmaDecRounds = [31][2]uint32{
	{0xc2d8ca3d, 0x239a4577}, {0x239a4577, 0x05ef4401}, {0x05ef4401, 0x2b96eca6},
	{0x2b96eca6, 0x80251e99}, {0x80251e99, 0xc78e6d50}, {0xc78e6d50, 0x47b1d5f4},
	{0x47b1d5f4, 0xb0d66514}, {0xb0d66514, 0x8025c0a5}, {0x8025c0a5, 0x625434c3},
	{0x625434c3, 0x11263a21}, {0x11263a21, 0xbac8444d}, {0xbac8444d, 0x89cadf21},
	{0x89cadf21, 0xe7116722}, {0xe7116722, 0xe32805bc}, {0xe32805bc, 0x4f15b0bb},
	{0x4f15b0bb, 0x2098cd86}, {0x2098cd86, 0xfef51b68}, {0xfef51b68, 0x44ca5ce1},
	{0x44ca5ce1, 0xc4b3edca}, {0xc4b3edca, 0x4811c7ad}, {0x4811c7ad, 0x93c1f449},
	{0x93c1f449, 0xce995f2a}, {0xce995f2a, 0x46324615}, {0x46324615, 0x37d97f25},
	{0x37d97f25, 0xad0310a4}, {0xad0310a4, 0x11fe726d}, {0x11fe726d, 0xea89c02c},
	{0xea89c02c, 0x633a7c68}, {0x633a7c68, 0xb14337a5}, {0xb14337a5, 0x28da3b14},
	{0x28da3b14, 0x76543210},
}

// magmaVariants перечисляет обе реализации, чтобы каждый тест покрывал обе.
var magmaVariants = []struct {
	name string
	new  func([]byte) (cipher.Block, error)
}{
	{"table", NewMagma},
	{"constant-time", NewMagmaConstantTime},
}

func TestMagmaTransformT(t *testing.T) {
	for _, f := range []struct {
		name string
		t    func(uint32) uint32
	}{{"table", magmaT}, {"constant-time", magmaTCT}} {
		for _, v := range [][2]uint32{
			{0xfdb97531, 0x2a196f34},
			{0x2a196f34, 0xebd9f03a},
			{0xebd9f03a, 0xb039bb3d},
			{0xb039bb3d, 0x68695433},
		} {
			if got := f.t(v[0]); got != v[1] {
				t.Errorf("%s: t(%08x) = %08x, want %08x", f.name, v[0], got, v[1])
			}
		}
	}
}

func TestMagmaTransformG(t *testing.T) {
	for _, v := range varsG {
		for _, ct := range []bool{false, true} {
			c := &magma{ct: ct}
			if got := c.g(v.a, v.k); got != v.want {
				t.Errorf("ct=%v: g[%08x](%08x) = %08x, want %08x", ct, v.k, v.a, got, v.want)
			}
		}
	}
}

var varsG = []struct{ k, a, want uint32 }{
	{0x87654321, 0xfedcba98, 0xfdcbc20c},
	{0xfdcbc20c, 0x87654321, 0x7e791a4b},
	{0x7e791a4b, 0xfdcbc20c, 0xc76549ec},
	{0xc76549ec, 0x7e791a4b, 0x9791c849},
}

func TestMagmaKeySchedule(t *testing.T) {
	for _, v := range magmaVariants {
		c, err := newMagma(magmaKey, v.name == "constant-time")
		if err != nil {
			t.Fatal(err)
		}
		if c.ks != magmaRoundKeys {
			t.Errorf("%s: round keys differ:\n got %08x\nwant %08x", v.name, c.ks, magmaRoundKeys)
		}
	}
}

func TestMagmaEncryptRounds(t *testing.T) {
	for _, ct := range []bool{false, true} {
		c, err := newMagma(magmaKey, ct)
		if err != nil {
			t.Fatal(err)
		}
		a1 := binary.BigEndian.Uint32(magmaPlain[0:4])
		a0 := binary.BigEndian.Uint32(magmaPlain[4:8])
		for i := 0; i < magmaRounds-1; i++ {
			a1, a0 = a0, c.g(a0, c.ks[i])^a1
			if want := magmaEncRounds[i]; a1 != want[0] || a0 != want[1] {
				t.Fatalf("ct=%v: after round %d got (%08x, %08x), want (%08x, %08x)",
					ct, i+1, a1, a0, want[0], want[1])
			}
		}
	}
}

func TestMagmaDecryptRounds(t *testing.T) {
	for _, ct := range []bool{false, true} {
		c, err := newMagma(magmaKey, ct)
		if err != nil {
			t.Fatal(err)
		}
		a1 := binary.BigEndian.Uint32(magmaCipher[0:4])
		a0 := binary.BigEndian.Uint32(magmaCipher[4:8])
		for i := 0; i < magmaRounds-1; i++ {
			a1, a0 = a0, c.g(a0, c.ks[magmaRounds-1-i])^a1
			if want := magmaDecRounds[i]; a1 != want[0] || a0 != want[1] {
				t.Fatalf("ct=%v: after step %d got (%08x, %08x), want (%08x, %08x)",
					ct, i+1, a1, a0, want[0], want[1])
			}
		}
	}
}

func TestMagmaGOSTVectors(t *testing.T) {
	for _, v := range magmaVariants {
		c, err := v.new(magmaKey)
		if err != nil {
			t.Fatal(err)
		}
		if c.BlockSize() != MagmaBlockSize {
			t.Errorf("%s: BlockSize() = %d", v.name, c.BlockSize())
		}
		got := make([]byte, MagmaBlockSize)
		c.Encrypt(got, magmaPlain)
		if !bytes.Equal(got, magmaCipher) {
			t.Errorf("%s: Encrypt = %x, want %x", v.name, got, magmaCipher)
		}
		c.Decrypt(got, magmaCipher)
		if !bytes.Equal(got, magmaPlain) {
			t.Errorf("%s: Decrypt = %x, want %x", v.name, got, magmaPlain)
		}
	}
}

// ---------------------------------------------------------------------------
// Независимая эталонная реализация, написанная непосредственно по тексту
// стандарта: массивы полубайтов, битовые строки и никаких таблиц, общих с
// реализацией.
// ---------------------------------------------------------------------------

// refMagmaEncrypt шифрует один блок, буквально следуя разделу 5.
func refMagmaEncrypt(key, block []byte, decrypt bool) []byte {
	// pi'_0..pi'_7 скопированы из стандарта независимо от magmaSBox.
	pi := [8][16]uint32{
		{12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1},
		{6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15},
		{11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0},
		{12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11},
		{7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12},
		{5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0},
		{8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7},
		{1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2},
	}
	word := func(b []byte) uint64 {
		var w uint64
		for _, x := range b {
			w = w<<8 | uint64(x)
		}
		return w
	}
	// K_1..K_8 из битовой строки ключа k255..k0, уравнение (18).
	var k8 [9]uint64 // нумерация с 1
	for i := 1; i <= 8; i++ {
		k8[i] = word(key[4*(i-1) : 4*i])
	}
	roundKey := func(i int) uint64 { // 1 <= i <= 32
		switch {
		case i <= 24:
			return k8[(i-1)%8+1]
		default:
			return k8[9-(i-24)]
		}
	}
	g := func(k, a uint64) uint64 {
		s := (a + k) % (1 << 32)
		var t uint64
		for n := 0; n < 8; n++ {
			nib := (s >> (4 * uint(n))) & 15
			t |= uint64(pi[n][nib]) << (4 * uint(n))
		}
		return ((t << 11) | (t >> 21)) % (1 << 32)
	}
	a1, a0 := word(block[:4]), word(block[4:])
	for step := 1; step <= 32; step++ {
		i := step
		if decrypt {
			i = 33 - step
		}
		if step < 32 {
			a1, a0 = a0, g(roundKey(i), a0)^a1
		} else {
			a1 = g(roundKey(i), a0) ^ a1
		}
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[:4], uint32(a1))
	binary.BigEndian.PutUint32(out[4:], uint32(a0))
	return out
}

func TestMagmaReferenceVector(t *testing.T) {
	if got := refMagmaEncrypt(magmaKey, magmaPlain, false); !bytes.Equal(got, magmaCipher) {
		t.Fatalf("reference Encrypt = %x, want %x (reference is broken)", got, magmaCipher)
	}
	if got := refMagmaEncrypt(magmaKey, magmaCipher, true); !bytes.Equal(got, magmaPlain) {
		t.Fatalf("reference Decrypt = %x, want %x (reference is broken)", got, magmaPlain)
	}
}

func TestMagmaMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(34122015))
	key := make([]byte, MagmaKeySize)
	blk := make([]byte, MagmaBlockSize)
	for n := 0; n < 300; n++ {
		rng.Read(key)
		rng.Read(blk)
		wantE := refMagmaEncrypt(key, blk, false)
		wantD := refMagmaEncrypt(key, blk, true)
		for _, v := range magmaVariants {
			c, err := v.new(key)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, MagmaBlockSize)
			c.Encrypt(got, blk)
			if !bytes.Equal(got, wantE) {
				t.Fatalf("%s: Encrypt(key=%x, %x) = %x, want %x", v.name, key, blk, got, wantE)
			}
			c.Decrypt(got, blk)
			if !bytes.Equal(got, wantD) {
				t.Fatalf("%s: Decrypt(key=%x, %x) = %x, want %x", v.name, key, blk, got, wantD)
			}
		}
	}
}

func TestMagmaSBoxesAreBijections(t *testing.T) {
	for i, s := range magmaSBox {
		var seen [16]bool
		for _, v := range s {
			if v > 15 || seen[v] {
				t.Fatalf("pi_%d is not a permutation of 0..15", i)
			}
			seen[v] = true
		}
	}
}

func TestMagmaTableMatchesConstantTimeT(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 100000; n++ {
		x := rng.Uint32()
		if a, b := magmaT(x), magmaTCT(x); a != b {
			t.Fatalf("t(%08x): table %08x, constant-time %08x", x, a, b)
		}
	}
}

func TestMagmaRoundTripAndEdgeCases(t *testing.T) {
	keys := [][]byte{
		make([]byte, MagmaKeySize),
		bytes.Repeat([]byte{0xff}, MagmaKeySize),
	}
	blocks := [][]byte{
		make([]byte, MagmaBlockSize),
		bytes.Repeat([]byte{0xff}, MagmaBlockSize),
		mustHex("0000000100000000"),
		mustHex("8000000000000001"),
	}
	for _, v := range magmaVariants {
		for _, key := range keys {
			c, err := v.new(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range blocks {
				ct := make([]byte, MagmaBlockSize)
				pt := make([]byte, MagmaBlockSize)
				c.Encrypt(ct, b)
				c.Decrypt(pt, ct)
				if !bytes.Equal(pt, b) {
					t.Errorf("%s: round trip of %x gave %x", v.name, b, pt)
				}
				if !bytes.Equal(ct, refMagmaEncrypt(key, b, false)) {
					t.Errorf("%s: Encrypt(%x) differs from the reference", v.name, b)
				}
			}
		}
	}
}

func TestMagmaKeySize(t *testing.T) {
	for _, v := range magmaVariants {
		for _, n := range []int{0, 1, 16, 31, 33, 64} {
			c, err := v.new(make([]byte, n))
			if err == nil || c != nil {
				t.Errorf("%s: key of %d bytes accepted", v.name, n)
				continue
			}
			if _, ok := err.(KeySizeError); !ok {
				t.Errorf("%s: error for %d bytes is %T, want KeySizeError", v.name, n, err)
			}
		}
		if c, err := v.new(nil); err == nil || c != nil {
			t.Errorf("%s: nil key accepted", v.name)
		}
	}
}

func TestMagmaKeyIsNotRetained(t *testing.T) {
	for _, v := range magmaVariants {
		key := append([]byte(nil), magmaKey...)
		c, err := v.new(key)
		if err != nil {
			t.Fatal(err)
		}
		for i := range key {
			key[i] = 0
		}
		got := make([]byte, MagmaBlockSize)
		c.Encrypt(got, magmaPlain)
		if !bytes.Equal(got, magmaCipher) {
			t.Errorf("%s: cipher depends on the caller's key slice", v.name)
		}
	}
}

func TestMagmaBuffers(t *testing.T) {
	for _, v := range magmaVariants {
		c, err := v.new(magmaKey)
		if err != nil {
			t.Fatal(err)
		}
		short := make([]byte, MagmaBlockSize-1)
		full := make([]byte, MagmaBlockSize)
		for name, f := range map[string]func(){
			"Encrypt short src": func() { c.Encrypt(full, short) },
			"Encrypt short dst": func() { c.Encrypt(short, full) },
			"Decrypt short src": func() { c.Decrypt(full, short) },
			"Decrypt short dst": func() { c.Decrypt(short, full) },
		} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("%s: %s did not panic", v.name, name)
					}
				}()
				f()
			}()
		}

		// Работа на месте, с хвостовыми байтами, которые должны остаться нетронутыми.
		buf := append(append([]byte(nil), magmaPlain...), 0xAA, 0xBB)
		c.Encrypt(buf, buf)
		if !bytes.Equal(buf[:8], magmaCipher) || buf[8] != 0xAA || buf[9] != 0xBB {
			t.Errorf("%s: in-place Encrypt gave %x", v.name, buf)
		}
		c.Decrypt(buf, buf)
		if !bytes.Equal(buf[:8], magmaPlain) {
			t.Errorf("%s: in-place Decrypt gave %x", v.name, buf)
		}

		// src не изменяется.
		src := append([]byte(nil), magmaPlain...)
		c.Encrypt(make([]byte, 8), src)
		if !bytes.Equal(src, magmaPlain) {
			t.Errorf("%s: Encrypt modified src", v.name)
		}
	}
}

func TestMagmaWipe(t *testing.T) {
	for _, v := range magmaVariants {
		c, _ := v.new(magmaKey)
		w, ok := c.(wiper)
		if !ok {
			t.Fatalf("%s: cipher does not implement wiper", v.name)
		}
		w.wipe()
		if m := c.(*magma); m.ks != ([magmaRounds]uint32{}) {
			t.Errorf("%s: wipe left key material behind", v.name)
		}
	}
}

func TestMagmaConcurrentUse(t *testing.T) {
	for _, v := range magmaVariants {
		c, _ := v.new(magmaKey)
		done := make(chan error, 8)
		for g := 0; g < 8; g++ {
			go func() {
				got := make([]byte, MagmaBlockSize)
				for i := 0; i < 2000; i++ {
					c.Encrypt(got, magmaPlain)
					if !bytes.Equal(got, magmaCipher) {
						done <- fmt.Errorf("%s: wrong ciphertext %x", v.name, got)
						return
					}
				}
				done <- nil
			}()
		}
		for g := 0; g < 8; g++ {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Magma в режимах этого пакета.
// ---------------------------------------------------------------------------

// TestMagmaECBIsStandardVector проверяет, что режим ECB из ГОСТ Р 34.13-2015
// над Magma воспроизводит одно-блочный вектор из ГОСТ Р 34.12-2015.
func TestMagmaECBIsStandardVector(t *testing.T) {
	for _, v := range magmaVariants {
		c, _ := v.new(magmaKey)
		enc, err := NewECBEncrypter(c)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 8)
		enc.CryptBlocks(got, magmaPlain)
		if !bytes.Equal(got, magmaCipher) {
			t.Errorf("%s: ECB = %x, want %x", v.name, got, magmaCipher)
		}
	}
}

func TestMagmaModesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	msg := make([]byte, 8*13+5)
	rng.Read(msg)
	full := msg[:8*13]

	for _, v := range magmaVariants {
		c, _ := v.new(magmaKey)
		c2, _ := v.new(magmaKey)

		// CBC с двухблочным IV, как допускает стандарт.
		iv := mustHex("1234567890abcdef234567890abcdef1")
		e, err := NewCBCEncrypter(c, iv)
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewCBCDecrypter(c2, iv)
		if err != nil {
			t.Fatal(err)
		}
		ct := make([]byte, len(full))
		e.CryptBlocks(ct, full)
		pt := make([]byte, len(full))
		d.CryptBlocks(pt, ct)
		if !bytes.Equal(pt, full) || bytes.Equal(ct, full) {
			t.Errorf("%s: CBC round trip failed", v.name)
		}

		// Потоковые режимы сохраняют неполный последний блок.
		streams := map[string]func() (cipher.Stream, cipher.Stream){
			"CTR": func() (cipher.Stream, cipher.Stream) {
				s1, _ := NewCTR(c, mustHex("12345678"))
				s2, _ := NewCTR(c2, mustHex("12345678"))
				return s1, s2
			},
			"OFB": func() (cipher.Stream, cipher.Stream) {
				s1, _ := NewOFB(c, iv)
				s2, _ := NewOFB(c2, iv)
				return s1, s2
			},
			"CFB": func() (cipher.Stream, cipher.Stream) {
				s1, _ := NewCFBEncrypter(c, iv)
				s2, _ := NewCFBDecrypter(c2, iv)
				return s1, s2
			},
		}
		for name, mk := range streams {
			enc, dec := mk()
			if enc == nil || dec == nil {
				t.Fatalf("%s %s: constructor failed", v.name, name)
			}
			ct := make([]byte, len(msg))
			enc.XORKeyStream(ct, msg)
			pt := make([]byte, len(msg))
			dec.XORKeyStream(pt, ct)
			if !bytes.Equal(pt, msg) || bytes.Equal(ct, msg) {
				t.Errorf("%s %s: round trip failed", v.name, name)
			}
		}
	}
}

func TestMagmaVariantsAgreeInModes(t *testing.T) {
	msg := make([]byte, 100)
	rand.New(rand.NewSource(3)).Read(msg)
	var outs [][]byte
	for _, v := range magmaVariants {
		c, _ := v.new(magmaKey)
		aead, err := NewMGM(c, 8)
		if err != nil {
			t.Fatal(err)
		}
		nonce := mustHex("1122334455667700")
		sealed := aead.Seal(nil, nonce, msg, []byte("header"))
		plain, err := aead.Open(nil, nonce, sealed, []byte("header"))
		if err != nil || !bytes.Equal(plain, msg) {
			t.Fatalf("%s: MGM open failed: %v", v.name, err)
		}
		sealed[0] ^= 1
		if _, err := aead.Open(nil, nonce, sealed, []byte("header")); err == nil {
			t.Errorf("%s: MGM accepted a forged message", v.name)
		}
		sealed[0] ^= 1
		outs = append(outs, sealed)

		mac, err := NewMAC(c, 8)
		if err != nil {
			t.Fatal(err)
		}
		mac.Write(msg)
		outs = append(outs, mac.Sum(nil))
	}
	if !bytes.Equal(outs[0], outs[2]) || !bytes.Equal(outs[1], outs[3]) {
		t.Error("table and constant-time Magma give different MGM/MAC results")
	}
}

func TestMagmaCTRACPKM(t *testing.T) {
	msg := make([]byte, 200)
	rand.New(rand.NewSource(11)).Read(msg)
	icn := mustHex("12345678")
	var outs [][]byte
	for _, v := range magmaVariants {
		enc, err := NewCTRACPKMWith(v.new, magmaKey, icn, 32)
		if err != nil {
			t.Fatal(err)
		}
		ct := make([]byte, len(msg))
		enc.XORKeyStream(ct, msg)
		dec, _ := NewCTRACPKMWith(v.new, magmaKey, icn, 32)
		pt := make([]byte, len(msg))
		dec.XORKeyStream(pt, ct)
		if !bytes.Equal(pt, msg) {
			t.Errorf("%s: CTR-ACPKM round trip failed", v.name)
		}
		outs = append(outs, ct)
	}
	if !bytes.Equal(outs[0], outs[1]) {
		t.Error("table and constant-time Magma differ in CTR-ACPKM")
	}
}

func BenchmarkMagmaEncrypt(b *testing.B) {
	c, _ := NewMagma(magmaKey)
	buf := make([]byte, MagmaBlockSize)
	b.SetBytes(MagmaBlockSize)
	for i := 0; i < b.N; i++ {
		c.Encrypt(buf, buf)
	}
}

func BenchmarkMagmaEncryptConstantTime(b *testing.B) {
	c, _ := NewMagmaConstantTime(magmaKey)
	buf := make([]byte, MagmaBlockSize)
	b.SetBytes(MagmaBlockSize)
	for i := 0; i < b.N; i++ {
		c.Encrypt(buf, buf)
	}
}

func FuzzMagmaRoundTrip(f *testing.F) {
	f.Add(magmaKey, magmaPlain)
	f.Fuzz(func(t *testing.T, key, block []byte) {
		if len(key) != MagmaKeySize || len(block) != MagmaBlockSize {
			t.Skip()
		}
		for _, v := range magmaVariants {
			c, err := v.new(key)
			if err != nil {
				t.Fatal(err)
			}
			ct := make([]byte, 8)
			pt := make([]byte, 8)
			c.Encrypt(ct, block)
			c.Decrypt(pt, ct)
			if !bytes.Equal(pt, block) {
				t.Fatalf("%s: round trip failed", v.name)
			}
			if !bytes.Equal(ct, refMagmaEncrypt(key, block, false)) {
				t.Fatalf("%s: differs from the reference", v.name)
			}
		}
	})
}
