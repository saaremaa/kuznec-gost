package kuznec

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// toyCipher - сеть Фейстеля на SHA-256 с блоком n байт. ТОЛЬКО ДЛЯ ТЕСТОВ: в
// пакете и в ГОСТ нет 256- и 512-битных блочных шифров.
type toyCipher struct {
	key []byte
	n   int
}

func toy(n int) func([]byte) (cipher.Block, error) {
	return func(k []byte) (cipher.Block, error) {
		return toyCipher{append([]byte(nil), k...), n}, nil
	}
}

func (c toyCipher) BlockSize() int { return c.n }

func (c toyCipher) rounds(dst, src []byte, decrypt bool) {
	h := c.n / 2
	var buf [64]byte
	copy(buf[:], src[:c.n])
	l, r := buf[:h], buf[h:c.n]
	if decrypt {
		l, r = r, l
	}
	for i := 0; i < 4; i++ {
		round := byte(i)
		if decrypt {
			round = byte(3 - i)
		}
		f := sha256.Sum256(append(append(append([]byte(nil), c.key...), round), r...))
		for j := range l {
			l[j] ^= f[j%len(f)]
		}
		l, r = r, l
	}
	if decrypt {
		l, r = r, l
	}
	var out [64]byte
	copy(out[:h], l)
	copy(out[h:], r)
	copy(dst[:c.n], out[:c.n])
}

func (c toyCipher) Encrypt(dst, src []byte) { c.rounds(dst, src, false) }
func (c toyCipher) Decrypt(dst, src []byte) { c.rounds(dst, src, true) }

func digest(p []byte) string {
	s := sha256.Sum256(p)
	return hex.EncodeToString(s[:])
}

// Эталонные значения получены независимой реализацией формул RFC 8645 на
// Python. Это перекрёстная проверка: официальных векторов для 256 бит нет.
func TestGCMACPKM256(t *testing.T) {
	key := testData(32)
	for _, c := range []struct {
		icn, p, a, section, tag int
		plain, master           string
	}{
		{16, 0, 0, 64, 32, "f673a823c99833520d591ae12f716566c9a8a14fbf6a68295ad5d7e6329174f3", "2c3c8f0cba146477d8241101c7ddb2e750301cc4c60040d8f321e72f95643fe1"},
		{24, 1, 5, 32, 16, "7d1d160fa4da33f71737f6881636e7c09d16ca0740b901c32cf5e26ae858bebe", "95c1816f398b6240b3cb490553b3cd84e0671b4dd0901ecbf2cf385be0d88ad6"},
		{16, 333, 70, 64, 32, "6b24bd237771e45918752c63efa860dd029da0d1b3c5173b939d849896a2c36e", "cde74588332b61ba5611b3f159e3dad39974d024b963bd89b41249603e11a0e0"},
		{20, 4096, 33, 128, 32, "a19a93e059e0ce990e15c3ad850dd450de317df424d82004743d624b2a286e42", "4bba885f1079023a34d457e0d41cce57e609ffe0da06ba7a093361d55e75c3a7"},
	} {
		cfg := MasterConfig{SectionSize: c.section, KeyFrequency: 64, NewBlock: toy(32)}
		for name, mk := range map[string]struct {
			new  func() (cipher.AEAD, error)
			want string
		}{
			"gcm": {func() (cipher.AEAD, error) {
				return NewGCMACPKMWith(toy(32), key, c.section, c.icn, c.tag)
			}, c.plain},
			"master": {func() (cipher.AEAD, error) { return NewGCMACPKMMaster(key, c.icn, c.tag, cfg) }, c.master},
		} {
			a, err := mk.new()
			if err != nil {
				t.Fatal(name, err)
			}
			nonce, p, ad := testData(c.icn), testData(c.p), testData(c.a)
			sealed := a.Seal(nil, nonce, p, ad)
			if digest(sealed) != mk.want {
				t.Fatalf("%s %d/%d: mismatch", name, c.p, c.a)
			}
			got, err := a.Open(sealed[:0], nonce, sealed, ad)
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("%s %d/%d: open: %v", name, c.p, c.a, err)
			}
			bad := a.Seal(nil, nonce, p, ad)
			bad[len(bad)-1] ^= 1
			if _, err := a.Open(nil, nonce, bad, ad); err == nil {
				t.Fatal(name, "tampered tag accepted")
			}
		}
	}
	// ICN короче половины блока даёт c > n/2.
	if _, err := NewGCMACPKMWith(toy(32), key, 64, 12, 16); err == nil {
		t.Error("12-byte nonce accepted for 256-bit block")
	}
}

func TestOMACACPKMMaster256(t *testing.T) {
	for _, c := range []struct {
		size, section int
		want          string
	}{
		{0, 64, "ca9888bfcb5c53283c1eae7a24cbb8828758536792604be4e0e245ed5fb27122"},
		{31, 64, "30388fbd22b31739913cca891d49f5e04f241dc41778eb25218a90636667ddf9"},
		{32, 64, "b8af31b853b1572068651daef61fb01670135027b9cafd10a39df2c077076082"},
		{33, 32, "adc88b0b26d6a40695d7262ecc16e789eb97cab9d01fe7cbb4c957713eeec45e"},
		{1000, 96, "64b35507424f01b631ef27e78db98c93995c5f5aef8db78f5a09149e772d8ab0"},
		{1024, 64, "f2b9458608db9f854e0dee6fefdcede0daafe4224f1b38c63567fc021a7e3d10"},
	} {
		m, err := NewOMACACPKMMaster(testData(32), 32, MasterConfig{SectionSize: c.section, KeyFrequency: 192, NewBlock: toy(32)})
		if err != nil {
			t.Fatal(err)
		}
		data := testData(c.size)
		for i := 0; i < 2; i++ {
			m.Write(data[:len(data)/3])
			m.Write(data[len(data)/3:])
			if got := digest(m.Sum(nil)); got != c.want {
				t.Fatalf("size %d section %d pass %d", c.size, c.section, i)
			}
			m.Reset()
		}
	}
}

// Расшифрование пачками с крупным блоком: буфер вмещает меньше 64 блоков.
func TestLargeBlockBulkDecrypt(t *testing.T) {
	smallChunks(t, 1024)
	for _, n := range []int{32, 64} {
		cfg := MasterConfig{SectionSize: 100 * n, KeyFrequency: 64 * n, NewBlock: toy(n)}
		key, iv, src := testData(32), testData(n), testData(300*n)
		for _, workers := range []int{0, 4} {
			cfb, err := NewCFBACPKMMasterDecrypterParallel(key, iv, cfg, workers)
			if err != nil {
				t.Fatal(err)
			}
			ref, err := NewCFBACPKMMasterDecrypter(key, iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			want, got := make([]byte, len(src)), make([]byte, len(src))
			for i := 0; i < len(src); i += n {
				ref.XORKeyStream(want[i:i+n], src[i:i+n])
			}
			cfb.XORKeyStream(got, src)
			if !bytes.Equal(got, want) {
				t.Fatalf("cfb-master n=%d workers=%d", n, workers)
			}
			enc, err := NewCBCACPKMMasterEncrypter(key, iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := NewCBCACPKMMasterDecrypterParallel(key, iv, cfg, workers)
			if err != nil {
				t.Fatal(err)
			}
			enc.CryptBlocks(got, src)
			dec.CryptBlocks(got, got)
			if !bytes.Equal(got, src) {
				t.Fatalf("cbc-master n=%d workers=%d", n, workers)
			}
			// Обычное расшифрование CFB.
			b, _ := toy(n)(key)
			e, err := NewCFBEncrypter(b, iv)
			if err != nil {
				t.Fatal(err)
			}
			d, err := NewCFBDecrypterParallel(b, iv, workers)
			if err != nil {
				t.Fatal(err)
			}
			e.XORKeyStream(got, src)
			d.XORKeyStream(got, got)
			if !bytes.Equal(got, src) {
				t.Fatalf("cfb n=%d workers=%d", n, workers)
			}
		}
	}
}

func TestGCMMul256(t *testing.T) {
	var one, a, b, x, y [32]byte
	one[0] = 0x80 // многочлен 1
	copy(a[:], testData(32))
	copy(b[:], testData(64)[32:])
	gcmMul256(&x, &a, &one)
	if x != a {
		t.Fatal("identity")
	}
	gcmMul256(&x, &a, &b)
	gcmMul256(&y, &b, &a)
	if x != y {
		t.Fatal("commutativity")
	}
}
