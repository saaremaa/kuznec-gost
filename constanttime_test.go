package kuznec

import (
	"bytes"
	"crypto/cipher"
	"math/rand"
	"sync"
	"testing"
)

func newCipherCT(t testing.TB, key []byte) cipher.Block {
	t.Helper()
	c, err := NewCipherConstantTime(key)
	if err != nil {
		t.Fatalf("NewCipherConstantTime: %v", err)
	}
	return c
}

func TestConstantTimePrimitives(t *testing.T) {
	initANFTables()

	// Умножение в GF(2^8) без ветвлений должно совпадать с рабочей и
	// эталонной реализациями для каждой пары входных значений.
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			got := gfMulCT(byte(a), byte(b))
			if want := gfMul(byte(a), byte(b)); got != want {
				t.Fatalf("gfMulCT(%#x, %#x) = %#x, gfMul gives %#x", a, b, got, want)
			}
			if want := refMul(byte(a), byte(b)); got != want {
				t.Fatalf("gfMulCT(%#x, %#x) = %#x, reference gives %#x", a, b, got, want)
			}
		}
	}

	// Сравниваем битслайсовый S-блок и линейный слой без ветвлений с их
	// табличными аналогами на блоках с одним ненулевым байтом и случайных
	// блоках.
	r := rand.New(rand.NewSource(10))
	blocks := make([][]byte, 0, 256*BlockSize+500)
	for pos := 0; pos < BlockSize; pos++ {
		for v := 0; v < 256; v++ {
			b := make([]byte, BlockSize)
			b[pos] = byte(v)
			blocks = append(blocks, b)
		}
	}
	for i := 0; i < 500; i++ {
		blocks = append(blocks, randBytes(r, BlockSize))
	}

	for _, b := range blocks {
		x := loadBlock(b)
		if got, want := blockBytes(ctS(x)), refS(b); !bytes.Equal(got, want) {
			t.Fatalf("ctS(%x) = %x, want %x", b, got, want)
		}
		if got, want := blockBytes(ctSInv(x)), refSInv(b); !bytes.Equal(got, want) {
			t.Fatalf("ctSInv(%x) = %x, want %x", b, got, want)
		}
		if got, want := blockBytes(ctL(x)), refL(b); !bytes.Equal(got, want) {
			t.Fatalf("ctL(%x) = %x, want %x", b, got, want)
		}
		if got, want := blockBytes(ctLInv(x)), refLInv(b); !bytes.Equal(got, want) {
			t.Fatalf("ctLInv(%x) = %x, want %x", b, got, want)
		}
		if got, want := blockBytes(ctSInv(ctS(x))), b; !bytes.Equal(got, want) {
			t.Fatalf("ctSInv(ctS(%x)) = %x", b, got)
		}
		if got, want := blockBytes(ctLInv(ctL(x))), b; !bytes.Equal(got, want) {
			t.Fatalf("ctLInv(ctL(%x)) = %x", b, got)
		}
	}
}

func TestConstantTimeKeySchedule(t *testing.T) {
	initANFTables()
	initTables()

	keys := [][]byte{
		rfcKey,
		make([]byte, KeySize),
		bytes.Repeat([]byte{0xff}, KeySize),
	}
	r := rand.New(rand.NewSource(11))
	for i := 0; i < 50; i++ {
		keys = append(keys, randBytes(r, KeySize))
	}

	for _, key := range keys {
		got := expandKeyCT(key)
		want := expandKey(key)
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("key %x: constant-time round key %d = %x, want %x",
					key, i+1, blockBytes(got[i]), blockBytes(want[i]))
			}
		}
	}
}

func TestConstantTimeRFC7801(t *testing.T) {
	c := newCipherCT(t, rfcKey)
	dst := make([]byte, BlockSize)
	c.Encrypt(dst, rfcPlain)
	expectHex(t, "ciphertext", dst, hx(rfcCipher))

	c.Decrypt(dst, rfcCipher)
	expectHex(t, "plaintext", dst, hx(rfcPlain))

	// Расписание ключей за постоянное время также должно напрямую
	// совпадать с раундовыми ключами из RFC.
	initANFTables()
	rk := expandKeyCT(rfcKey)
	for i, want := range rfcRoundKeys {
		expectHex(t, "constant-time round key", blockBytes(rk[i]), want)
	}
}

func TestConstantTimeMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(12))
	for i := 0; i < 60; i++ {
		key, pt := randBytes(r, KeySize), randBytes(r, BlockSize)
		c := newCipherCT(t, key)
		rk := refRoundKeys(key)

		ct := make([]byte, BlockSize)
		c.Encrypt(ct, pt)
		if want, _ := refEncrypt(rk, pt); !bytes.Equal(ct, want) {
			t.Fatalf("key %x\nEncrypt(%x) = %x, reference gives %x", key, pt, ct, want)
		}

		back := make([]byte, BlockSize)
		c.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Fatalf("key %x: Decrypt(Encrypt(%x)) = %x", key, pt, back)
		}

		arb := randBytes(r, BlockSize)
		c.Decrypt(back, arb)
		if want, _ := refDecrypt(rk, arb); !bytes.Equal(back, want) {
			t.Fatalf("key %x\nDecrypt(%x) = %x, reference gives %x", key, arb, back, want)
		}

		// Он также должен совпадать с быстрым табличным шифром.
		f := newCipher(t, key)
		f.Encrypt(ct, pt)
		c.Encrypt(back, pt)
		if !bytes.Equal(ct, back) {
			t.Fatalf("key %x: constant-time and table-driven ciphers disagree", key)
		}
	}
}

func TestConstantTimeEdgeCases(t *testing.T) {
	keys := [][]byte{
		make([]byte, KeySize),
		bytes.Repeat([]byte{0xff}, KeySize),
		bytes.Repeat([]byte{0x55}, KeySize),
	}
	blocks := [][]byte{
		make([]byte, BlockSize),
		bytes.Repeat([]byte{0xff}, BlockSize),
		mustHex("00000000000000000000000000000001"),
		mustHex("80000000000000000000000000000000"),
	}
	for _, key := range keys {
		c := newCipherCT(t, key)
		rk := refRoundKeys(key)
		for _, pt := range blocks {
			ct := make([]byte, BlockSize)
			c.Encrypt(ct, pt)
			if want, _ := refEncrypt(rk, pt); !bytes.Equal(ct, want) {
				t.Errorf("key %x pt %x: got %x, want %x", key, pt, ct, want)
			}
			back := make([]byte, BlockSize)
			c.Decrypt(back, ct)
			if !bytes.Equal(back, pt) {
				t.Errorf("key %x: round trip of %x gave %x", key, pt, back)
			}
		}
	}
}

func TestConstantTimeBlockContract(t *testing.T) {
	c := newCipherCT(t, rfcKey)
	if c.BlockSize() != BlockSize {
		t.Errorf("BlockSize = %d, want %d", c.BlockSize(), BlockSize)
	}

	// Работа на месте.
	buf := append([]byte{}, rfcPlain...)
	c.Encrypt(buf, buf)
	expectHex(t, "in-place encrypt", buf, hx(rfcCipher))
	c.Decrypt(buf, buf)
	expectHex(t, "in-place decrypt", buf, hx(rfcPlain))

	// Более длинные буферы: используется только первый блок.
	src := append(append([]byte{}, rfcPlain...), 0xAA, 0xBB)
	dst := bytes.Repeat([]byte{0xEE}, BlockSize+2)
	c.Encrypt(dst, src)
	expectHex(t, "first block", dst[:BlockSize], hx(rfcCipher))
	if dst[BlockSize] != 0xEE || dst[BlockSize+1] != 0xEE {
		t.Error("Encrypt wrote beyond the first block")
	}

	// src не изменяется.
	src = append([]byte{}, rfcPlain...)
	c.Encrypt(make([]byte, BlockSize), src)
	if !bytes.Equal(src, rfcPlain) {
		t.Error("Encrypt modified src")
	}

	// Короткие буферы вызывают панику.
	full := make([]byte, BlockSize)
	short := make([]byte, BlockSize-1)
	cases := map[string]func(){
		"Encrypt short src": func() { c.Encrypt(full, short) },
		"Encrypt short dst": func() { c.Encrypt(short, full) },
		"Decrypt short src": func() { c.Decrypt(full, short) },
		"Decrypt short dst": func() { c.Decrypt(short, full) },
		"Encrypt nil":       func() { c.Encrypt(nil, nil) },
	}
	for name, f := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: expected panic", name)
				}
			}()
			f()
		}()
	}
}

func TestConstantTimeKeySize(t *testing.T) {
	for _, n := range []int{0, 1, 16, 24, 31, 33, 64} {
		c, err := NewCipherConstantTime(make([]byte, n))
		if c != nil || err == nil {
			t.Errorf("NewCipherConstantTime(%d bytes) = (%v, %v), want error", n, c, err)
			continue
		}
		kse, ok := err.(KeySizeError)
		if !ok || int(kse) != n {
			t.Errorf("NewCipherConstantTime(%d bytes) error = %#v, want KeySizeError(%d)", n, err, n)
		}
	}

	if _, err := NewCipherConstantTime(make([]byte, KeySize)); err != nil {
		t.Errorf("NewCipherConstantTime(32 bytes): %v", err)
	}

	// NewCipherTableFree - псевдоним.
	a, err1 := NewCipherConstantTime(rfcKey)
	b, err2 := NewCipherTableFree(rfcKey)
	if err1 != nil || err2 != nil {
		t.Fatalf("constructors: %v, %v", err1, err2)
	}
	x, y := make([]byte, BlockSize), make([]byte, BlockSize)
	a.Encrypt(x, rfcPlain)
	b.Encrypt(y, rfcPlain)
	if !bytes.Equal(x, y) {
		t.Error("NewCipherTableFree and NewCipherConstantTime disagree")
	}
}

func TestConstantTimeKeyIsNotRetained(t *testing.T) {
	key := append([]byte{}, rfcKey...)
	c, err := NewCipherConstantTime(key)
	if err != nil {
		t.Fatal(err)
	}
	for i := range key {
		key[i] = 0
	}
	dst := make([]byte, BlockSize)
	c.Encrypt(dst, rfcPlain)
	expectHex(t, "ciphertext after key buffer is zeroed", dst, hx(rfcCipher))
}

func TestConstantTimeConcurrentUse(t *testing.T) {
	c := newCipherCT(t, rfcKey)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := make([]byte, BlockSize)
			for i := 0; i < 20; i++ {
				c.Encrypt(dst, rfcPlain)
				if !bytes.Equal(dst, rfcCipher) {
					t.Errorf("concurrent Encrypt gave %x", dst)
					return
				}
				c.Decrypt(dst, rfcCipher)
				if !bytes.Equal(dst, rfcPlain) {
					t.Errorf("concurrent Decrypt gave %x", dst)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzConstantTimeRoundTrip(f *testing.F) {
	f.Add(rfcKey, rfcPlain)
	f.Add(make([]byte, KeySize), make([]byte, BlockSize))
	f.Fuzz(func(t *testing.T, key, pt []byte) {
		if len(key) != KeySize || len(pt) != BlockSize {
			t.Skip()
		}
		c := newCipherCT(t, key)
		ct := make([]byte, BlockSize)
		c.Encrypt(ct, pt)
		if want, _ := refEncrypt(refRoundKeys(key), pt); !bytes.Equal(ct, want) {
			t.Fatalf("Encrypt mismatch: got %x, want %x", ct, want)
		}
		back := make([]byte, BlockSize)
		c.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Fatalf("round trip: got %x, want %x", back, pt)
		}
	})
}

func BenchmarkEncryptConstantTime(b *testing.B) {
	c := newCipherCT(b, rfcKey)
	dst := make([]byte, BlockSize)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Encrypt(dst, rfcPlain)
	}
}

func BenchmarkDecryptConstantTime(b *testing.B) {
	c := newCipherCT(b, rfcKey)
	dst := make([]byte, BlockSize)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Decrypt(dst, rfcCipher)
	}
}
