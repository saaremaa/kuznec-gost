package kuznec

import (
	"bytes"
	"crypto/cipher"
	"math/rand"
	"testing"
)

func TestTranspose64(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var a, b [64]uint64
	for i := range a {
		a[i] = r.Uint64()
	}
	b = a
	transpose64(&b)
	for i := range a {
		for j := range a {
			if a[i]>>j&1 != b[j]>>i&1 {
				t.Fatalf("bit %d,%d", i, j)
			}
		}
	}
}

// Пакетный путь должен совпадать с поблочным при любом числе блоков, в том
// числе на месте.
func TestBitslicedMatchesSingleBlock(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for name, mk := range map[string]func([]byte) (cipher.Block, error){
		"kuznechik": NewCipherConstantTime, "magma": NewMagmaConstantTime,
	} {
		for round := 0; round < 4; round++ {
			key := make([]byte, KeySize)
			r.Read(key)
			c, err := mk(key)
			if err != nil {
				t.Fatal(err)
			}
			n := c.BlockSize()
			for _, blocks := range []int{0, 1, 2, 3, 9, 10, 11, 13, 14, 15, 63, 64, 65, 77, 78, 133} {
				src := make([]byte, blocks*n)
				r.Read(src)
				for dir, f := range map[string]struct {
					one, many func(dst, src []byte)
				}{
					"encrypt": {c.Encrypt, c.(batchCipher).encryptBlocks},
					"decrypt": {c.Decrypt, c.(batchCipher).decryptBlocks},
				} {
					want := make([]byte, len(src))
					for i := 0; i < len(src); i += n {
						f.one(want[i:], src[i:])
					}
					got := append([]byte(nil), src...)
					f.many(got, got)
					if !bytes.Equal(got, want) {
						t.Fatalf("%s %s blocks=%d", name, dir, blocks)
					}
				}
			}
		}
	}
}

// Каждый из 256 байтов проходит через обе схемы S-блока.
func TestBitslicedSBox(t *testing.T) {
	for base := 0; base < 256; base += 64 {
		for name, c := range map[string]struct {
			f     func(*[8]uint64)
			table *[256]byte
		}{"S": {bsSBox, &sBox}, "S^-1": {bsSBoxInv, &sBoxInv}} {
			var x [8]uint64
			for j := 0; j < 64; j++ {
				for b := 0; b < 8; b++ {
					x[b] |= uint64((base+j)>>b&1) << j
				}
			}
			c.f(&x)
			for j := 0; j < 64; j++ {
				var v byte
				for b := 0; b < 8; b++ {
					v |= byte(x[b]>>j&1) << b
				}
				if v != c.table[base+j] {
					t.Fatalf("%s[%d] = %#x", name, base+j, v)
				}
			}
		}
	}
}

func BenchmarkBitsliced(b *testing.B) {
	for name, mk := range map[string]func([]byte) (cipher.Block, error){
		"kuznechik": NewCipherConstantTime, "magma": NewMagmaConstantTime,
	} {
		c, _ := mk(make([]byte, KeySize))
		n := c.BlockSize()
		one, buf := make([]byte, n), make([]byte, 64*n)
		b.Run(name+"/single", func(b *testing.B) {
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				c.Encrypt(one, one)
			}
		})
		b.Run(name+"/x64", func(b *testing.B) {
			b.SetBytes(int64(len(buf)))
			for i := 0; i < b.N; i++ {
				c.(batchCipher).encryptBlocks(buf, buf)
			}
		})
		dec := c.(batchCipher).decryptBlocks
		b.Run(name+"/x64-decrypt", func(b *testing.B) {
			b.SetBytes(int64(len(buf)))
			for i := 0; i < b.N; i++ {
				dec(buf, buf)
			}
		})
	}
}

// Каждый из 16 входов каждого S-блока «Магмы» в одиночном безтабличном пути.
func TestMagmaTCTAllInputs(t *testing.T) {
	for v := uint32(0); v < 16; v++ {
		x := v * 0x11111111
		var want uint32
		for i := 0; i < 8; i++ {
			want |= uint32(magmaSBox[i][v]) << (4 * i)
		}
		if got := magmaTCT(x); got != want {
			t.Fatalf("t(%#x) = %#x, want %#x", x, got, want)
		}
	}
}

// Каждое значение байта на каждой из 16 позиций в одиночном безтабличном пути.
func TestCTSBoxAllBytesAllPositions(t *testing.T) {
	for v := 0; v < 256; v++ {
		var in, s, inv [BlockSize]byte
		for j := range in {
			in[j] = byte(v + 17*j)
			s[j], inv[j] = sBox[in[j]], sBoxInv[in[j]]
		}
		if got := ctS(loadBlock(in[:])); got != loadBlock(s[:]) {
			t.Fatalf("ctS, v=%d", v)
		}
		if got := ctSInv(loadBlock(in[:])); got != loadBlock(inv[:]) {
			t.Fatalf("ctSInv, v=%d", v)
		}
	}
}
