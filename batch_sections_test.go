package kuznec

import (
	"bytes"
	"crypto/cipher"
	"math/rand"
	"testing"
)

// Пакетный путь должен давать то же, что поблочный. Эталон получается подачей
// данных по одному блоку и меньше: пакеты тогда не включаются.
func TestSequentialBatchesMatchSingleBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	key, src := testData(32), testData(3000)
	for _, mk := range []func([]byte) (cipher.Block, error){
		NewCipher, NewMagma, NewCipherConstantTime, NewMagmaConstantTime,
	} {
		block, err := mk(key)
		if err != nil {
			t.Fatal(err)
		}
		n := block.BlockSize()
		iv := testData(3 * n)
		for _, section := range []int{n, 3 * n, 64 * n, 200 * n} {
			cfg := MasterConfig{SectionSize: section, KeyFrequency: 96, NewBlock: mk}
			streams := map[string]func() (cipher.Stream, error){
				"ctr-acpkm":   func() (cipher.Stream, error) { return NewCTRACPKMWith(mk, key, iv[:n/2], section) },
				"ctr-master":  func() (cipher.Stream, error) { return NewCTRACPKMMaster(key, iv[:n/2], cfg) },
				"cfb-master":  func() (cipher.Stream, error) { return NewCFBACPKMMasterDecrypter(key, iv[:n], cfg) },
				"cfb":         func() (cipher.Stream, error) { return NewCFBDecrypter(block, iv[:n]) },
				"cfb-long-iv": func() (cipher.Stream, error) { return NewCFBDecrypter(block, iv) },
			}
			for name, mkStream := range streams {
				run := func(step func() int) []byte {
					s, err := mkStream()
					if err != nil {
						t.Fatal(name, err)
					}
					out := append([]byte(nil), src...)
					for off := 0; off < len(out); {
						end := min(off+step(), len(out))
						s.XORKeyStream(out[off:end], out[off:end])
						off = end
					}
					return out
				}
				want := run(func() int { return n })
				for _, step := range []func() int{
					func() int { return len(src) },
					func() int { return 1 + r.Intn(700) },
				} {
					if !bytes.Equal(run(step), want) {
						t.Fatalf("%s n=%d section=%d: mismatch", name, n, section)
					}
				}
			}
			data := src[:len(src)/n*n]
			one, err := NewCBCACPKMMasterDecrypter(key, iv[:n], cfg)
			if err != nil {
				t.Fatal(err)
			}
			many, err := NewCBCACPKMMasterDecrypter(key, iv[:n], cfg)
			if err != nil {
				t.Fatal(err)
			}
			want := make([]byte, len(data))
			for i := 0; i < len(data); i += n {
				one.CryptBlocks(want[i:i+n], data[i:i+n])
			}
			got := append([]byte(nil), data...)
			many.CryptBlocks(got[:101*n], got[:101*n])
			many.CryptBlocks(got[101*n:], got[101*n:])
			if !bytes.Equal(got, want) {
				t.Fatalf("cbc-master n=%d section=%d: mismatch", n, section)
			}
		}
	}
}
