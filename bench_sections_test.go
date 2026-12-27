package kuznec

import (
	"crypto/cipher"
	"fmt"
	"testing"
)

// BenchmarkSectionModes сравнивает последовательные и параллельные режимы со
// сменой ключа (ACPKM, ACPKM-Master) и расшифрование CFB:
//
//	go test -run '^$' -bench 'SectionModes/' -cpu 2,4,8
//
// section - длина секции ACPKM в байтах. Ключи секций выводятся
// последовательно, поэтому чем она короче, тем меньше выигрыш.
func BenchmarkSectionModes(b *testing.B) {
	key := make([]byte, KeySize)
	iv, icn, nonce := key[:BlockSize], key[:BlockSize/2], key[:12]
	master := func(section int) MasterConfig {
		return MasterConfig{SectionSize: section, KeyFrequency: 4096}
	}
	check := func(b *testing.B, err error) {
		b.Helper()
		if err != nil {
			b.Fatal(err)
		}
	}
	stream := func(b *testing.B, s cipher.Stream, err error) func([]byte) {
		check(b, err)
		return func(p []byte) { s.XORKeyStream(p, p) }
	}
	seal := func(b *testing.B, a cipher.AEAD, err error) func([]byte) {
		check(b, err)
		var out []byte
		return func(p []byte) { out = a.Seal(out[:0], nonce, p, nil) }
	}
	modes := []struct {
		name string
		new  func(b *testing.B, section, workers int) func([]byte)
	}{
		{"CTR-ACPKM", func(b *testing.B, n, w int) func([]byte) {
			s, err := NewCTRACPKMParallel(key, icn, n, w)
			return stream(b, s, err)
		}},
		{"GCM-ACPKM", func(b *testing.B, n, w int) func([]byte) {
			a, err := NewGCMACPKMParallel(key, n, w)
			return seal(b, a, err)
		}},
		{"CTR-Master", func(b *testing.B, n, w int) func([]byte) {
			s, err := NewCTRACPKMMasterParallel(key, icn, master(n), w)
			return stream(b, s, err)
		}},
		{"GCM-Master", func(b *testing.B, n, w int) func([]byte) {
			a, err := NewGCMACPKMMasterParallel(key, 12, 16, master(n), w)
			return seal(b, a, err)
		}},
		{"CBC-Master-dec", func(b *testing.B, n, w int) func([]byte) {
			m, err := NewCBCACPKMMasterDecrypterParallel(key, iv, master(n), w)
			check(b, err)
			return func(p []byte) { m.CryptBlocks(p, p) }
		}},
		{"CFB-Master-dec", func(b *testing.B, n, w int) func([]byte) {
			s, err := NewCFBACPKMMasterDecrypterParallel(key, iv, master(n), w)
			return stream(b, s, err)
		}},
		{"CFB-dec", func(b *testing.B, _, w int) func([]byte) {
			block, err := NewCipher(key)
			check(b, err)
			s, err := NewCFBDecrypterParallel(block, iv, w)
			return stream(b, s, err)
		}},
	}
	run := func(name string, mode, section, size int) {
		for _, v := range []struct {
			name    string
			workers int
		}{{"sequential", 0}, {"auto", -1}} {
			b.Run(name+"/"+v.name, func(b *testing.B) {
				f := modes[mode].new(b, section, v.workers)
				buf := make([]byte, size)
				b.SetBytes(int64(size))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					f(buf)
				}
			})
		}
	}
	for i, m := range modes {
		for _, size := range []int{32 << 10, 1 << 20} {
			name := fmt.Sprintf("%s/section=4096/%s", m.name, sizeLabel(size))
			if m.name == "CFB-dec" { // секций нет
				name = fmt.Sprintf("%s/%s", m.name, sizeLabel(size))
			}
			run(name, i, 4096, size)
		}
	}
	// Влияние длины секции - на CTR-ACPKM.
	for _, section := range []int{64, 512, 1024, 2048} {
		run(fmt.Sprintf("CTR-ACPKM/section=%d/1MiB", section), 0, section, 1<<20)
	}
}
