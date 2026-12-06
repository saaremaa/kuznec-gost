package kuznec

import "testing"

// Бенчмарки ACPKM в других тестовых файлах используют 32-байтовую секцию,
// которая переключает ключ каждые два блока и является худшим случаем.
// Здесь используется 4096-байтовая секция, как в gost-engine для Kuznyechik,
// что ближе к реальному использованию.

func BenchmarkCTRACPKMSection4096_64K(b *testing.B) {
	s, err := NewCTRACPKM(rfcKey, mustHex("0102030405060708"), 4096)
	if err != nil {
		b.Fatal(err)
	}
	src := make([]byte, 64<<10)
	dst := make([]byte, len(src))
	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.XORKeyStream(dst, src)
	}
}

func BenchmarkGCMACPKMSection4096_64K(b *testing.B) {
	aead, err := NewGCMACPKM(gostKey, 4096)
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	buf := make([]byte, 64<<10)
	out := make([]byte, 0, len(buf)+aead.Overhead())
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = aead.Seal(out[:0], nonce, buf, nil)
	}
}
