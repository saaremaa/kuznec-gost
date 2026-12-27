package kuznec

import (
	"bytes"
	"crypto/cipher"
	"testing"
)

// Смена ключа на месте должна давать то же, что создание нового шифра.
func TestRekeyInPlaceMatchesFreshCipher(t *testing.T) {
	key, data := testData(32), testData(1000)
	for name, mk := range map[string]func([]byte) (cipher.Block, error){
		"kuznechik": NewCipher, "kuznechik-ct": NewCipherConstantTime,
		"magma": NewMagma, "magma-ct": NewMagmaConstantTime,
	} {
		if !isBuiltinConstructor(mk) {
			t.Fatal(name, "not recognised")
		}
		// Обёртка заставляет идти прежним путём.
		wrapped := func(k []byte) (cipher.Block, error) { return mk(k) }
		if isBuiltinConstructor(wrapped) {
			t.Fatal(name, "wrapper recognised as built-in")
		}
		block, err := mk(key)
		if err != nil {
			t.Fatal(err)
		}
		n := block.BlockSize()
		run := func(f func([]byte) (cipher.Block, error)) [][]byte {
			ctr, err := NewCTRACPKMWith(f, key, data[:n/2], 2*n)
			if err != nil {
				t.Fatal(err)
			}
			cm, err := NewCTRACPKMMaster(key, data[:n/2], MasterConfig{SectionSize: 2 * n, KeyFrequency: 96, NewBlock: f})
			if err != nil {
				t.Fatal(err)
			}
			a, b := make([]byte, len(data)), make([]byte, len(data))
			ctr.XORKeyStream(a, data)
			cm.XORKeyStream(b, data)
			return [][]byte{a, b}
		}
		want, got := run(wrapped), run(mk)
		if !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) {
			t.Fatal(name, "mismatch")
		}
		// Расшифрование объектом после смены ключа (расписание dec).
		a, _ := mk(key)
		b, _ := mk(testData(64)[32:])
		a.(rekeyer).rekey(testData(64)[32:])
		x, y := make([]byte, n), make([]byte, n)
		a.Decrypt(x, data)
		b.Decrypt(y, data)
		if !bytes.Equal(x, y) {
			t.Fatal(name, "decrypt after rekey")
		}
	}
}

// Число выделений памяти не зависит от числа секций.
func TestSectionAllocations(t *testing.T) {
	key, buf := testData(32), testData(4096)
	out := make([]byte, 0, len(buf)+64)
	gcm, err := NewGCMACPKM(key, 32)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, key[:12], buf, nil)
	block, _ := NewCipher(key)
	mac, err := NewCMAC(block, 16)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		max float64
		f   func()
	}{
		"magma-ctr-acpkm": {12, func() {
			s, _ := NewCTRACPKMWith(NewMagma, key, key[:4], 32)
			s.XORKeyStream(buf, buf)
		}},
		"ctr-master": {20, func() {
			s, _ := NewCTRACPKMMaster(key, key[:8], MasterConfig{SectionSize: 32, KeyFrequency: 96})
			s.XORKeyStream(buf, buf)
		}},
		"ctr-acpkm": {12, func() {
			s, _ := NewCTRACPKM(key, key[:8], 32)
			s.XORKeyStream(buf, buf)
		}},
		"gcm-seal": {12, func() { gcm.Seal(out, key[:12], buf, nil) }},
		"gcm-open": {12, func() { gcm.Open(out, key[:12], sealed, nil) }},
		"cfb-master": {20, func() {
			s, _ := NewCFBACPKMMasterDecrypter(key, key[:16], MasterConfig{SectionSize: 32, KeyFrequency: 96})
			s.XORKeyStream(buf, buf)
		}},
		"cbc-master": {20, func() {
			m, _ := NewCBCACPKMMasterDecrypter(key, key[:16], MasterConfig{SectionSize: 32, KeyFrequency: 96})
			m.CryptBlocks(buf, buf)
		}},
		"mac": {0, func() { mac.Reset(); mac.Write(buf); mac.Sum(out) }},
	} {
		if got := testing.AllocsPerRun(20, c.f); got > c.max {
			t.Errorf("%s: %v allocations, want <= %v", name, got, c.max)
		}
	}
}
