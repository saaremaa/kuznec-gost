package kuznec

import (
	"bytes"
	"crypto/cipher"
	"testing"
)

// FuzzParallelModes проверяет, что пакетные и параллельные режимы (ECB, CTR,
// расшифрование CBC, MGM) дают в точности то же, что поблочное вычисление, для
// произвольных ключей, данных, длин, числа рабочих горутин и разбиений сообщения
// на вызовы. Эталоны используют только одноблочные Encrypt/Decrypt (см.
// parallel_test.go), а эталон MGM - тот же режим над шифром, у которого пакетный
// путь скрыт.
//
//	go test -run '^$' -fuzz FuzzParallelModes -fuzztime 60s
func FuzzParallelModes(f *testing.F) {
	f.Add(uint8(0), uint8(2), uint8(1), uint8(7), make([]byte, 32+200))
	f.Add(uint8(1), uint8(0), uint8(0), uint8(0), make([]byte, 32))
	f.Add(uint8(2), uint8(4), uint8(2), uint8(33), bytes.Repeat([]byte{0xA5}, 32+700))
	f.Add(uint8(3), uint8(5), uint8(3), uint8(100), bytes.Repeat([]byte{0x01, 0x80}, 200))

	f.Fuzz(func(t *testing.T, sel, wsel, ksel, split uint8, in []byte) {
		old := parallelMinChunk
		parallelMinChunk = 64
		defer func() { parallelMinChunk = old }()

		// Первые 32 байта - ключ (дополненный нулями), остальное - данные.
		key := make([]byte, MagmaKeySize)
		data := in
		if len(in) >= len(key) {
			copy(key, in)
			data = in[len(key):]
		} else {
			copy(key, in)
			data = nil
		}
		if len(data) > 4000 {
			data = data[:4000]
		}

		var blk cipher.Block
		var err error
		switch sel % 4 {
		case 0:
			blk, err = NewCipher(key)
		case 1:
			blk, err = NewMagma(key)
		case 2:
			blk, err = NewCipher(key)
		default:
			blk, err = NewMagma(key)
		}
		if err != nil {
			t.Fatal(err)
		}
		if sel%4 == 2 { // тот же шифр через общий путь
			blk = plainBlock{blk}
		}
		n := blk.BlockSize()
		workers := int(wsel%6) - 1 // -1 (по одной на CPU), 0, 1 ... 4

		// ECB: только целые блоки.
		whole := data[:len(data)/n*n]
		for _, dec := range []bool{false, true} {
			want := refParECB(blk, whole, dec)
			var m cipher.BlockMode
			if dec {
				m, err = NewECBDecrypterParallel(blk, workers)
			} else {
				m, err = NewECBEncrypterParallel(blk, workers)
			}
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(whole))
			m.CryptBlocks(got, whole)
			if !bytes.Equal(got, want) {
				t.Fatalf("ECB dec=%v workers=%d len=%d differs", dec, workers, len(whole))
			}
			inpl := append([]byte(nil), whole...)
			m.CryptBlocks(inpl, inpl)
			if !bytes.Equal(inpl, want) {
				t.Fatalf("ECB in place dec=%v workers=%d len=%d differs", dec, workers, len(whole))
			}
		}

		// CTR, за один вызов и за два куска.
		icn := make([]byte, n/2)
		copy(icn, key)
		wantCTR := refParCTR(blk, icn, data)
		s, err := NewCTRParallel(blk, icn, workers)
		if err != nil {
			t.Fatal(err)
		}
		gotCTR := make([]byte, len(data))
		cut := 0
		if len(data) > 0 {
			cut = int(split) % (len(data) + 1)
		}
		s.XORKeyStream(gotCTR[:cut], data[:cut])
		s.XORKeyStream(gotCTR[cut:], data[cut:])
		if !bytes.Equal(gotCTR, wantCTR) {
			t.Fatalf("CTR workers=%d len=%d cut=%d differs", workers, len(data), cut)
		}

		// Расшифрование CBC с IV от одного до трёх блоков, за два вызова,
		// второй - на месте.
		k := 1 + int(ksel%3)
		iv := make([]byte, k*n)
		copy(iv, key[8:])
		wantCBC := refParCBCDecrypt(blk, iv, whole)
		d, err := NewCBCDecrypterParallel(blk, iv, workers)
		if err != nil {
			t.Fatal(err)
		}
		gotCBC := append([]byte(nil), whole...)
		bcut := 0
		if len(whole) > 0 {
			bcut = (int(split) % (len(whole)/n + 1)) * n
		}
		d.CryptBlocks(gotCBC[:bcut], gotCBC[:bcut])
		d.CryptBlocks(gotCBC[bcut:], gotCBC[bcut:])
		if !bytes.Equal(gotCBC, wantCBC) {
			t.Fatalf("CBC k=%d workers=%d len=%d cut=%d differs", k, workers, len(whole), bcut)
		}

		// MGM в сравнении с тем же режимом через общий путь; пропускается для
		// пустого сообщения и пустых данных одновременно, которые MGM отвергает.
		if len(data) == 0 {
			return
		}
		adLen := int(split) % (len(data) + 1)
		ad, pt := data[:adLen], data[adLen:]
		if len(pt) == 0 && len(ad) == 0 {
			return
		}
		nonce := make([]byte, n)
		copy(nonce, key[16:])
		nonce[0] &= 0x7f
		ref, err := NewMGM(plainBlock{blk}, n)
		if err != nil {
			t.Fatal(err)
		}
		a, err := NewMGMParallel(blk, n, workers)
		if err != nil {
			t.Fatal(err)
		}
		want := ref.Seal(nil, nonce, pt, ad)
		got := a.Seal(nil, nonce, pt, ad)
		if !bytes.Equal(got, want) {
			t.Fatalf("MGM workers=%d ad=%d pt=%d: Seal differs", workers, len(ad), len(pt))
		}
		back, err := a.Open(nil, nonce, want, ad)
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("MGM workers=%d ad=%d pt=%d: Open failed: %v", workers, len(ad), len(pt), err)
		}
	})
}
