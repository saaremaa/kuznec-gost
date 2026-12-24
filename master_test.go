package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"math/rand"
	"testing"
)

func newBlockFor(name string) func([]byte) (cipher.Block, error) {
	switch name {
	case "aes":
		return aes.NewCipher
	case "des3":
		return des.NewTripleDESCipher
	}
	panic("unknown cipher " + name)
}

// chunked подаёт данные в f кусками псевдослучайного размера.
func chunked(rng *rand.Rand, data []byte, f func([]byte)) {
	for len(data) > 0 {
		n := 1 + rng.Intn(40)
		if n > len(data) {
			n = len(data)
		}
		f(data[:n])
		data = data[n:]
	}
}

// TestMasterVectors проверяет каждый режим по векторам, полученным с помощью
// независимой реализации на Python (testdata/gen_master_vectors.py), которая
// буквально реализует RFC 8645, раздел 6.3.
func TestMasterVectors(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, v := range masterVectors {
		cfg := MasterConfig{SectionSize: v.section, KeyFrequency: v.freq, NewBlock: newBlockFor(v.cipher)}
		name := v.cipher + "/" + v.mode

		switch v.mode {
		case "ctr":
			for _, chunks := range []bool{false, true} {
				s, err := NewCTRACPKMMaster(v.key, v.iv, cfg)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				got := make([]byte, len(v.in))
				if chunks {
					off := 0
					chunked(rng, v.in, func(p []byte) {
						s.XORKeyStream(got[off:off+len(p)], p)
						off += len(p)
					})
				} else {
					s.XORKeyStream(got, v.in)
				}
				if !bytes.Equal(got, v.out) {
					t.Errorf("%s len=%d chunks=%v: got %x want %x", name, len(v.in), chunks, got, v.out)
				}
			}

		case "cbc":
			enc, err := NewCBCACPKMMasterEncrypter(v.key, v.iv, cfg)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := make([]byte, len(v.in))
			// Подаём блоками, чтобы проверить состояние, сохраняемое между
			// вызовами.
			bs := enc.BlockSize()
			for off := 0; off < len(v.in); off += bs {
				enc.CryptBlocks(got[off:off+bs], v.in[off:off+bs])
			}
			if !bytes.Equal(got, v.out) {
				t.Errorf("%s len=%d encrypt: got %x want %x", name, len(v.in), got, v.out)
			}
			dec, err := NewCBCACPKMMasterDecrypter(v.key, v.iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			back := make([]byte, len(v.out))
			dec.CryptBlocks(back, v.out)
			if !bytes.Equal(back, v.in) {
				t.Errorf("%s len=%d decrypt mismatch", name, len(v.in))
			}
			// Расшифрование на месте.
			buf := append([]byte(nil), v.out...)
			dec2, _ := NewCBCACPKMMasterDecrypter(v.key, v.iv, cfg)
			dec2.CryptBlocks(buf, buf)
			if !bytes.Equal(buf, v.in) {
				t.Errorf("%s len=%d in-place decrypt mismatch", name, len(v.in))
			}

		case "cfb":
			enc, err := NewCFBACPKMMasterEncrypter(v.key, v.iv, cfg)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := make([]byte, len(v.in))
			off := 0
			chunked(rng, v.in, func(p []byte) {
				enc.XORKeyStream(got[off:off+len(p)], p)
				off += len(p)
			})
			if !bytes.Equal(got, v.out) {
				t.Errorf("%s len=%d encrypt: got %x want %x", name, len(v.in), got, v.out)
			}
			dec, err := NewCFBACPKMMasterDecrypter(v.key, v.iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			back := make([]byte, len(v.out))
			off = 0
			chunked(rng, v.out, func(p []byte) {
				dec.XORKeyStream(back[off:off+len(p)], p)
				off += len(p)
			})
			if !bytes.Equal(back, v.in) {
				t.Errorf("%s len=%d decrypt mismatch", name, len(v.in))
			}

		case "omac":
			h, err := NewOMACACPKMMaster(v.key, v.tag, cfg)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// Целое сообщение, сообщение кусками, идемпотентность Sum,
			// повторное использование после Reset.
			h.Write(v.in)
			if got := h.Sum(nil); !bytes.Equal(got, v.out) {
				t.Errorf("%s len=%d: got %x want %x", name, len(v.in), got, v.out)
			}
			if got := h.Sum([]byte("p")); !bytes.Equal(got, append([]byte("p"), v.out...)) {
				t.Errorf("%s: Sum is not idempotent / does not append", name)
			}
			h.Reset()
			chunked(rng, v.in, func(p []byte) { h.Write(p) })
			if got := h.Sum(nil); !bytes.Equal(got, v.out) {
				t.Errorf("%s len=%d after Reset, chunked: got %x want %x", name, len(v.in), got, v.out)
			}

		case "gcm":
			aead, err := NewGCMACPKMMaster(v.key, len(v.iv), 16, cfg)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			want := append(append([]byte(nil), v.out...), v.outTag...)
			got := aead.Seal(nil, v.iv, v.in, v.aad)
			if !bytes.Equal(got, want) {
				t.Errorf("%s len=%d Seal: got %x want %x", name, len(v.in), got, want)
			}
			back, err := aead.Open(nil, v.iv, want, v.aad)
			if err != nil || !bytes.Equal(back, v.in) {
				t.Errorf("%s len=%d Open: %x, %v", name, len(v.in), back, err)
			}
			bad := append([]byte(nil), want...)
			bad[len(bad)-1] ^= 1
			if _, err := aead.Open(nil, v.iv, bad, v.aad); !errors.Is(err, ErrGCMACPKMOpen) {
				t.Errorf("%s: tampered tag: err = %v", name, err)
			}
			if len(v.out) > 0 {
				bad = append([]byte(nil), want...)
				bad[0] ^= 1
				if _, err := aead.Open(nil, v.iv, bad, v.aad); !errors.Is(err, ErrGCMACPKMOpen) {
					t.Errorf("%s: tampered ciphertext: err = %v", name, err)
				}
			}

		default:
			t.Fatalf("unknown mode %q", v.mode)
		}
	}
}

// refMasterKeys - буквальная запись ACPKM-Master через обычные вызовы ECB:
// CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l}). Она не разделяет код с
// рабочей реализацией, кроме блочного шифра.
func refMasterKeys(newBlock func([]byte) (cipher.Block, error), key []byte, T, d, l int) [][]byte {
	blk, _ := newBlock(key)
	n := blk.BlockSize()
	ctr := make([]byte, n)
	for i := 0; i < n/2; i++ {
		ctr[i] = 0xFF
	}
	var ks []byte
	cur := append([]byte(nil), key...)
	for b := 0; len(ks) < d*l; b++ {
		if b > 0 && b%(T/n) == 0 {
			// ACPKM(cur) - выработка следующего ключа.
			var next []byte
			cb, _ := newBlock(cur)
			for i := 0; len(next) < len(cur); i++ {
				out := make([]byte, n)
				cb.Encrypt(out, acpkmD[i*n:(i+1)*n])
				next = append(next, out...)
			}
			cur = next[:len(cur)]
		}
		cb, _ := newBlock(cur)
		out := make([]byte, n)
		cb.Encrypt(out, ctr)
		ks = append(ks, out...)
		for i := n - 1; i >= n/2; i-- {
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
	}
	res := make([][]byte, l)
	for i := range res {
		res[i] = ks[i*d : (i+1)*d]
	}
	return res
}

func TestACPKMMasterMatchesReference(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	for _, ctor := range []struct {
		name string
		f    func([]byte) (cipher.Block, error)
	}{{"table", NewCipher}, {"ct", NewCipherConstantTime}} {
		for _, freq := range []int{32, 64, 96, 160} {
			cfg := MasterConfig{KeyFrequency: freq, NewBlock: ctor.f}
			for _, l := range []int{0, 1, 2, 3, 5, 17} {
				got, err := ACPKMMaster(key, 32, l, cfg)
				if err != nil {
					t.Fatalf("%s freq=%d l=%d: %v", ctor.name, freq, l, err)
				}
				var want []byte
				for _, k := range refMasterKeys(ctor.f, key, freq, 32, l) {
					want = append(want, k...)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%s freq=%d l=%d: got %x want %x", ctor.name, freq, l, got, want)
				}
			}
		}
	}
}

// При кратных соотношениях T* и N определение говорит, что ACPKM-Master - это
// CTR-ACPKM над нулевым сообщением с ICN 1^{n/2}: проверим это по независимой
// реализации CTR-ACPKM.
func TestACPKMMasterIsCTRACPKM(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	for _, freq := range []int{32, 64, 128} {
		got, err := ACPKMMaster(key, 16, 20, MasterConfig{KeyFrequency: freq})
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewCTRACPKM(key, bytes.Repeat([]byte{0xFF}, 8), freq)
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, 16*20)
		s.XORKeyStream(want, want)
		if !bytes.Equal(got, want) {
			t.Errorf("freq=%d: ACPKMMaster differs from CTR-ACPKM keystream", freq)
		}
	}
}

// TestMasterKuznyechikRandom сравнивает каждый рабочий режим с записью
// псевдокода RFC, использующей ключи, выработанные ACPKMMaster, с Kuznyechik
// (табличным и работающим за постоянное время) на случайных параметрах.
func TestMasterKuznyechikRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 40; iter++ {
		key := make([]byte, 32)
		rng.Read(key)
		secBlocks := 1 + rng.Intn(4)
		cfg := MasterConfig{
			SectionSize:  secBlocks * BlockSize,
			KeyFrequency: 32 * (1 + rng.Intn(3)),
		}
		if iter%2 == 1 {
			cfg.NewBlock = NewCipherConstantTime
		}
		blocks := 1 + rng.Intn(12)
		msg := make([]byte, blocks*BlockSize-rng.Intn(BlockSize))
		rng.Read(msg)
		l := (len(msg) + cfg.SectionSize - 1) / cfg.SectionSize
		keys, err := ACPKMMaster(key, 32, l, cfg)
		if err != nil {
			t.Fatal(err)
		}
		sectionCipher := func(j int) cipher.Block { // j - индекс блока с 1
			i := (j*BlockSize + cfg.SectionSize - 1) / cfg.SectionSize
			b, _ := NewCipher(keys[(i-1)*32 : i*32])
			return b
		}

		// CBC.
		full := msg[:len(msg)/BlockSize*BlockSize]
		if len(full) > 0 {
			iv := make([]byte, BlockSize)
			rng.Read(iv)
			enc, err := NewCBCACPKMMasterEncrypter(key, iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(full))
			enc.CryptBlocks(got, full)
			prev := iv
			var want []byte
			for j := 1; j <= len(full)/BlockSize; j++ {
				x := make([]byte, BlockSize)
				for i := range x {
					x[i] = full[(j-1)*BlockSize+i] ^ prev[i]
				}
				c := make([]byte, BlockSize)
				sectionCipher(j).Encrypt(c, x)
				want = append(want, c...)
				prev = c
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("iter %d: CBC mismatch", iter)
			}
		}

		// CTR.
		icn := make([]byte, 8)
		rng.Read(icn)
		s, err := NewCTRACPKMMaster(key, icn, cfg)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		s.XORKeyStream(got, msg)
		ctr := append(append([]byte(nil), icn...), make([]byte, 8)...)
		var ks []byte
		for j := 1; j <= (len(msg)+BlockSize-1)/BlockSize; j++ {
			b := make([]byte, BlockSize)
			sectionCipher(j).Encrypt(b, ctr)
			ks = append(ks, b...)
			incCounter(ctr[8:])
		}
		for i := range msg {
			if got[i] != msg[i]^ks[i] {
				t.Fatalf("iter %d: CTR mismatch at %d", iter, i)
			}
		}

		// Прямое и обратное преобразование через AEAD с ассоциированными
		// данными.
		aead, err := NewGCMACPKMMaster(key, 12, 16, cfg)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, 12)
		rng.Read(nonce)
		ad := make([]byte, rng.Intn(40))
		rng.Read(ad)
		sealed := aead.Seal(nil, nonce, msg, ad)
		back, err := aead.Open(nil, nonce, sealed, ad)
		if err != nil || !bytes.Equal(back, msg) {
			t.Fatalf("iter %d: GCM round trip: %v", iter, err)
		}
	}
}

func TestMasterValidation(t *testing.T) {
	key := make([]byte, 32)
	good := MasterConfig{SectionSize: 64, KeyFrequency: 64}

	if _, err := NewCTRACPKMMaster(key, make([]byte, 8), good); err != nil {
		t.Fatalf("good config: %v", err)
	}

	var secErr SectionSizeError
	for _, n := range []int{0, -16, 17} {
		cfg := good
		cfg.SectionSize = n
		if _, err := NewCTRACPKMMaster(key, make([]byte, 8), cfg); !errors.As(err, &secErr) {
			t.Errorf("section size %d: err = %v", n, err)
		}
	}
	var freqErr FrequencyError
	for _, f := range []int{0, -32, 16, 33, 48} { // должно делиться на 32 и 16
		cfg := good
		cfg.KeyFrequency = f
		if _, err := NewCTRACPKMMaster(key, make([]byte, 8), cfg); !errors.As(err, &freqErr) {
			t.Errorf("frequency %d: err = %v", f, err)
		}
		if _, err := ACPKMMaster(key, 32, 1, cfg); !errors.As(err, &freqErr) {
			t.Errorf("ACPKMMaster frequency %d: err = %v", f, err)
		}
	}
	for _, kl := range []int{0, 15, 65} {
		if _, err := NewCTRACPKMMaster(make([]byte, kl), make([]byte, 8), good); err == nil {
			t.Errorf("key length %d accepted", kl)
		}
	}
	var icnErr ICNError
	if _, err := NewCTRACPKMMaster(key, make([]byte, 3), good); !errors.As(err, &icnErr) {
		t.Errorf("short ICN: %v", err)
	}
	var ivErr IVSizeError
	if _, err := NewCBCACPKMMasterEncrypter(key, make([]byte, 32), good); !errors.As(err, &ivErr) {
		t.Errorf("CBC IV of two blocks: %v", err)
	}
	if _, err := NewCFBACPKMMasterDecrypter(key, nil, good); !errors.As(err, &ivErr) {
		t.Errorf("CFB empty IV: %v", err)
	}
	if _, err := NewGCMACPKMMaster(key, 7, 16, good); !errors.As(err, &icnErr) {
		t.Errorf("GCM nonce size 7: %v", err)
	}
	var tagErr TagSizeError
	if _, err := NewGCMACPKMMaster(key, 12, 3, good); !errors.As(err, &tagErr) {
		t.Errorf("GCM tag size 3: %v", err)
	}
	if _, err := NewGCMACPKMMaster(key, 12, 16, MasterConfig{
		SectionSize: 32, KeyFrequency: 32,
		NewBlock: func(k []byte) (cipher.Block, error) { return fakeBlock{8}, nil },
	}); err == nil {
		t.Error("GCM with 64-bit block accepted")
	}
	var macErr MACSizeError
	omac := MasterConfig{SectionSize: 64, KeyFrequency: 96}
	if _, err := NewOMACACPKMMaster(key, 0, omac); !errors.As(err, &macErr) {
		t.Errorf("OMAC tag size 0: %v", err)
	}
	if _, err := NewOMACACPKMMaster(key, 17, omac); !errors.As(err, &macErr) {
		t.Errorf("OMAC tag size 17: %v", err)
	}
	// Ключевой материал OMAC равен key+block = 48 байт, поэтому 64 не кратно.
	if _, err := NewOMACACPKMMaster(key, 16, MasterConfig{SectionSize: 64, KeyFrequency: 64}); !errors.As(err, &freqErr) {
		t.Errorf("OMAC frequency 64: %v", err)
	}

	boom := errors.New("boom")
	failing := MasterConfig{SectionSize: 32, KeyFrequency: 32,
		NewBlock: func([]byte) (cipher.Block, error) { return nil, boom }}
	if _, err := NewCTRACPKMMaster(key, make([]byte, 8), failing); !errors.Is(err, boom) {
		t.Errorf("constructor error not propagated: %v", err)
	}
	nilBlock := MasterConfig{SectionSize: 32, KeyFrequency: 32,
		NewBlock: func([]byte) (cipher.Block, error) { return nil, nil }}
	if _, err := NewCTRACPKMMaster(key, make([]byte, 8), nilBlock); err == nil {
		t.Error("nil block accepted")
	}
	if _, err := ACPKMMaster(key, 0, 1, good); err == nil {
		t.Error("d = 0 accepted")
	}
	if _, err := ACPKMMaster(key, 32, -1, good); err == nil {
		t.Error("negative l accepted")
	}
}

func TestMasterPanics(t *testing.T) {
	key := make([]byte, 32)
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 32}

	cbc, _ := NewCBCACPKMMasterEncrypter(key, make([]byte, 16), cfg)
	mustPanic(t, "CBC partial block", func() { cbc.CryptBlocks(make([]byte, 17), make([]byte, 17)) })
	mustPanic(t, "CBC short dst", func() { cbc.CryptBlocks(make([]byte, 15), make([]byte, 16)) })
	cfb, _ := NewCFBACPKMMasterEncrypter(key, make([]byte, 16), cfg)
	mustPanic(t, "CFB short dst", func() { cfb.XORKeyStream(make([]byte, 1), make([]byte, 2)) })
	ctr, _ := NewCTRACPKMMaster(key, make([]byte, 8), cfg)
	mustPanic(t, "CTR short dst", func() { ctr.XORKeyStream(make([]byte, 1), make([]byte, 2)) })
	aead, _ := NewGCMACPKMMaster(key, 12, 16, cfg)
	mustPanic(t, "GCM nonce size", func() { aead.Seal(nil, make([]byte, 11), nil, nil) })

	// Если ключ секции невозможно построить посреди сообщения, возникает
	// паника, и затем поток продолжает отказывать.
	boom := errors.New("boom")
	calls := 0
	failLater := cfg
	failLater.NewBlock = func(k []byte) (cipher.Block, error) {
		calls++
		if calls > 3 {
			return nil, boom
		}
		return NewCipher(k)
	}
	s, err := NewCTRACPKMMaster(key, make([]byte, 8), failLater)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16*8)
	func() {
		defer func() {
			if r := recover(); r != boom {
				t.Errorf("panic = %v, want %v", r, boom)
			}
		}()
		s.XORKeyStream(buf, buf)
	}()
	func() {
		defer func() {
			if r := recover(); r != boom {
				t.Errorf("second panic = %v, want %v", r, boom)
			}
		}()
		s.XORKeyStream(buf[:1], buf[:1])
	}()
}

// spyBlock оборачивает шифр Kuznyechik и записывает вызовы затирания.
type spyBlock struct {
	cipher.Block
	wiped *bool
}

func (s spyBlock) wipe() {
	*s.wiped = true
	wipeBlock(s.Block)
}

// spyFactory возвращает NewBlock, который записывает каждый созданный им шифр.
func spyFactory() (func([]byte) (cipher.Block, error), *[]*bool) {
	var all []*bool
	return func(k []byte) (cipher.Block, error) {
		b, err := NewCipher(k)
		if err != nil {
			return nil, err
		}
		w := new(bool)
		all = append(all, w)
		return spyBlock{b, w}, nil
	}, &all
}

func TestSectionCiphersAreWiped(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")

	t.Run("CTR-ACPKM wipes superseded section ciphers", func(t *testing.T) {
		f, all := spyFactory()
		s, err := NewCTRACPKMWith(f, key, make([]byte, 8), 32)
		if err != nil {
			t.Fatal(err)
		}
		s.XORKeyStream(make([]byte, 16*10), make([]byte, 16*10)) // пять секций
		if len(*all) != 5 {
			t.Fatalf("created %d ciphers, want 5", len(*all))
		}
		for i, w := range (*all)[:4] {
			if !*w {
				t.Errorf("section %d cipher was not wiped", i+1)
			}
		}
		if *(*all)[4] {
			t.Error("the cipher of the section in use was wiped")
		}
	})

	t.Run("CTR-ACPKM-Master", func(t *testing.T) {
		f, all := spyFactory()
		cfg := MasterConfig{SectionSize: 32, KeyFrequency: 64, NewBlock: f}
		s, err := NewCTRACPKMMaster(key, make([]byte, 8), cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.XORKeyStream(make([]byte, 16*10), make([]byte, 16*10))
		live := 0
		for _, w := range *all {
			if !*w {
				live++
			}
		}
		// В конце остаются живыми: текущий шифр секции и текущий шифр
		// мастер-ключа в KDF.
		if live != 2 {
			t.Errorf("%d ciphers still alive, want 2", live)
		}
	})

	t.Run("GCM-ACPKM Seal wipes everything it derives", func(t *testing.T) {
		f, all := spyFactory()
		aead, err := NewGCMACPKMWith(f, key, 32, 12, 16)
		if err != nil {
			t.Fatal(err)
		}
		before := len(*all) // долгоживущий шифр
		aead.Seal(nil, make([]byte, 12), make([]byte, 16*9), nil)
		if len(*all) <= before {
			t.Fatal("no section ciphers created")
		}
		for i, w := range (*all)[before:] {
			if !*w {
				t.Errorf("derived cipher %d not wiped after Seal", i)
			}
		}
		if *(*all)[0] {
			t.Error("the long-lived cipher was wiped")
		}
	})

	t.Run("GCM-ACPKM-Master Open wipes everything it derives", func(t *testing.T) {
		f, all := spyFactory()
		cfg := MasterConfig{SectionSize: 32, KeyFrequency: 64, NewBlock: f}
		aead, err := NewGCMACPKMMaster(key, 12, 16, cfg)
		if err != nil {
			t.Fatal(err)
		}
		afterNew := len(*all) // включает долгоживущий шифр K^1, который остаётся живым
		sealed := aead.Seal(nil, make([]byte, 12), make([]byte, 16*9), []byte("ad"))
		if len(*all) <= afterNew {
			t.Fatal("no section ciphers created")
		}
		for _, w := range (*all)[afterNew:] {
			if !*w {
				t.Error("derived cipher not wiped after Seal")
			}
		}
		if *(*all)[afterNew-1] {
			t.Error("the long-lived K^1 cipher was wiped")
		}
		n := len(*all)
		if _, err := aead.Open(nil, make([]byte, 12), sealed, []byte("ad")); err != nil {
			t.Fatal(err)
		}
		for _, w := range (*all)[n:] {
			if !*w {
				t.Error("derived cipher not wiped after Open")
			}
		}
	})

	t.Run("wipe destroys the key schedule", func(t *testing.T) {
		b, _ := NewCipher(key)
		b.(wiper).wipe()
		if *b.(*kuznechik) != (kuznechik{}) {
			t.Error("table cipher keys not cleared")
		}
		c, _ := NewCipherConstantTime(key)
		c.(wiper).wipe()
		if *c.(*kuznechikCT) != (kuznechikCT{}) {
			t.Error("constant-time cipher keys not cleared")
		}
	})
}

// Затёртая секция не должна менять результаты: одна и та же
// последовательность операций даёт одинаковый вывод независимо от того,
// затираются ли шифры (шпион затирает настоящие шифры Kuznyechik).
func TestWipingDoesNotChangeOutput(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	f, _ := spyFactory()
	a, _ := NewCTRACPKMWith(f, key, make([]byte, 8), 32)
	b, _ := NewCTRACPKM(key, make([]byte, 8), 32)
	x, y := make([]byte, 16*30), make([]byte, 16*30)
	a.XORKeyStream(x, x)
	b.XORKeyStream(y, y)
	if !bytes.Equal(x, y) {
		t.Error("output differs")
	}
}

func TestCounterExhaustion(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	blk, _ := NewCipher(key)

	catch := func(f func()) (v any) {
		defer func() { v = recover() }()
		f()
		return nil
	}

	t.Run("CTR", func(t *testing.T) {
		st, err := NewCTR(blk, make([]byte, 12)) // 32-битный счётчик
		if err != nil {
			t.Fatal(err)
		}
		s := st.(*ctrStream)
		copy(s.ctr[12:], []byte{0xFF, 0xFF, 0xFF, 0xFE}) // осталось два блока
		buf := make([]byte, 2*BlockSize)
		if v := catch(func() { s.XORKeyStream(buf, buf) }); v != nil {
			t.Fatalf("last two blocks: panic %v", v)
		}
		if v := catch(func() { s.XORKeyStream(buf[:1], buf[:1]) }); v != ErrCounterExhausted {
			t.Fatalf("panic = %v, want ErrCounterExhausted", v)
		}
		// Два допустимых блока должны были использовать разные счётчики.
		s2, _ := NewCTR(blk, make([]byte, 12))
		s3 := s2.(*ctrStream)
		copy(s3.ctr[12:], []byte{0xFF, 0xFF, 0xFF, 0xFE})
		z := make([]byte, 2*BlockSize)
		s3.XORKeyStream(z, z)
		if bytes.Equal(z[:16], z[16:]) {
			t.Error("keystream blocks repeated")
		}
	})

	t.Run("CTR-ACPKM", func(t *testing.T) {
		st, err := NewCTRACPKM(key, make([]byte, 12), 64, WithFullCounter())
		if err != nil {
			t.Fatal(err)
		}
		s := st.(*ctrACPKM)
		copy(s.ctr[12:], []byte{0xFF, 0xFF, 0xFF, 0xFF}) // остался один блок
		buf := make([]byte, BlockSize)
		if v := catch(func() { s.XORKeyStream(buf, buf) }); v != nil {
			t.Fatalf("last block: panic %v", v)
		}
		if v := catch(func() { s.XORKeyStream(buf[:1], buf[:1]) }); v != ErrCounterExhausted {
			t.Fatalf("panic = %v, want ErrCounterExhausted", v)
		}
		// Поток остаётся неработоспособным.
		if v := catch(func() { s.XORKeyStream(buf[:1], buf[:1]) }); v != ErrCounterExhausted {
			t.Fatalf("second panic = %v, want ErrCounterExhausted", v)
		}
	})

	t.Run("exact fit does not panic", func(t *testing.T) {
		st, _ := NewCTR(blk, make([]byte, 12))
		s := st.(*ctrStream)
		copy(s.ctr[12:], []byte{0xFF, 0xFF, 0xFF, 0xFF})
		buf := make([]byte, BlockSize)
		if v := catch(func() { s.XORKeyStream(buf, buf) }); v != nil {
			t.Fatalf("panic %v", v)
		}
	})
}

func TestIncCounterReportsWrap(t *testing.T) {
	b := []byte{0, 0xFF, 0xFF}
	if incCounter(b) || !bytes.Equal(b, []byte{1, 0, 0}) {
		t.Errorf("no wrap case: %x", b)
	}
	b = []byte{0xFF, 0xFF}
	if !incCounter(b) || !bytes.Equal(b, []byte{0, 0}) {
		t.Errorf("wrap case: %x", b)
	}
	if incCounter(nil) != true {
		t.Error("empty counter should report wrap")
	}
}

// OMAC-ACPKM-Master с одной секцией и частотой мастер-ключа, равной ровно
// одному блоку ключевого материала, вырождается в новый ключ на каждую
// секцию; с единственной секцией он должен совпадать с OMAC1 с ключом K^1 и
// материалом подиключа K^1_1.
func TestOMACMasterSingleSection(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	cfg := MasterConfig{SectionSize: 16 * 100, KeyFrequency: 48 * 16}
	mat, err := ACPKMMaster(key, 48, 1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := NewCipher(mat[:32])
	sub := mat[32:]
	for _, mlen := range []int{0, 5, 16, 17, 40, 48} {
		msg := bytes.Repeat([]byte{0xA5}, mlen)
		h, err := NewOMACACPKMMaster(key, 16, cfg)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(msg)
		got := h.Sum(nil)

		// Обычный OMAC1 с явными подиключами.
		x := make([]byte, 16)
		b := (mlen + 15) / 16
		if b == 0 {
			b = 1
		}
		for j := 0; j < b-1; j++ {
			for i := 0; i < 16; i++ {
				x[i] ^= msg[j*16+i]
			}
			blk.Encrypt(x, x)
		}
		last := msg[(b-1)*16:]
		var m, sk [16]byte
		if len(last) == 16 {
			copy(m[:], last)
			copy(sk[:], sub)
		} else {
			copy(m[:], last)
			m[len(last)] = 0x80
			copy(sk[:], cmacShift(sub, 16, 0x87))
		}
		for i := range m {
			m[i] ^= x[i] ^ sk[i]
		}
		blk.Encrypt(m[:], m[:])
		if !bytes.Equal(got, m[:]) {
			t.Errorf("len %d: got %x want %x", mlen, got, m)
		}
	}
}

func TestOMACMasterResetAndSum(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 96}
	h, err := NewOMACACPKMMaster(key, 8, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h.Size() != 8 || h.BlockSize() != 16 {
		t.Errorf("Size/BlockSize = %d/%d", h.Size(), h.BlockSize())
	}
	msg := bytes.Repeat([]byte("0123456789abcdef"), 11)
	h.Write(msg)
	first := h.Sum(nil)
	// Вызов Sum в середине сообщения не должен его нарушать.
	h.Reset()
	h.Write(msg[:50])
	_ = h.Sum(nil)
	h.Write(msg[50:])
	if got := h.Sum(nil); !bytes.Equal(got, first) {
		t.Errorf("Sum disturbed the state: %x vs %x", got, first)
	}
	// Другое сообщение даёт другой тег.
	h.Reset()
	h.Write(msg[:len(msg)-1])
	if got := h.Sum(nil); bytes.Equal(got, first) {
		t.Error("truncated message has the same tag")
	}
}

func TestGCMMasterAliasingAndAtomicity(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 64}
	for name, aead := range map[string]func() (cipher.AEAD, error){
		"master": func() (cipher.AEAD, error) { return NewGCMACPKMMaster(key, 12, 16, cfg) },
		"plain":  func() (cipher.AEAD, error) { return NewGCMACPKM(key, 32) },
	} {
		a, err := aead()
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, 12)
		pt := bytes.Repeat([]byte("secret!"), 20)
		want := a.Seal(nil, nonce, pt, []byte("hdr"))

		// Seal на месте.
		buf := make([]byte, len(pt), len(pt)+a.Overhead())
		copy(buf, pt)
		got := a.Seal(buf[:0], nonce, buf, []byte("hdr"))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: in-place Seal differs", name)
		}
		// Open на месте.
		back, err := a.Open(got[:0], nonce, got, []byte("hdr"))
		if err != nil || !bytes.Equal(back, pt) {
			t.Errorf("%s: in-place Open: %v", name, err)
		}
		// Неудачный Open не должен раскрывать открытый текст: dst остаётся
		// нетронутым.
		bad := append([]byte(nil), want...)
		bad[3] ^= 0x80
		dst := bytes.Repeat([]byte{0xEE}, len(want))
		out, err := a.Open(dst[:0], nonce, bad, []byte("hdr"))
		if err == nil || out != nil {
			t.Errorf("%s: tampered Open succeeded", name)
		}
		if !bytes.Equal(dst, bytes.Repeat([]byte{0xEE}, len(want))) {
			t.Errorf("%s: failed Open wrote into dst", name)
		}
		// Дописывание к префиксу.
		pre := []byte("prefix")
		got2 := a.Seal(pre, nonce, pt, []byte("hdr"))
		if !bytes.Equal(got2[:6], []byte("prefix")) || !bytes.Equal(got2[6:], want) {
			t.Errorf("%s: Seal does not append", name)
		}
	}
}

// Режимы Master с ключом Kuznyechik должны давать одинаковые результаты с
// табличным шифром и шифром, работающим за постоянное время.
func TestMasterConstantTimeEquivalence(t *testing.T) {
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	msg := bytes.Repeat([]byte("kuznyechik"), 17)
	msg = msg[:len(msg)/16*16]
	run := func(nb func([]byte) (cipher.Block, error)) [][]byte {
		cfg := MasterConfig{SectionSize: 48, KeyFrequency: 96, NewBlock: nb}
		var res [][]byte
		s, _ := NewCTRACPKMMaster(key, make([]byte, 8), cfg)
		o := make([]byte, len(msg))
		s.XORKeyStream(o, msg)
		res = append(res, o)
		g, _ := NewGCMACPKMMaster(key, 12, 16, cfg)
		res = append(res, g.Seal(nil, make([]byte, 12), msg, []byte("a")))
		h, _ := NewOMACACPKMMaster(key, 16, cfg)
		h.Write(msg)
		res = append(res, h.Sum(nil))
		return res
	}
	a, b := run(NewCipher), run(NewCipherConstantTime)
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Errorf("mode %d differs between table and constant-time ciphers", i)
		}
	}
}
