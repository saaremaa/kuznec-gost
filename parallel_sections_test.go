package kuznec

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"math/rand"
	"testing"
)

// setChunks задаёт один размер куска всем классам и возвращает функцию отката.
func setChunks(size int) func() {
	table, slow, sliced, other := grainTable, grainSlow, grainSliced, grainOther
	slicedMagma := grainSlicedMagma
	section := minParallelSection
	minParallelSection = 0 // короткие секции тоже должны идти параллельным путём
	g := grain{start: 2 * size, chunk: size}
	grainTable, grainSlow, grainSliced, grainOther = g, g, g, g
	grainSlicedMagma = g
	return func() {
		grainTable, grainSlow, grainSliced, grainOther = table, slow, sliced, other
		grainSlicedMagma = slicedMagma
		minParallelSection = section
	}
}

func smallChunks(t testing.TB, size int) {
	t.Cleanup(setChunks(size))
}

// feed прогоняет src через поток кусками случайной длины, на месте.
func feed(s cipher.Stream, src []byte, r *rand.Rand) []byte {
	out := append([]byte(nil), src...)
	for off := 0; off < len(out); {
		end := min(off+r.Intn(1500), len(out))
		s.XORKeyStream(out[off:end], out[off:end])
		off = end
	}
	return out
}

func TestParallelSectionStreamsMatchSequential(t *testing.T) {
	smallChunks(t, 64)
	r := rand.New(rand.NewSource(1))
	key, src := make([]byte, 32), make([]byte, 5003)
	r.Read(key)
	r.Read(src)
	for _, c := range []struct {
		new func([]byte) (cipher.Block, error)
		n   int
	}{{NewCipher, 16}, {NewMagma, 8}} {
		n := c.n
		iv := make([]byte, n)
		r.Read(iv)
		for _, section := range []int{n, 3 * n, 64 * n} {
			cfg := MasterConfig{SectionSize: section, KeyFrequency: 96, NewBlock: c.new}
			block, err := c.new(key)
			if err != nil {
				t.Fatal(err)
			}
			long := append(append([]byte(nil), iv...), key[:2*n-n]...) // m = 2n
			type pair struct{ seq, par func() (cipher.Stream, error) }
			pairs := map[string]pair{
				"ctr-acpkm": {
					func() (cipher.Stream, error) { return NewCTRACPKMWith(c.new, key, iv[:n/2], section) },
					func() (cipher.Stream, error) {
						return NewCTRACPKMParallelWith(c.new, key, iv[:n/2], section, 4)
					},
				},
				"ctr-master": {
					func() (cipher.Stream, error) { return NewCTRACPKMMaster(key, iv[:n/2], cfg) },
					func() (cipher.Stream, error) { return NewCTRACPKMMasterParallel(key, iv[:n/2], cfg, 4) },
				},
				"cfb-master": {
					func() (cipher.Stream, error) { return NewCFBACPKMMasterDecrypter(key, iv, cfg) },
					func() (cipher.Stream, error) { return NewCFBACPKMMasterDecrypterParallel(key, iv, cfg, 4) },
				},
				"cfb": {
					func() (cipher.Stream, error) { return NewCFBDecrypter(block, long) },
					func() (cipher.Stream, error) { return NewCFBDecrypterParallel(block, long, 4) },
				},
			}
			for name, p := range pairs {
				a, err := p.seq()
				if err != nil {
					t.Fatal(name, err)
				}
				b, err := p.par()
				if err != nil {
					t.Fatal(name, err)
				}
				want := make([]byte, len(src))
				a.XORKeyStream(want, src)
				if got := feed(b, src, r); !bytes.Equal(got, want) {
					t.Errorf("%s n=%d section=%d: mismatch", name, n, section)
				}
			}

			// CBC-ACPKM-Master, на месте и двумя вызовами.
			data := src[:len(src)/n*n]
			a, err := NewCBCACPKMMasterDecrypter(key, iv, cfg)
			if err != nil {
				t.Fatal(err)
			}
			b, err := NewCBCACPKMMasterDecrypterParallel(key, iv, cfg, 4)
			if err != nil {
				t.Fatal(err)
			}
			want := make([]byte, len(data))
			a.CryptBlocks(want, data)
			got := append([]byte(nil), data...)
			b.CryptBlocks(got[:101*n], got[:101*n])
			b.CryptBlocks(got[101*n:], got[101*n:])
			if !bytes.Equal(got, want) {
				t.Errorf("cbc-master n=%d section=%d: mismatch", n, section)
			}
		}
	}
}

func TestParallelGCMACPKMMatchesSequential(t *testing.T) {
	smallChunks(t, 64)
	r := rand.New(rand.NewSource(2))
	key, data := make([]byte, 32), make([]byte, 4096)
	r.Read(key)
	r.Read(data)
	cfg := MasterConfig{SectionSize: 48, KeyFrequency: 64}
	mk := map[string][2]func() (cipher.AEAD, error){
		"plain": {
			func() (cipher.AEAD, error) { return NewGCMACPKM(key, 48) },
			func() (cipher.AEAD, error) { return NewGCMACPKMParallel(key, 48, 4) },
		},
		"master": {
			func() (cipher.AEAD, error) { return NewGCMACPKMMaster(key, 12, 16, cfg) },
			func() (cipher.AEAD, error) { return NewGCMACPKMMasterParallel(key, 12, 16, cfg, 4) },
		},
	}
	nonce := make([]byte, 12)
	for name, m := range mk {
		a, err := m[0]()
		if err != nil {
			t.Fatal(err)
		}
		b, err := m[1]()
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 1, 127, 128, 129, 1000, 4000} {
			for _, ad := range []int{0, 5, 333} {
				want := a.Seal(nil, nonce, data[:size], data[:ad])
				got := b.Seal(append([]byte(nil), data[:size]...)[:0], nonce, data[:size], data[:ad])
				if !bytes.Equal(got, want) {
					t.Fatalf("%s size=%d ad=%d: seal mismatch", name, size, ad)
				}
				plain, err := b.Open(got[:0], nonce, got, data[:ad])
				if err != nil || !bytes.Equal(plain, data[:size]) {
					t.Fatalf("%s size=%d ad=%d: open %v", name, size, ad, err)
				}
			}
		}
	}
}

// На пределе счётчика параллельный путь паникует так же и на том же месте.
func TestParallelCTRACPKMLimit(t *testing.T) {
	smallChunks(t, 32)
	run := func(workers int) (out []byte, pv any) {
		key, icn := make([]byte, 32), make([]byte, 12)
		s, err := NewCTRACPKMParallel(key, icn, 64, workers)
		if err != nil {
			t.Fatal(err)
		}
		st := s.(*ctrACPKM)
		if workers == 0 {
			st.workers = 0
		}
		copy(st.ctr[12:], []byte{0x7f, 0xff, 0xff, 0xf0}) // осталось 16 блоков
		out = make([]byte, 40*BlockSize)
		defer func() { pv = recover() }()
		s.XORKeyStream(out, out)
		return out, nil
	}
	want, wp := run(0)
	got, gp := run(4)
	if wp != ErrMessageTooLong || gp != wp || !bytes.Equal(got, want) {
		t.Fatalf("sequential %v, parallel %v", wp, gp)
	}
}

// Отказ смены ключа посреди сообщения: тот же префикс и та же паника.
func TestParallelSectionError(t *testing.T) {
	smallChunks(t, 64)
	boom := errors.New("boom")
	run := func(workers int) (out []byte, pv any) {
		calls := 0
		newBlock := func(k []byte) (cipher.Block, error) {
			if calls++; calls > 9 {
				return nil, boom
			}
			return NewCipher(k)
		}
		s, err := NewCTRACPKMParallelWith(newBlock, make([]byte, 32), make([]byte, 8), 64, workers)
		if err != nil {
			t.Fatal(err)
		}
		if workers == 0 {
			s.(*ctrACPKM).workers = 0
		}
		out = make([]byte, 2000)
		defer func() { pv = recover() }()
		s.XORKeyStream(out, out)
		return out, nil
	}
	want, wp := run(0)
	got, gp := run(4)
	if wp != boom || gp != boom || !bytes.Equal(got, want) {
		t.Fatalf("sequential %v, parallel %v", wp, gp)
	}
}

// При коротких секциях данные не делятся между горутинами.
func TestShortSectionsStaySequential(t *testing.T) {
	for _, c := range []struct{ section, want int }{{64, 1}, {512, 1}, {1008, 1}, {1024, 4}, {4096, 4}} {
		cur := sectionCursor{sectionBlocks: c.section / BlockSize}
		if got := cur.partsFor(4, 1<<20, BlockSize, grainTable); got != min(c.want, workersFor(4, 1<<20, grainTable)) {
			t.Errorf("section %d: %d parts", c.section, got)
		}
	}
}
