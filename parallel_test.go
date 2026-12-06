package kuznec

import (
	"bytes"
	"crypto/cipher"
	"fmt"
	"math/rand"
	"sync/atomic"
	"testing"
)

// plainBlock скрывает все методы обёрнутого шифра, кроме cipher.Block,
// поэтому используется общий поблочный резервный путь вместо пакетного.
type plainBlock struct{ cipher.Block }

// forceParallel заставляет даже малые входные данные идти по параллельным путям.
func forceParallel(t *testing.T) {
	t.Helper()
	old := parallelMinChunk
	parallelMinChunk = 64
	t.Cleanup(func() { parallelMinChunk = old })
}

var testWorkers = []int{-1, 0, 1, 2, 3, 5, 16}

// --- эталонные реализации, использующие только одно-блочные Encrypt/Decrypt ---------

func refParECB(b cipher.Block, src []byte, decrypt bool) []byte {
	n := b.BlockSize()
	out := make([]byte, len(src))
	for i := 0; i+n <= len(src); i += n {
		if decrypt {
			b.Decrypt(out[i:i+n], src[i:i+n])
		} else {
			b.Encrypt(out[i:i+n], src[i:i+n])
		}
	}
	return out
}

func refParCTR(b cipher.Block, icn, src []byte) []byte {
	n := b.BlockSize()
	ctr := make([]byte, n)
	copy(ctr, icn)
	out := make([]byte, len(src))
	ks := make([]byte, n)
	for i := 0; i < len(src); i += n {
		b.Encrypt(ks, ctr)
		incCounter(ctr[len(icn):])
		for j := 0; j < n && i+j < len(src); j++ {
			out[i+j] = src[i+j] ^ ks[j]
		}
	}
	return out
}

func refParCBCDecrypt(b cipher.Block, iv, src []byte) []byte {
	n := b.BlockSize()
	reg := append([]byte(nil), iv...)
	out := make([]byte, len(src))
	for i := 0; i < len(src); i += n {
		b.Decrypt(out[i:i+n], src[i:i+n])
		for j := 0; j < n; j++ {
			out[i+j] ^= reg[j]
		}
		copy(reg, reg[n:])
		copy(reg[len(reg)-n:], src[i:i+n])
	}
	return out
}

func parRand(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

var testBlockCounts = []int{0, 1, 2, 3, 4, 5, 7, 31, 32, 33, 64, 100, 257, 1031}

func TestECBParallelMatchesReference(t *testing.T) {
	forceParallel(t)
	rng := rand.New(rand.NewSource(1))
	for name, b := range batchTestCiphers(t) {
		n := b.BlockSize()
		for _, nb := range testBlockCounts {
			src := parRand(rng, nb*n)
			for _, dec := range []bool{false, true} {
				want := refParECB(b, src, dec)
				for _, w := range testWorkers {
					var m cipher.BlockMode
					var err error
					if dec {
						m, err = NewECBDecrypterParallel(b, w)
					} else {
						m, err = NewECBEncrypterParallel(b, w)
					}
					if err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(src))
					m.CryptBlocks(got, src)
					if !bytes.Equal(got, want) {
						t.Fatalf("%s dec=%v blocks=%d workers=%d: output differs", name, dec, nb, w)
					}
					inpl := append([]byte(nil), src...)
					m.CryptBlocks(inpl, inpl)
					if !bytes.Equal(inpl, want) {
						t.Fatalf("%s dec=%v blocks=%d workers=%d: in-place output differs", name, dec, nb, w)
					}
				}
			}
		}
	}
}

func TestCTRParallelMatchesReference(t *testing.T) {
	forceParallel(t)
	rng := rand.New(rand.NewSource(2))
	for name, b := range batchTestCiphers(t) {
		n := b.BlockSize()
		icn := parRand(rng, n/2)
		for _, size := range []int{0, 1, n - 1, n, n + 1, 2 * n, 5*n + 3, 40 * n, 100*n + 7, 1031*n + 5} {
			src := parRand(rng, size)
			want := refParCTR(b, icn, src)
			for _, w := range testWorkers {
				// За один вызов.
				s, err := NewCTRParallel(b, icn, w)
				if err != nil {
					t.Fatal(err)
				}
				got := make([]byte, size)
				s.XORKeyStream(got, src)
				if !bytes.Equal(got, want) {
					t.Fatalf("%s size=%d workers=%d: one-shot output differs", name, size, w)
				}

				// Частями нечётного размера: состояние неполного блока должно
				// переноситься между вызовами и через массовый путь.
				s, _ = NewCTRParallel(b, icn, w)
				got = append([]byte(nil), src...)
				for off := 0; off < size; {
					piece := 1 + rng.Intn(3*n+50)
					if off+piece > size {
						piece = size - off
					}
					s.XORKeyStream(got[off:off+piece], got[off:off+piece])
					off += piece
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("%s size=%d workers=%d: piecewise in-place output differs", name, size, w)
				}
			}
		}
	}
}

func TestCBCDecryptParallelMatchesReference(t *testing.T) {
	forceParallel(t)
	rng := rand.New(rand.NewSource(3))
	for name, b := range batchTestCiphers(t) {
		n := b.BlockSize()
		for _, k := range []int{1, 2, 3, 7} {
			iv := parRand(rng, k*n)
			for _, nb := range testBlockCounts {
				src := parRand(rng, nb*n)
				want := refParCBCDecrypt(b, iv, src)
				for _, w := range testWorkers {
					m, err := NewCBCDecrypterParallel(b, iv, w)
					if err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(src))
					m.CryptBlocks(got, src)
					if !bytes.Equal(got, want) {
						t.Fatalf("%s k=%d blocks=%d workers=%d: output differs", name, k, nb, w)
					}

					// На месте, за два вызова: регистр должен переноситься.
					m, _ = NewCBCDecrypterParallel(b, iv, w)
					inpl := append([]byte(nil), src...)
					cut := (nb / 3) * n
					m.CryptBlocks(inpl[:cut], inpl[:cut])
					m.CryptBlocks(inpl[cut:], inpl[cut:])
					if !bytes.Equal(inpl, want) {
						t.Fatalf("%s k=%d blocks=%d workers=%d: in-place two-call output differs", name, k, nb, w)
					}
				}
			}
		}
	}
}

func TestMGMParallelMatchesSequential(t *testing.T) {
	forceParallel(t)
	rng := rand.New(rand.NewSource(4))
	for name, b := range batchTestCiphers(t) {
		n := b.BlockSize()
		// Эталонный AEAD использует поблочный резервный путь.
		ref, err := NewMGM(plainBlock{b}, n)
		if err != nil {
			t.Fatal(err)
		}
		nonce := parRand(rng, n)
		nonce[0] &= 0x7f
		for _, sizes := range [][2]int{
			{0, 0}, {0, 1}, {1, 0}, {n, n}, {n + 3, 5*n + 1},
			{40*n + 2, 0}, {0, 40*n + 2}, {37 * n, 301*n + 9}, {500 * n, 700 * n},
		} {
			ad, pt := parRand(rng, sizes[0]), parRand(rng, sizes[1])
			if sizes[0]+sizes[1] == 0 {
				continue // MGM требует непустой ввод
			}
			want := ref.Seal(nil, nonce, pt, ad)
			for _, w := range testWorkers {
				a, err := NewMGMParallel(b, n, w)
				if err != nil {
					t.Fatal(err)
				}
				got := a.Seal(nil, nonce, pt, ad)
				if !bytes.Equal(got, want) {
					t.Fatalf("%s sizes=%v workers=%d: Seal differs", name, sizes, w)
				}
				back, err := a.Open(nil, nonce, got, ad)
				if err != nil || !bytes.Equal(back, pt) {
					t.Fatalf("%s sizes=%v workers=%d: Open failed: %v", name, sizes, w, err)
				}
				got[len(got)/2] ^= 1
				if _, err := a.Open(nil, nonce, got, ad); err == nil {
					t.Fatalf("%s sizes=%v workers=%d: tampered message accepted", name, sizes, w)
				}
			}
		}
	}
}

// TestCTRParallelCounterExhaustion проверяет, что быстрые пути переходят к
// поблочному коду, когда счётчик вот-вот переполнится, так что выходные
// данные до panic и сама panic совпадают с последовательным кодом.
func TestCTRParallelCounterExhaustion(t *testing.T) {
	forceParallel(t)
	b, _ := NewCipher(magmaKey) // блок 16 байт
	icn := make([]byte, 12)     // 32 бита счётчика

	for _, w := range []int{1, 4} {
		for _, extra := range []int{0, 1} { // 0: ровно до конца, 1: на один блок больше
			const remaining = 40
			mk := func(blk cipher.Block, workers int) *ctrStream {
				s, err := NewCTRParallel(blk, icn, workers)
				if err != nil {
					t.Fatal(err)
				}
				cs := s.(*ctrStream)
				cs.ctr[12], cs.ctr[13], cs.ctr[14], cs.ctr[15] = 0xff, 0xff, 0xff, byte(0x100-remaining)
				return cs
			}
			src := make([]byte, (remaining+extra)*16)
			run := func(s *ctrStream) (out []byte, pv any) {
				out = make([]byte, len(src))
				defer func() { pv = recover() }()
				s.XORKeyStream(out, src)
				return
			}
			wantOut, wantPanic := run(mk(plainBlock{b}, 1))
			gotOut, gotPanic := run(mk(b, w))
			if fmt.Sprint(gotPanic) != fmt.Sprint(wantPanic) {
				t.Errorf("workers=%d extra=%d: panic %v, want %v", w, extra, gotPanic, wantPanic)
			}
			if (extra == 1) != (gotPanic != nil) {
				t.Errorf("workers=%d extra=%d: unexpected panic state %v", w, extra, gotPanic)
			}
			if !bytes.Equal(gotOut, wantOut) {
				t.Errorf("workers=%d extra=%d: output before the panic differs", w, extra)
			}
		}
	}
}

// panicBlock - шифр, который паникует после нескольких вызовов.
type panicBlock struct {
	cipher.Block
	left atomic.Int64
}

func (p *panicBlock) Encrypt(dst, src []byte) {
	if p.left.Add(-1) < 0 {
		panic("panicBlock: boom")
	}
	p.Block.Encrypt(dst, src)
}

func TestParallelPanicReachesCaller(t *testing.T) {
	forceParallel(t)
	b, _ := NewCipher(magmaKey)
	pb := &panicBlock{Block: b}
	pb.left.Store(500)
	m, err := NewECBEncrypterParallel(pb, 4)
	if err != nil {
		t.Fatal(err)
	}
	src := make([]byte, 16*2000)
	defer func() {
		if r := recover(); r != "panicBlock: boom" {
			t.Errorf("recovered %v, want the worker's panic", r)
		}
	}()
	m.CryptBlocks(make([]byte, len(src)), src)
	t.Error("no panic")
}

func TestParallelConstructorErrors(t *testing.T) {
	b, _ := NewCipher(magmaKey)
	if _, err := NewCTRParallel(nil, make([]byte, 8), 2); err == nil {
		t.Error("NewCTRParallel accepted a nil block")
	}
	if _, err := NewCTRParallel(b, make([]byte, 3), 2); err == nil {
		t.Error("NewCTRParallel accepted a bad ICN")
	}
	if _, err := NewECBEncrypterParallel(nil, 2); err == nil {
		t.Error("NewECBEncrypterParallel accepted a nil block")
	}
	if _, err := NewECBDecrypterParallel(nil, 2); err == nil {
		t.Error("NewECBDecrypterParallel accepted a nil block")
	}
	if _, err := NewCBCDecrypterParallel(b, make([]byte, 5), 2); err == nil {
		t.Error("NewCBCDecrypterParallel accepted a bad IV")
	}
	if _, err := NewMGMParallel(b, 3, 2); err == nil {
		t.Error("NewMGMParallel accepted a bad tag size")
	}
}
