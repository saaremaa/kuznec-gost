package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"math/rand"
	"testing"
)

// batchTestCiphers перечисляет все шифры с пакетным путём, а также без него.
func batchTestCiphers(t testing.TB) map[string]cipher.Block {
	t.Helper()
	m := map[string]cipher.Block{}
	for name, f := range map[string]func([]byte) (cipher.Block, error){
		"kuznechik":    NewCipher,
		"kuznechik-ct": NewCipherConstantTime,
		"magma":        NewMagma,
		"magma-ct":     NewMagmaConstantTime,
	} {
		b, err := f(magmaKey)
		if err != nil {
			t.Fatal(err)
		}
		m[name] = b
	}
	return m
}

func TestBatchBlocksMatchSingleBlocks(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	for name, b := range batchTestCiphers(t) {
		n := b.BlockSize()
		for nb := 0; nb <= 9; nb++ {
			src := make([]byte, nb*n)
			rng.Read(src)

			wantE := make([]byte, len(src))
			wantD := make([]byte, len(src))
			for i := 0; i < nb; i++ {
				b.Encrypt(wantE[i*n:], src[i*n:(i+1)*n])
				b.Decrypt(wantD[i*n:], src[i*n:(i+1)*n])
			}

			got := make([]byte, len(src))
			encryptBlocks(b, got, src)
			if !bytes.Equal(got, wantE) {
				t.Errorf("%s: encryptBlocks(%d blocks) differs", name, nb)
			}
			decryptBlocks(b, got, src)
			if !bytes.Equal(got, wantD) {
				t.Errorf("%s: decryptBlocks(%d blocks) differs", name, nb)
			}

			// На месте.
			inpl := append([]byte(nil), src...)
			encryptBlocks(b, inpl, inpl)
			if !bytes.Equal(inpl, wantE) {
				t.Errorf("%s: in-place encryptBlocks(%d blocks) differs", name, nb)
			}
			inpl = append([]byte(nil), src...)
			decryptBlocks(b, inpl, inpl)
			if !bytes.Equal(inpl, wantD) {
				t.Errorf("%s: in-place decryptBlocks(%d blocks) differs", name, nb)
			}
		}
	}
}

func TestAddCounter(t *testing.T) {
	for _, tc := range []struct {
		in      string
		k       uint64
		want    string
		wrapped bool
	}{
		{"00000000", 0, "00000000", false},
		{"00000000", 1, "00000001", false},
		{"000000ff", 1, "00000100", false},
		{"00ffffff", 1, "01000000", false},
		{"ffffffff", 1, "00000000", true},
		{"fffffffe", 1, "ffffffff", false},
		{"fffffffe", 2, "00000000", true},
		{"00000000", 1 << 32, "00000000", true},
		{"0000000000000000", 1<<63 + 5, "8000000000000005", false},
		{"ffffffffffffffff", 1<<64 - 1, "fffffffffffffffe", true},
	} {
		b := mustHex(tc.in)
		wrapped := addCounter(b, tc.k)
		if got := bytesHex(b); got != tc.want || wrapped != tc.wrapped {
			t.Errorf("addCounter(%s, %d) = %s, wrapped=%v; want %s, %v",
				tc.in, tc.k, got, wrapped, tc.want, tc.wrapped)
		}
	}
}

func TestAddCounterMatchesIncCounter(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for i := 0; i < 2000; i++ {
		n := 1 + rng.Intn(12)
		a := make([]byte, n)
		rng.Read(a)
		if rng.Intn(3) == 0 { // спровоцировать переносы
			for j := n / 2; j < n; j++ {
				a[j] = 0xff
			}
		}
		k := uint64(rng.Intn(5000))
		want := append([]byte(nil), a...)
		wrapped := false
		for j := uint64(0); j < k; j++ {
			if incCounter(want) {
				wrapped = true
			}
		}
		got := append([]byte(nil), a...)
		if w := addCounter(got, k); !bytes.Equal(got, want) || w != wrapped {
			t.Fatalf("addCounter(%x, %d) = %x wrapped=%v; incCounter gives %x wrapped=%v",
				a, k, got, w, want, wrapped)
		}
	}
}

func TestRunParallelRepanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("recovered %v, want boom", r)
		}
	}()
	runParallel(4, func(p int) {
		if p == 2 {
			panic("boom")
		}
	})
	t.Error("runParallel did not panic")
}

func TestWorkersFor(t *testing.T) {
	for _, tc := range []struct{ req, n, want int }{
		{0, 10000, 1},
		{1, 10000, 1},
		{4, 50, 1},
		{4, 250, 2},
		{4, 10000, 4},
		{8, 400, 4},
	} {
		if got := workersFor(tc.req, tc.n, grain{start: 200, chunk: 100}); got != tc.want {
			t.Errorf("workersFor(%d, %d) = %d, want %d", tc.req, tc.n, got, tc.want)
		}
	}
	if got := workersFor(-1, 1<<30, grain{start: 200, chunk: 100}); got < 1 {
		t.Errorf("workersFor(0, ...) = %d", got)
	}
}

func bytesHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// Вспомогательные функции счётчика за постоянное время должны вычислять те
// же суммы, что и быстрые; различается только время их работы.
func TestCounterCTMatchesFast(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 5000; i++ {
		n := 1 + rng.Intn(16)
		a := make([]byte, n)
		rng.Read(a)
		if i%3 == 0 { // длинные цепочки переносов
			for j := n / 2; j < n; j++ {
				a[j] = 0xff
			}
		}
		k := uint64(rng.Intn(1 << 20))
		if i%7 == 0 {
			k = rng.Uint64()
		}

		fast := append([]byte(nil), a...)
		addCounter(fast, k)
		ct := append([]byte(nil), a...)
		addCounterCT(ct, k)
		if !bytes.Equal(fast, ct) {
			t.Fatalf("addCounterCT(%x, %d) = %x, addCounter gives %x", a, k, ct, fast)
		}

		fast = append([]byte(nil), a...)
		incCounter(fast)
		ct = append([]byte(nil), a...)
		incCounterCT(ct)
		if !bytes.Equal(fast, ct) {
			t.Fatalf("incCounterCT(%x) = %x, incCounter gives %x", a, ct, fast)
		}
	}
}

// Порог зависит от скорости шифра.
func TestGrainFor(t *testing.T) {
	key := make([]byte, KeySize)
	for name, c := range map[string]struct {
		mk   func([]byte) (cipher.Block, error)
		want grain
	}{
		"kuznechik":    {NewCipher, grainTable},
		"magma":        {NewMagma, grainTable},
		"kuznechik-ct": {NewCipherConstantTime, grainSliced},
		"magma-ct":     {NewMagmaConstantTime, grainSlicedMagma},
		"aes":          {aes.NewCipher, grainOther},
	} {
		b, err := c.mk(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := grainFor(b); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Короче start горутины не запускаются, даже если куски набираются.
func TestWorkersForStart(t *testing.T) {
	for _, c := range []struct {
		g       grain
		n, want int
	}{
		{grainTable, 16 << 10, 1},
		{grainTable, 32<<10 - 1, 1},
		{grainTable, 32 << 10, 4},
		{grainSlow, 8 << 10, 1},
		{grainSlow, 16 << 10, 8},
		{grainSliced, 8<<10 - 1, 1},
		{grainSliced, 8 << 10, 4},
		{grainSlicedMagma, 16 << 10, 1},
		{grainSlicedMagma, 32 << 10, 8},
		{grainOther, 31 << 10, 1},
		{grainOther, 32 << 10, 2},
	} {
		if got := workersFor(8, c.n, c.g); got != c.want {
			t.Errorf("%v, %d bytes: %d, want %d", c.g, c.n, got, c.want)
		}
	}
}

// MGM берёт меньший из порогов: свой или порог медленного шифра.
func TestGrainForMGM(t *testing.T) {
	for name, c := range map[string]struct {
		mk   func([]byte) (cipher.Block, error)
		want grain
	}{
		"kuznechik":    {NewCipher, grainSlow},
		"kuznechik-ct": {NewCipherConstantTime, grainSliced},
		"magma-ct":     {NewMagmaConstantTime, grainSlow},
		"aes":          {aes.NewCipher, grainSlow},
	} {
		b, err := c.mk(make([]byte, KeySize))
		if err != nil {
			t.Fatal(err)
		}
		if got := grainForMGM(b); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Гаммирование и имитовставка MGM включают горутины с одного размера.
func TestMGMHalvesShareThreshold(t *testing.T) {
	for _, mk := range []func([]byte) (cipher.Block, error){
		NewCipher, NewMagma, NewCipherConstantTime, NewMagmaConstantTime,
	} {
		b, err := mk(make([]byte, KeySize))
		if err != nil {
			t.Fatal(err)
		}
		if s, m := grainForMGMStream(b), grainForMGM(b); s != m {
			t.Errorf("%T: keystream %v, tag %v", b, s, m)
		}
	}
	b, err := aes.NewCipher(make([]byte, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if got := grainForMGMStream(b); got != grainOther {
		t.Errorf("aes: %v", got)
	}
}
