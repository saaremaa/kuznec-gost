package kuznec

import (
	"crypto/cipher"
	"fmt"
	"testing"
)

// Набор бенчмарков. Имена иерархические, поэтому часть набора легко запустить:
//
//	go test -run '^$' -bench 'Block/' -benchmem          отдельные блоки
//	go test -run '^$' -bench 'Batch/'                    эффект чередования двух блоков
//	go test -run '^$' -bench 'Mode/kuznechik/CTR'        один режим на разных размерах сообщений
//	go test -run '^$' -bench 'Parallel/' -cpu 1,2,4,8    масштабирование по числу CPU
//	go test -run '^$' -bench 'Threshold/'                с какого размера окупается параллелизм
//
// Для сравнения двух ревизий:
//
//	go test -run '^$' -bench . -count 10 > old.txt   (затем измените код)
//	go test -run '^$' -bench . -count 10 > new.txt
//	benchstat old.txt new.txt
//
// Для каждого бенчмарка выводится пропускная способность (МБ/с). Безтабличные
// шифры примерно в сто раз медленнее, поэтому им даётся пропорционально меньше
// данных.

type benchCipherDef struct {
	name string
	new  func([]byte) (cipher.Block, error)
	div  int // делитель размера данных, чтобы прогоны медленных шифров были короче
}

var benchCiphers = []benchCipherDef{
	{"kuznechik", NewCipher, 1},
	{"magma", NewMagma, 1},
	{"kuznechik-ct", NewCipherConstantTime, 64},
	{"magma-ct", NewMagmaConstantTime, 64},
}

func mustBenchCipher(b *testing.B, d benchCipherDef) cipher.Block {
	b.Helper()
	c, err := d.new(magmaKey)
	if err != nil {
		b.Fatal(err)
	}
	return c
}

// sizeLabel форматирует количество байт как 64B, 1KiB, 1MiB.
func sizeLabel(n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%dMiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%dKiB", n>>10)
	}
	return fmt.Sprintf("%dB", n)
}

// scaled возвращает size/div, но не меньше 4 блоков.
func scaled(size, div, blockSize int) int {
	n := size / div
	if n < 4*blockSize {
		n = 4 * blockSize
	}
	return n - n%blockSize
}

// BenchmarkBlock: один блок на вызов, стоимость самого шифра.
func BenchmarkBlock(b *testing.B) {
	for _, d := range benchCiphers {
		c := mustBenchCipher(b, d)
		n := c.BlockSize()
		src, dst := make([]byte, n), make([]byte, n)
		b.Run(d.name+"/Encrypt", func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.Encrypt(dst, src)
			}
		})
		b.Run(d.name+"/Decrypt", func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.Decrypt(dst, src)
			}
		})
	}
}

// BenchmarkKeySetup: стоимость NewCipher, NewMagma и подобных.
func BenchmarkKeySetup(b *testing.B) {
	for _, d := range benchCiphers {
		b.Run(d.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := d.new(magmaKey); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkBatch сравнивает один вызов Encrypt на блок с пакетным путём
// на 64 независимых блоках. Строки "single" - стоимость до пакетной обработки.
func BenchmarkBatch(b *testing.B) {
	for _, d := range benchCiphers {
		c := mustBenchCipher(b, d)
		n := c.BlockSize()
		const blocks = 64
		src, dst := make([]byte, blocks*n), make([]byte, blocks*n)
		for _, dir := range []string{"Encrypt", "Decrypt"} {
			enc := dir == "Encrypt"
			b.Run(d.name+"/"+dir+"/single", func(b *testing.B) {
				b.SetBytes(int64(len(src)))
				for i := 0; i < b.N; i++ {
					for o := 0; o < len(src); o += n {
						if enc {
							c.Encrypt(dst[o:o+n], src[o:o+n])
						} else {
							c.Decrypt(dst[o:o+n], src[o:o+n])
						}
					}
				}
			})
			b.Run(d.name+"/"+dir+"/batched", func(b *testing.B) {
				b.SetBytes(int64(len(src)))
				for i := 0; i < b.N; i++ {
					if enc {
						encryptBlocks(c, dst, src)
					} else {
						decryptBlocks(c, dst, src)
					}
				}
			})
		}
	}
}

// modeCase описывает один режим: run выполняет одну операцию над size байтами.
type modeCase struct {
	name string
	// setup возвращает функцию для замера времени; она вызывается один раз на размер.
	setup func(b *testing.B, c cipher.Block, size int) func()
}

func benchICN(n int) []byte { return make([]byte, n/2) }

func benchNonce(n int) []byte {
	nn := make([]byte, n)
	nn[0] &= 0x7f
	return nn
}

var modeCases = []modeCase{
	{"ECB-enc", func(b *testing.B, c cipher.Block, size int) func() {
		m, _ := NewECBEncrypter(c)
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"ECB-dec", func(b *testing.B, c cipher.Block, size int) func() {
		m, _ := NewECBDecrypter(c)
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"CBC-enc", func(b *testing.B, c cipher.Block, size int) func() {
		m, _ := NewCBCEncrypter(c, make([]byte, c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"CBC-dec", func(b *testing.B, c cipher.Block, size int) func() {
		m, _ := NewCBCDecrypter(c, make([]byte, c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"CFB-enc", func(b *testing.B, c cipher.Block, size int) func() {
		s, _ := NewCFBEncrypter(c, make([]byte, c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		return func() { s.XORKeyStream(dst, src) }
	}},
	{"CFB-dec", func(b *testing.B, c cipher.Block, size int) func() {
		s, _ := NewCFBDecrypter(c, make([]byte, c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		return func() { s.XORKeyStream(dst, src) }
	}},
	{"OFB", func(b *testing.B, c cipher.Block, size int) func() {
		s, _ := NewOFB(c, make([]byte, c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		return func() { s.XORKeyStream(dst, src) }
	}},
	{"CTR", func(b *testing.B, c cipher.Block, size int) func() {
		s, _ := NewCTR(c, benchICN(c.BlockSize()))
		src, dst := make([]byte, size), make([]byte, size)
		// Один поток на весь прогон: 2^32 блоков намного больше, чем
		// обработает бенчмарк обычной длительности.
		return func() { s.XORKeyStream(dst, src) }
	}},
	{"MAC", func(b *testing.B, c cipher.Block, size int) func() {
		h, _ := NewMAC(c, c.BlockSize())
		src := make([]byte, size)
		sum := make([]byte, 0, c.BlockSize())
		return func() {
			h.Reset()
			h.Write(src)
			sum = h.Sum(sum[:0])
		}
	}},
	{"MGM-seal", func(b *testing.B, c cipher.Block, size int) func() {
		a, _ := NewMGM(c, c.BlockSize())
		nn := benchNonce(c.BlockSize())
		src := make([]byte, size)
		out := make([]byte, 0, size+c.BlockSize())
		return func() { out = a.Seal(out[:0], nn, src, nil) }
	}},
	{"MGM-open", func(b *testing.B, c cipher.Block, size int) func() {
		a, _ := NewMGM(c, c.BlockSize())
		nn := benchNonce(c.BlockSize())
		sealed := a.Seal(nil, nn, make([]byte, size), nil)
		out := make([]byte, 0, size)
		return func() {
			var err error
			if out, err = a.Open(out[:0], nn, sealed, nil); err != nil {
				b.Fatal(err)
			}
		}
	}},
}

var modeSizes = []int{64, 1 << 10, 64 << 10, 1 << 20}

// BenchmarkMode: каждый режим на маленьких, средних и больших сообщениях, с
// последовательными (по умолчанию) конструкторами. Выделения памяти
// учитываются: сами режимы не должны выделять память на блок.
func BenchmarkMode(b *testing.B) {
	for _, d := range benchCiphers {
		c := mustBenchCipher(b, d)
		for _, mc := range modeCases {
			seen := map[int]bool{}
			for _, size := range modeSizes {
				size := scaled(size, d.div, c.BlockSize())
				if seen[size] { // маленькие размеры схлопываются для медленных шифров
					continue
				}
				seen[size] = true
				b.Run(fmt.Sprintf("%s/%s/%s", d.name, mc.name, sizeLabel(size)), func(b *testing.B) {
					op := mc.setup(b, c, size)
					b.SetBytes(int64(size))
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						op()
					}
				})
			}
		}
	}
}

// parallelCase - режим, у которого есть параллельный конструктор.
type parallelCase struct {
	name  string
	setup func(b *testing.B, c cipher.Block, size, workers int) func()
}

var parallelCases = []parallelCase{
	{"ECB-enc", func(b *testing.B, c cipher.Block, size, w int) func() {
		m, _ := NewECBEncrypterParallel(c, w)
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"CBC-dec", func(b *testing.B, c cipher.Block, size, w int) func() {
		m, _ := NewCBCDecrypterParallel(c, make([]byte, c.BlockSize()), w)
		src, dst := make([]byte, size), make([]byte, size)
		return func() { m.CryptBlocks(dst, src) }
	}},
	{"CTR", func(b *testing.B, c cipher.Block, size, w int) func() {
		src, dst := make([]byte, size), make([]byte, size)
		icn := benchICN(c.BlockSize())
		return func() {
			s, _ := NewCTRParallel(c, icn, w)
			s.XORKeyStream(dst, src)
		}
	}},
	{"MGM-seal", func(b *testing.B, c cipher.Block, size, w int) func() {
		a, _ := NewMGMParallel(c, c.BlockSize(), w)
		nn := benchNonce(c.BlockSize())
		src := make([]byte, size)
		out := make([]byte, 0, size+c.BlockSize())
		return func() { out = a.Seal(out[:0], nn, src, nil) }
	}},
	{"MGM-open", func(b *testing.B, c cipher.Block, size, w int) func() {
		a, _ := NewMGMParallel(c, c.BlockSize(), w)
		nn := benchNonce(c.BlockSize())
		sealed := a.Seal(nil, nn, make([]byte, size), nil)
		out := make([]byte, 0, size)
		return func() {
			var err error
			if out, err = a.Open(out[:0], nn, sealed, nil); err != nil {
				b.Fatal(err)
			}
		}
	}},
}

// BenchmarkParallel: параллельные конструкторы на 16 МиБ с заданным числом
// горутин. Запускайте с -cpu 1,2,4,8, чтобы увидеть, как скорость масштабируется
// по числу CPU: "workers=auto" следует за GOMAXPROCS, который задаёт -cpu.
// Здесь измеряются только табличные шифры; безтабличные масштабируются так же,
// но требуют минут на прогон.
func BenchmarkParallel(b *testing.B) {
	const size = 16 << 20
	for _, d := range benchCiphers[:2] {
		c := mustBenchCipher(b, d)
		for _, pc := range parallelCases {
			for _, w := range []int{1, 2, 4, 8, -1} {
				label := fmt.Sprintf("workers=%d", w)
				if w == -1 {
					label = "workers=auto"
				}
				b.Run(fmt.Sprintf("%s/%s/%s", d.name, pc.name, label), func(b *testing.B) {
					op := pc.setup(b, c, size, w)
					b.SetBytes(size)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						op()
					}
				})
			}
		}
	}
}

// BenchmarkThreshold: последовательный режим против автоматического
// параллелизма на сообщениях от 4 КиБ до 1 МиБ, чтобы найти, где горутины
// начинают окупаться (пороги на горутину - в batch.go). Имеет смысл на
// многоядерной машине; на одном CPU обе строки одинаковы.
func BenchmarkThreshold(b *testing.B) {
	// Табличный «Кузнечик» и оба безтабличных шифра: у них разные пороги.
	for _, d := range []benchCipherDef{benchCiphers[0], benchCiphers[2], benchCiphers[3]} {
		c := mustBenchCipher(b, d)
		for _, pc := range parallelCases {
			for _, size := range []int{4 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10, 256 << 10, 1 << 20} {
				for _, w := range []int{1, -1} {
					label := "sequential"
					if w == -1 {
						label = "auto"
					}
					b.Run(fmt.Sprintf("%s/%s/%s/%s", d.name, pc.name, sizeLabel(size), label), func(b *testing.B) {
						op := pc.setup(b, c, size, w)
						b.SetBytes(int64(size))
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							op()
						}
					})
				}
			}
		}
	}
}

// TestModesDoNotAllocate охраняет пакетные быстрые пути: они не должны
// выделять память в установившемся режиме, сколько бы блоков ни обрабатывал вызов.
func TestModesDoNotAllocate(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items at random under the race detector")
	}
	for _, d := range []benchCipherDef{benchCiphers[0], benchCiphers[1]} {
		c, err := d.new(magmaKey)
		if err != nil {
			t.Fatal(err)
		}
		n := c.BlockSize()
		src, dst := make([]byte, 1024), make([]byte, 1024)

		ecb, _ := NewECBEncrypter(c)
		cbcDec, _ := NewCBCDecrypter(c, make([]byte, n))
		ctr, _ := NewCTR(c, make([]byte, n/2))
		for name, f := range map[string]func(){
			"ECB":     func() { ecb.CryptBlocks(dst, src) },
			"CBC-dec": func() { cbcDec.CryptBlocks(dst, src) },
			"CTR":     func() { ctr.XORKeyStream(dst, src) },
		} {
			f() // прогрев пулов
			if a := testing.AllocsPerRun(50, f); a != 0 {
				t.Errorf("%s %s: %v allocations per call, want 0", d.name, name, a)
			}
		}
	}
}

// BenchmarkGrain измеряет то, чего не видит BenchmarkThreshold: горутины на
// сообщениях меньше нынешнего порога включения. Пороги на время замера
// опускаются до 4 КиБ (не менее 2 КиБ на горутину). Только безтабличные шифры:
//
//	go test -run '^$' -bench 'Grain/' -cpu 2,4,8
//	go test -run '^$' -bench 'Grain/magma-ct' -cpu 2,4,8
//
// Порог включения можно снижать до размера, на котором forced быстрее
// sequential при всех значениях -cpu.
func BenchmarkGrain(b *testing.B) {
	b.Cleanup(setChunks(2 << 10))
	for _, g := range []struct {
		cipher benchCipherDef
		sizes  []int
	}{
		{benchCiphers[2], []int{4 << 10, 8 << 10}},           // kuznechik-ct
		{benchCiphers[3], []int{4 << 10, 8 << 10, 16 << 10}}, // magma-ct
	} {
		c := mustBenchCipher(b, g.cipher)
		for _, pc := range parallelCases {
			for _, size := range g.sizes {
				for _, w := range []int{1, -1} {
					label := "sequential"
					if w == -1 {
						label = "forced"
					}
					name := fmt.Sprintf("%s/%s/%s/%s", g.cipher.name, pc.name, sizeLabel(size), label)
					b.Run(name, func(b *testing.B) {
						op := pc.setup(b, c, size, w)
						b.SetBytes(int64(size))
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							op()
						}
					})
				}
			}
		}
	}
}
