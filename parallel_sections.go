package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"sync/atomic"
)

// Параллельная обработка режимов со сменой ключа по секциям. Ключи секций
// выводятся строго последовательно (каждый зависит от предыдущего), а данные
// секций независимы и обрабатываются в нескольких горутинах. Работа идёт
// порциями (волнами), чтобы число одновременно живущих ключей было ограничено.
// Шифр из MasterConfig.NewBlock или newBlock должен допускать одновременные
// вызовы Encrypt и Decrypt, как того требует cipher.Block на практике.

// retirer откладывает уничтожение ключей пройденных секций, пока ими
// пользуются рабочие горутины.
type retirer struct {
	held    bool
	retired []cipher.Block
}

func (r *retirer) drop(b cipher.Block) {
	if r.held {
		r.retired = append(r.retired, b)
		return
	}
	wipeBlock(b)
}

func (r *retirer) hold() { r.held = true }

func (r *retirer) release() {
	for i, b := range r.retired {
		wipeBlock(b)
		r.retired[i] = nil
	}
	r.retired, r.held = r.retired[:0], false
}

// take отдаёт шифр текущей секции и число блоков (не больше limit), которые им
// можно обработать.
func (c *sectionCursor) take(limit int) (cipher.Block, int, error) {
	if c.block == nil || c.used == c.sectionBlocks {
		b, err := c.src.next()
		if err != nil {
			return nil, 0, err
		}
		c.block, c.used = b, 0
	}
	count := min(limit, c.sectionBlocks-c.used)
	c.used += count
	return c.block, count, nil
}

// minParallelSection - наименьшая длина секции, при которой данные делятся
// между горутинами. Ключи секций выводятся последовательно, и на коротких
// секциях они занимают почти всё время: на E3-1270 V2 параллельный CTR-ACPKM
// при секции 512 байт на 2 и 4 потоках был на 7-9% медленнее последовательного,
// а при 1024 байтах быстрее при любом числе потоков. Переменная - для тестов.
var minParallelSection = 1024

// partsFor - workersFor с учётом длины секции; n - размер блока.
func (c *sectionCursor) partsFor(workers, nbytes, n int, g grain) int {
	if c.sectionBlocks*n < minParallelSection {
		return 1
	}
	return workersFor(workers, nbytes, g)
}

// waveChunks - сколько порций по chunk байт на горутину готовится за
// один проход.
const waveChunks = 4

// parallel разбивает nb блоков по n байт на задания внутри секций и выполняет
// их в parts горутинах. plan вызывается последовательно, по порядку блоков и
// раньше, чем начнётся выполнение заданий той же волны. При ошибке смены ключа
// уже запланированные задания выполняются, как и в последовательном режиме.
func (c *sectionCursor) parallel(n, nb, parts, chunk int, plan func(b cipher.Block, lo, hi int) func()) error {
	piece := max(chunk/n, 1)
	wave := waveChunks * parts * piece
	var tasks []func()
	var err error
	for pos := 0; pos < nb && err == nil; {
		func() {
			c.src.hold()
			defer c.src.release()
			tasks = tasks[:0]
			for end := min(nb, pos+wave); pos < end; {
				b, count, e := c.take(min(end-pos, piece))
				if e != nil {
					err = e
					break
				}
				tasks = append(tasks, plan(b, pos, pos+count))
				pos += count
			}
			var next atomic.Int64
			runParallel(min(parts, max(len(tasks), 1)), func(int) {
				for i := int(next.Add(1)) - 1; i < len(tasks); i = int(next.Add(1)) - 1 {
					tasks[i]()
				}
			})
		}()
	}
	return err
}

// sequential обходит nb блоков по секциям в вызывающей горутине. Каждый кусок
// обрабатывается сразу, поэтому ключи не удерживаются и меняются на месте, без
// выделения памяти.
func (c *sectionCursor) sequential(nb int, run func(b cipher.Block, lo, hi int)) error {
	for pos := 0; pos < nb; {
		b, count, err := c.take(min(nb-pos, c.sectionBlocks))
		if err != nil {
			return err
		}
		run(b, pos, pos+count)
		pos += count
	}
	return nil
}

// ctrSections накладывает гамму CTR на целые блоки. ctr - счётчик первого
// блока; вызывающий код гарантирует, что он не переполнится, и после вызова
// ctr указывает на следующий блок.
func ctrSections(cur *sectionCursor, ctr []byte, incStart int, dst, src []byte, parts, chunk int) error {
	n := len(ctr)
	nb := len(src) / n
	if parts <= 1 {
		// Один буфер на вызов: брать и затирать его на каждую секцию дорого.
		sc := getScratch()
		defer putScratch(sc)
		return cur.sequential(nb, func(b cipher.Block, lo, hi int) {
			ctrXORInto(sc[:], b, ctr, incStart, dst[lo*n:hi*n], src[lo*n:hi*n], false)
		})
	}
	base := append([]byte(nil), ctr...)
	err := cur.parallel(n, nb, parts, chunk, func(b cipher.Block, lo, hi int) func() {
		local := append([]byte(nil), base...)
		addCounter(local[incStart:], uint64(lo))
		return func() {
			ctrXORBlocks(b, local, incStart, dst[lo*n:hi*n], src[lo*n:hi*n], false)
		}
	})
	addCounter(ctr[incStart:], uint64(nb))
	return err
}

// chainedSections расшифровывает CBC или CFB, где блоку нужен предыдущий блок
// шифртекста. reg - блок перед src; после вызова в нём последний блок src.
func chainedSections(cur *sectionCursor, reg, dst, src []byte, parts, chunk int,
	run func(b cipher.Block, hist, dst, src []byte)) error {
	n := len(reg)
	nb := len(src) / n
	return cur.parallel(n, nb, parts, chunk, func(b cipher.Block, lo, hi int) func() {
		// Копии берутся до запуска заданий: dst может совпадать с src.
		hist := append([]byte(nil), reg...)
		copy(reg, src[(hi-1)*n:hi*n])
		return func() { run(b, hist, dst[lo*n:hi*n], src[lo*n:hi*n]) }
	})
}

// cfbDecryptBlocks расшифровывает целые блоки CFB (s = n). hist - регистр из
// одного или нескольких блоков перед src; он не изменяется.
func cfbDecryptBlocks(b cipher.Block, hist, dst, src []byte) {
	n := b.BlockSize()
	k := len(hist) / n
	need := (k + 2*batchBlocks) * n
	if need <= len(scratch{}) {
		sc := getScratch()
		defer putScratch(sc)
		cfbDecryptInto(sc[:need], b, hist, dst, src)
		return
	}
	buf := make([]byte, need)
	defer clear(buf)
	cfbDecryptInto(buf, b, hist, dst, src)
}

// cfbDecryptInto - cfbDecryptBlocks с рабочим буфером вызывающего не короче
// len(hist) и 2*batchBlocks блоков.
func cfbDecryptInto(buf []byte, b cipher.Block, hist, dst, src []byte) {
	n := b.BlockSize()
	k := len(hist) / n
	// При крупном блоке пакет меньше: сколько помещается в буфер.
	batch := min(batchBlocks, (len(buf)/n-k)/2)
	win, ks := buf[:(k+batch)*n], buf[(k+batch)*n:]
	copy(win, hist)
	for len(src) > 0 {
		m := min(len(src)/n, batch)
		copy(win[k*n:], src[:m*n]) // сохранить шифртекст: dst может совпадать с src
		encryptBlocks(b, ks[:m*n], win[:m*n])
		subtle.XORBytes(dst[:m*n], win[k*n:(k+m)*n], ks[:m*n])
		copy(win, win[m*n:(m+k)*n])
		dst, src = dst[m*n:], src[m*n:]
	}
}

// decryptBulk расшифровывает целые блоки CFB на границе блока потока.
func (s *fbStream) decryptBulk(dst, src []byte) int {
	n := len(s.ks)
	nb := len(src) / n
	parts := 1
	if s.workers != 0 {
		parts = workersFor(s.workers, nb*n, grainFor(s.block))
	}
	if s.started { // дослать в регистр последний блок шифртекста
		copy(s.reg, s.reg[n:])
		copy(s.reg[len(s.reg)-n:], s.feed)
		s.started = false
	}
	if s.next == nil {
		s.next = make([]byte, len(s.reg))
	}
	cbcHistory(s.next, s.reg, src, n, nb) // до расшифрования: dst может быть src
	if parts <= 1 {
		cfbDecryptBlocks(s.block, s.reg, dst[:nb*n], src[:nb*n])
		copy(s.reg, s.next)
		return nb * n
	}
	hists := make([][]byte, parts)
	for p := range hists {
		lo, _ := partRange(nb, parts, p)
		hists[p] = make([]byte, len(s.reg))
		cbcHistory(hists[p], s.reg, src, n, lo)
	}
	runParallel(parts, func(p int) {
		lo, hi := partRange(nb, parts, p)
		cfbDecryptBlocks(s.block, hists[p], dst[lo*n:hi*n], src[lo*n:hi*n])
	})
	copy(s.reg, s.next)
	return nb * n
}

// NewCFBDecrypterParallel аналогична NewCFBDecrypter, но расшифровывает
// большие куски в workers горутинах: 0 или 1 - без горутин, отрицательное
// значение - по числу GOMAXPROCS. Для регистра, не кратного блоку,
// расшифрование идёт последовательно.
func NewCFBDecrypterParallel(block cipher.Block, iv []byte, workers int) (cipher.Stream, error) {
	s, err := NewCFBDecrypter(block, iv)
	if err != nil {
		return nil, err
	}
	if fb, ok := s.(*fbStream); ok {
		fb.workers = normWorkers(workers)
	}
	return s, nil
}

// ghashParallelUpdate делает то же, что ghashUpdate, но считает части data в
// нескольких горутинах и складывает их: y = y*H^k + GHASH_0(часть из k блоков).
func ghashParallelUpdate(y, h *[16]byte, data []byte, workers int) {
	parts := 1
	if workers != 0 {
		parts = workersFor(workers, len(data), grainSlow)
	}
	if parts <= 1 {
		ghashUpdate(y, h, data)
		return
	}
	nb := (len(data) + 15) / 16
	sums := make([][16]byte, parts)
	runParallel(parts, func(p int) {
		lo, hi := partRange(nb, parts, p)
		ghashUpdate(&sums[p], h, data[lo*16:min(hi*16, len(data))])
	})
	for p := range sums {
		lo, hi := partRange(nb, parts, p)
		pow := *h
		for k := hi - lo; k > 0; k >>= 1 { // y *= H^k; k открыто
			if k&1 != 0 {
				gcmMul(y, y, &pow)
			}
			gcmMul(&pow, &pow, &pow)
		}
		subtle.XORBytes(y[:], y[:], sums[p][:])
	}
	clear(sums)
}

// NewCTRACPKMParallel аналогична NewCTRACPKM, но большие куски обрабатывает в
// workers горутинах (см. NewCTRParallel). Выигрыш даёт только достаточно
// большая секция: ключи секций вычисляются последовательно.
func NewCTRACPKMParallel(key, icn []byte, sectionSize, workers int, opts ...CTRACPKMOption) (cipher.Stream, error) {
	return NewCTRACPKMParallelWith(NewCipher, key, icn, sectionSize, workers, opts...)
}

// NewCTRACPKMParallelWith - то же для произвольного блочного шифра.
func NewCTRACPKMParallelWith(newBlock func([]byte) (cipher.Block, error), key, icn []byte, sectionSize, workers int, opts ...CTRACPKMOption) (cipher.Stream, error) {
	s, err := NewCTRACPKMWith(newBlock, key, icn, sectionSize, opts...)
	if err != nil {
		return nil, err
	}
	s.(*ctrACPKM).workers = normWorkers(workers)
	return s, nil
}

// NewCTRACPKMMasterParallel - параллельный вариант NewCTRACPKMMaster.
func NewCTRACPKMMasterParallel(key, icn []byte, cfg MasterConfig, workers int) (cipher.Stream, error) {
	s, err := NewCTRACPKMMaster(key, icn, cfg)
	if err != nil {
		return nil, err
	}
	s.(*ctrACPKM).workers = normWorkers(workers)
	return s, nil
}

// NewGCMACPKMParallel - параллельный вариант NewGCMACPKM: и шифрование, и
// GHASH.
func NewGCMACPKMParallel(key []byte, sectionSize, workers int) (cipher.AEAD, error) {
	return NewGCMACPKMParallelWith(NewCipher, key, sectionSize, 12, 16, workers)
}

// NewGCMACPKMParallelWith - параллельный вариант NewGCMACPKMWith.
func NewGCMACPKMParallelWith(newBlock func([]byte) (cipher.Block, error), key []byte, sectionSize, nonceSize, tagSize, workers int) (cipher.AEAD, error) {
	a, err := NewGCMACPKMWith(newBlock, key, sectionSize, nonceSize, tagSize)
	if err != nil {
		return nil, err
	}
	a.(*gcmACPKM).workers = normWorkers(workers)
	return a, nil
}

// NewGCMACPKMMasterParallel - параллельный вариант NewGCMACPKMMaster.
func NewGCMACPKMMasterParallel(key []byte, nonceSize, tagSize int, cfg MasterConfig, workers int) (cipher.AEAD, error) {
	a, err := NewGCMACPKMMaster(key, nonceSize, tagSize, cfg)
	if err != nil {
		return nil, err
	}
	a.(*gcmACPKM).workers = normWorkers(workers)
	return a, nil
}

// NewCBCACPKMMasterDecrypterParallel - параллельное расшифрование
// CBC-ACPKM-Master. Зашифрование распараллелить нельзя.
func NewCBCACPKMMasterDecrypterParallel(key, iv []byte, cfg MasterConfig, workers int) (cipher.BlockMode, error) {
	m, err := NewCBCACPKMMasterDecrypter(key, iv, cfg)
	if err != nil {
		return nil, err
	}
	m.(*cbcMaster).workers = normWorkers(workers)
	return m, nil
}

// NewCFBACPKMMasterDecrypterParallel - параллельное расшифрование
// CFB-ACPKM-Master. Зашифрование распараллелить нельзя.
func NewCFBACPKMMasterDecrypterParallel(key, iv []byte, cfg MasterConfig, workers int) (cipher.Stream, error) {
	s, err := NewCFBACPKMMasterDecrypter(key, iv, cfg)
	if err != nil {
		return nil, err
	}
	s.(*cfbMaster).workers = normWorkers(workers)
	return s, nil
}
