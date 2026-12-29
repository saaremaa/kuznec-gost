package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"runtime"
	"sync"
)

// Общая инфраструктура пакетных и параллельных путей: обработка по несколько
// блоков, счётчики и разбиение работы по горутинам.

// scratch - это буфер ключевого потока или окна. Буферы берутся из пула, чтобы
// пакетные пути не выделяли память при каждом вызове; перед возвратом в пул они
// затираются.
type scratch [batchBlocks * 64]byte

var scratchPool = sync.Pool{New: func() any { return new(scratch) }}

func getScratch() *scratch { return scratchPool.Get().(*scratch) }

func putScratch(s *scratch) {
	clear(s[:])
	scratchPool.Put(s)
}

// batchBlocks - число блоков, обрабатываемых за один пакет ключевого потока.
const batchBlocks = 64

// grain - пороги параллелизма. Сообщение короче start обрабатывается в
// вызывающей горутине; более длинное делится так, чтобы каждой горутине
// досталось не меньше chunk байт. Это разные величины: на малых сообщениях
// запуск и ожидание горутин стоят дороже самой работы, а на больших мелкое
// деление позволяет занять все ядра.
type grain struct{ start, chunk int }

// Значения подобраны по BenchmarkThreshold и BenchmarkGrain на Xeon E3-1270 V2
// (4 ядра, 8 потоков). Это переменные только для
// того, чтобы тесты могли включать параллельные пути на небольших данных.
var (
	// Табличные «Кузнечик» и «Магма»: на 16 КиБ горутины замедляли ECB,
	// расшифрование CBC и CTR, с 32 КиБ ускоряли.
	grainTable = grain{start: 32 << 10, chunk: 8 << 10}
	// MGM и GHASH. MGM с табличным шифром на 4 и 8 КиБ замедлялся, с 16 КиБ
	// ускорялся.
	grainSlow = grain{start: 16 << 10, chunk: 2 << 10}
	// Безтабличный «Кузнечик»: на 4 КиБ горутины замедляли, на 8 КиБ ускоряли
	// ECB, CBC, CTR и MGM.
	grainSliced = grain{start: 8 << 10, chunk: 2 << 10}
	// Безтабличная «Магма»: на 8 и 16 КиБ горутины на 2 потоках замедляли ECB,
	// CBC и CTR (на 16 КиБ - на треть). 32 КиБ ещё не измерены.
	grainSlicedMagma = grain{start: 32 << 10, chunk: 2 << 10}
	// Чужой шифр может быть очень быстрым (например, AES с AES-NI).
	grainOther = grain{start: 32 << 10, chunk: 16 << 10}
)

// grainFor возвращает пороги для режимов, время которых определяется шифром b.
func grainFor(b cipher.Block) grain {
	switch c := b.(type) {
	case *kuznechik:
		return grainTable
	case *kuznechikCT:
		return grainSliced
	case *magma:
		if c.ct {
			return grainSlicedMagma
		}
		return grainTable
	}
	return grainOther
}

// grainForMGM возвращает пороги MGM поверх шифра b. Умножение в поле само по
// себе оправдывает горутины с grainSlow.start; медленный шифр - ещё раньше.
func grainForMGM(b cipher.Block) grain {
	if g := grainFor(b); g.start < grainSlow.start {
		return g
	}
	return grainSlow
}

// grainForMGMStream возвращает пороги гаммирования внутри MGM. Обе части MGM
// должны переходить на горутины вместе: если параллельна только имитовставка,
// затраты на запуск есть, а выигрыша почти нет. Для чужого шифра остаётся его
// порог: быстрый шифр вроде AES-NI делить на мелкие куски незачем.
func grainForMGMStream(b cipher.Block) grain {
	if g := grainFor(b); g == grainOther {
		return g
	}
	return grainForMGM(b)
}

// batchCipher реализуется шифрами, которые обрабатывают несколько независимых
// блоков быстрее, чем по одному (за счёт чередования). Оба метода принимают
// целое число блоков; dst и src должны совпадать или вообще не перекрываться.
type batchCipher interface {
	encryptBlocks(dst, src []byte)
	decryptBlocks(dst, src []byte)
}

// encryptBlocks шифрует целое число независимых блоков, используя пакетную
// реализацию шифра, если она есть.
func encryptBlocks(b cipher.Block, dst, src []byte) {
	if bc, ok := b.(batchCipher); ok {
		bc.encryptBlocks(dst, src)
		return
	}
	n := checkedBlockSize(b)
	for len(src) >= n {
		b.Encrypt(dst[:n], src[:n])
		dst, src = dst[n:], src[n:]
	}
}

// checkedBlockSize не даёт поблочным циклам зависнуть на чужом шифре с
// недопустимым размером блока.
func checkedBlockSize(b cipher.Block) int {
	n := b.BlockSize()
	if n <= 0 {
		panic("kuznec: invalid block size")
	}
	return n
}

// decryptBlocks - аналог encryptBlocks для расшифрования.
func decryptBlocks(b cipher.Block, dst, src []byte) {
	if bc, ok := b.(batchCipher); ok {
		bc.decryptBlocks(dst, src)
		return
	}
	n := checkedBlockSize(b)
	for len(src) >= n {
		b.Decrypt(dst[:n], src[:n])
		dst, src = dst[n:], src[n:]
	}
}

// workersFor возвращает число горутин для nbytes байт данных.
// requested < 0 означает "по одной на CPU" (GOMAXPROCS); 0 и 1 означают
// последовательную обработку (таким образом, нулевое значение поля workers у
// режима задаёт последовательный режим). Результат никогда не превышает
// nbytes/g.chunk, а при nbytes < g.start равен 1: такие данные обрабатываются
// последовательно.
func workersFor(requested, nbytes int, g grain) int {
	if nbytes < g.start {
		return 1
	}
	w := requested
	if w < 0 {
		w = runtime.GOMAXPROCS(0)
	}
	if limit := nbytes / g.chunk; w > limit {
		w = limit
	}
	if w < 1 {
		w = 1
	}
	return w
}

// partRange возвращает полуоткрытый диапазон единиц, который получает часть p
// из parts при максимально равномерном делении total единиц.
func partRange(total, parts, p int) (lo, hi int) {
	return p * total / parts, (p + 1) * total / parts
}

// runParallel вызывает fn(0) ... fn(parts-1): первый на вызывающей горутине,
// остальные на новых, и ждёт всех их. Паника в любой части повторно возбуждается
// на вызывающей горутине, так что вызывающий код видит те же паники, что и в
// последовательном коде, а не падение процесса.
func runParallel(parts int, fn func(part int)) {
	if parts <= 1 {
		fn(0)
		return
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first any
		set   bool
	)
	run := func(p int) {
		defer func() {
			if r := recover(); r != nil {
				mu.Lock()
				if !set {
					first, set = r, true
				}
				mu.Unlock()
			}
		}()
		fn(p)
	}
	wg.Add(parts - 1)
	for p := 1; p < parts; p++ {
		go func(p int) {
			defer wg.Done()
			run(p)
		}(p)
	}
	run(0)
	wg.Wait()
	if set {
		panic(first)
	}
}

// addCounterCT - это addCounter для секретного b: он всегда проходит все байты
// (ранний выход addCounter раскрыл бы, где прекращаются переносы) и не сообщает
// о переполнении. k является открытым.
func addCounterCT(b []byte, k uint64) {
	var carry uint64
	for i := len(b) - 1; i >= 0; i-- {
		s := uint64(b[i]) + (k & 0xff) + carry
		b[i] = byte(s)
		carry = s >> 8
		k >>= 8
	}
}

// addCounter прибавляет k к big-endian целому b по модулю 2^(8*len(b)). Время
// его работы зависит от b: используйте его только для открытых счётчиков. Он
// сообщает, поместилась ли сумма, то есть произошло ли переполнение счётчика.
func addCounter(b []byte, k uint64) (wrapped bool) {
	var carry uint64
	for i := len(b) - 1; i >= 0; i-- {
		s := uint64(b[i]) + (k & 0xff) + carry
		b[i] = byte(s)
		carry = s >> 8
		k >>= 8
		if k == 0 && carry == 0 {
			return false
		}
	}
	return k != 0 || carry != 0
}

// ctrXORBlocks выполняет XOR целых блоков src с ключевым потоком E(ctr),
// E(ctr+1), ... и записывает результат в dst. Счётчик - это big-endian целое
// ctr[incStart:]; он продвигается за использованные блоки. Переполнение не
// обнаруживается: вызывающий код, которому это важно, должен проверить заранее.
// dst и src должны совпадать или не перекрываться; len(src) должен быть кратен
// len(ctr). secret означает, что счётчик секретный (MGM), поэтому он
// инкрементируется без ветвлений, зависящих от данных.
func ctrXORBlocks(b cipher.Block, ctr []byte, incStart int, dst, src []byte, secret bool) {
	sc := getScratch()
	defer putScratch(sc)
	ctrXORInto(sc[:], b, ctr, incStart, dst, src, secret)
}

// ctrXORInto - ctrXORBlocks с рабочим буфером вызывающего (не короче
// batchBlocks блоков); затирает буфер тоже вызывающий.
func ctrXORInto(buf []byte, b cipher.Block, ctr []byte, incStart int, dst, src []byte, secret bool) {
	n := len(ctr)
	ks := buf[:batchBlocks*n]

	for len(src) > 0 {
		m := len(src) / n
		if m > batchBlocks {
			m = batchBlocks
		}
		for i := 0; i < m; i++ {
			copy(ks[i*n:], ctr)
			if secret {
				incCounterCT(ctr[incStart:])
			} else {
				incCounter(ctr[incStart:])
			}
		}
		encryptBlocks(b, ks[:m*n], ks[:m*n])
		subtle.XORBytes(dst[:m*n], src[:m*n], ks[:m*n])
		dst, src = dst[m*n:], src[m*n:]
	}
}

// ctrXORParallel - это ctrXORBlocks, распределённый по не более чем workers
// горутинам (см. workersFor). ctr продвигается за все блоки, точно так же, как
// это сделал бы ctrXORBlocks. b должен быть безопасен для одновременного
// использования.
func ctrXORParallel(b cipher.Block, ctr []byte, incStart int, dst, src []byte, workers int, g grain, secret bool) {
	n := len(ctr)
	nb := len(src) / n
	parts := workersFor(workers, len(src), g)
	if parts <= 1 {
		ctrXORBlocks(b, ctr, incStart, dst[:nb*n], src[:nb*n], secret)
		return
	}
	base := append([]byte(nil), ctr...)
	runParallel(parts, func(p int) {
		lo, hi := partRange(nb, parts, p)
		local := append([]byte(nil), base...)
		if secret {
			addCounterCT(local[incStart:], uint64(lo))
		} else {
			addCounter(local[incStart:], uint64(lo))
		}
		ctrXORBlocks(b, local, incStart, dst[lo*n:hi*n], src[lo*n:hi*n], secret)
		clear(local)
	})
	if secret {
		addCounterCT(ctr[incStart:], uint64(nb))
	} else {
		addCounter(ctr[incStart:], uint64(nb))
	}
	clear(base)
}

// ecbBlocks шифрует или расшифровывает целые независимые блоки (ECB),
// разделённые по не более чем workers горутинам.
func ecbBlocks(b cipher.Block, decrypt bool, dst, src []byte, workers int) {
	n := b.BlockSize()
	nb := len(src) / n
	parts := workersFor(workers, len(src), grainFor(b))
	if parts <= 1 {
		ecbRun(b, decrypt, dst[:nb*n], src[:nb*n])
		return
	}
	runParallel(parts, func(p int) {
		lo, hi := partRange(nb, parts, p)
		ecbRun(b, decrypt, dst[lo*n:hi*n], src[lo*n:hi*n])
	})
}

func ecbRun(b cipher.Block, decrypt bool, dst, src []byte) {
	if decrypt {
		decryptBlocks(b, dst, src)
	} else {
		encryptBlocks(b, dst, src)
	}
}

// cbcHistory сохраняет в out (len(hist) байт) k блоков обратной связи,
// предшествующих блоку номер s потока hist||src, где hist содержит k блоков по n
// байт: это блоки s..s+k-1 конкатенации hist||src. Это копия, поэтому она
// остаётся корректной, когда src позже перезаписывается на месте. out не должен
// перекрываться с hist или src.
func cbcHistory(out, hist, src []byte, n, s int) {
	k := len(hist) / n
	// Блок j конкатенации - это блок j из hist при j < k, а после - блок j-k из src.
	if s < k {
		c := copy(out, hist[s*n:])
		copy(out[c:], src)
	} else {
		copy(out, src[(s-k)*n:])
	}
}

// cbcDecryptBlocks расшифровывает len(src)/n целых блоков в режиме CBC. hist
// содержит k блоков обратной связи, предшествующих src; он не изменяется. dst и
// src должны совпадать или не перекрываться.
func cbcDecryptBlocks(b cipher.Block, hist, dst, src []byte) {
	n := b.BlockSize()
	k := len(hist) / n
	nb := len(src) / n
	if nb == 0 {
		return
	}
	// win - скользящее окно: k блоков обратной связи, за которыми следует
	// шифртекст текущего пакета. Чтение шифртекста из win, а не из src, делает
	// расшифрование на месте безопасным. Буфер из пула покрывает обычный случай
	// (несколько блоков обратной связи); для длинного IV выделяется отдельный.
	need := (k + batchBlocks) * n
	if need <= len(scratch{}) {
		sc := getScratch()
		defer putScratch(sc)
		cbcDecryptInto(sc[:need], b, hist, dst, src)
		return
	}
	win := make([]byte, need)
	defer clear(win)
	cbcDecryptInto(win, b, hist, dst, src)
}

// cbcDecryptInto - cbcDecryptBlocks с рабочим буфером вызывающего не короче
// len(hist) и batchBlocks блоков.
func cbcDecryptInto(win []byte, b cipher.Block, hist, dst, src []byte) {
	n := b.BlockSize()
	k := len(hist) / n
	// При крупном блоке пакет меньше: сколько помещается в буфер.
	batch := min(batchBlocks, len(win)/n-k)
	copy(win, hist)
	for len(src) > 0 {
		m := len(src) / n
		if m > batch {
			m = batch
		}
		copy(win[k*n:], src[:m*n])
		decryptBlocks(b, dst[:m*n], win[k*n:(k+m)*n])
		subtle.XORBytes(dst[:m*n], dst[:m*n], win[:m*n])
		copy(win, win[m*n:(m+k)*n]) // сдвиг: сохранить последние k блоков шифртекста
		dst, src = dst[m*n:], src[m*n:]
	}
}
