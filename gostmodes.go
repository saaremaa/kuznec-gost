package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"strconv"
)

// IVSizeError возвращается конструкторами режимов с обратной связью (CBC,
// CFB, OFB), когда вектор инициализации пуст или его длина не кратна размеру
// блока.
type IVSizeError int

func (e IVSizeError) Error() string {
	return "kuznec: invalid IV size " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size)"
}

// ecb реализует режим электронной кодовой книги (ECB) по ГОСТ Р 34.13-2015.
// Это тонкая обёртка над cipher.BlockMode: вызывающий код отвечает за
// дополнение данных до кратности размеру блока.
type ecb struct {
	block   cipher.Block
	decrypt bool
	workers int // см. workersFor; 0 - последовательный режим
}

// NewECBEncrypter возвращает cipher.BlockMode, выполняющий шифрование в
// режиме ECB. Длина входных данных каждого вызова CryptBlocks должна быть
// кратна размеру блока.
//
// ECB шифрует одинаковые блоки в одинаковые блоки шифртекста, поэтому его
// нельзя использовать для данных длиннее одного блока, если этого не требует
// протокол.
func NewECBEncrypter(block cipher.Block) (cipher.BlockMode, error) {
	return newECB(block, false)
}

// NewECBDecrypter возвращает cipher.BlockMode, выполняющий расшифрование в
// режиме ECB.
func NewECBDecrypter(block cipher.Block) (cipher.BlockMode, error) {
	return newECB(block, true)
}

func newECB(block cipher.Block, decrypt bool) (cipher.BlockMode, error) {
	if block == nil {
		return nil, errors.New("kuznec: ECB: nil block cipher")
	}
	if block.BlockSize() <= 0 {
		return nil, errors.New("kuznec: ECB: unsupported block size")
	}
	return &ecb{block: block, decrypt: decrypt}, nil
}

func (e *ecb) BlockSize() int { return e.block.BlockSize() }

// CryptBlocks шифрует или расшифровывает целые блоки. Паникует, если len(src)
// не кратен размеру блока или если dst слишком мал. dst и src должны
// совпадать или не перекрываться.
func (e *ecb) CryptBlocks(dst, src []byte) {
	n := e.block.BlockSize()
	if len(src)%n != 0 {
		panic("kuznec: ECB: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: ECB: output smaller than input")
	}
	ecbBlocks(e.block, e.decrypt, dst, src, e.workers)
}

// cbc реализует режим сцепления блоков шифртекста (CBC) по ГОСТ Р 34.13-2015.
//
// В отличие от CBC из crypto/cipher, вектор инициализации может быть длиннее
// одного блока: стандарт рассматривает IV как начальное содержимое регистра
// сдвига с обратной связью шириной n бит, поэтому IV из k блоков задаёт
// начальные k шагов цепочки.
type cbc struct {
	block   cipher.Block
	reg     []byte // регистр сдвига с обратной связью, len(reg) кратен n
	tmp     []byte
	decrypt bool
	workers int    // см. workersFor; 0 - последовательный режим (только расшифрование)
	next    []byte // буфер для регистра после пакетного вызова; создаётся лениво
}

// NewCBCEncrypter возвращает cipher.BlockMode, выполняющий шифрование в
// режиме CBC. iv должен быть положительным кратным размеру блока. Длина
// входных данных каждого вызова CryptBlocks должна быть кратна размеру блока.
func NewCBCEncrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error) {
	return newCBC(block, iv, false)
}

// NewCBCDecrypter возвращает cipher.BlockMode, выполняющий расшифрование в
// режиме CBC.
func NewCBCDecrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error) {
	return newCBC(block, iv, true)
}

func newCBC(block cipher.Block, iv []byte, decrypt bool) (cipher.BlockMode, error) {
	if block == nil {
		return nil, errors.New("kuznec: CBC: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 {
		return nil, errors.New("kuznec: CBC: unsupported block size")
	}
	if len(iv) == 0 || len(iv)%n != 0 {
		return nil, IVSizeError(len(iv))
	}
	return &cbc{
		block:   block,
		reg:     append([]byte(nil), iv...),
		tmp:     make([]byte, n),
		decrypt: decrypt,
	}, nil
}

func (c *cbc) BlockSize() int { return c.block.BlockSize() }

// CryptBlocks шифрует или расшифровывает целые блоки. Паникует, если len(src)
// не кратен размеру блока или если dst слишком мал.
func (c *cbc) CryptBlocks(dst, src []byte) {
	n := c.block.BlockSize()
	if len(src)%n != 0 {
		panic("kuznec: CBC: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: CBC: output smaller than input")
	}
	if c.decrypt && len(src) >= cbcBulkMinBlocks*n {
		c.decryptBulk(dst, src)
		return
	}
	for len(src) > 0 {
		if c.decrypt {
			// Сохраняем блок шифртекста до того, как dst может перезаписать src.
			copy(c.tmp, src[:n])
			c.block.Decrypt(dst[:n], src[:n])
			subtle.XORBytes(dst[:n], dst[:n], c.reg[:n])
			c.shift(c.tmp)
		} else {
			subtle.XORBytes(c.tmp, src[:n], c.reg[:n])
			c.block.Encrypt(dst[:n], c.tmp)
			c.shift(dst[:n])
		}
		dst, src = dst[n:], src[n:]
	}
}

// cbcBulkMinBlocks - наименьшее число блоков, для которого расшифрование CBC
// использует пакетный (и, возможно, параллельный) путь; более короткие
// входные данные обрабатываются простым циклом, не требующим выделения памяти.
const cbcBulkMinBlocks = 4

// decryptBulk расшифровывает целые блоки пакетами. Расшифрование CBC не имеет
// цепочки через шифр: блок i зависит только от блоков шифртекста, поэтому
// блоки независимы, их можно чередовать и для больших входных данных
// разделять между горутинами. Каждая часть начинается с блоков обратной
// связи, предшествующих ей, скопированных до какой-либо перезаписи, поэтому
// расшифрование на месте работает.
func (c *cbc) decryptBulk(dst, src []byte) {
	n := c.block.BlockSize()
	nb := len(src) / n
	if c.next == nil {
		c.next = make([]byte, len(c.reg))
	}
	newReg := c.next
	cbcHistory(newReg, c.reg, src, n, nb)
	parts := workersFor(c.workers, len(src), grainFor(c.block))
	if parts <= 1 {
		cbcDecryptBlocks(c.block, c.reg, dst[:nb*n], src[:nb*n])
	} else {
		hists := make([][]byte, parts)
		for p := range hists {
			lo, _ := partRange(nb, parts, p)
			hists[p] = make([]byte, len(c.reg))
			cbcHistory(hists[p], c.reg, src, n, lo)
		}
		runParallel(parts, func(p int) {
			lo, hi := partRange(nb, parts, p)
			cbcDecryptBlocks(c.block, hists[p], dst[lo*n:hi*n], src[lo*n:hi*n])
		})
		for _, h := range hists {
			clear(h)
		}
	}
	copy(c.reg, newReg)
	clear(newReg)
}

// shift подаёт block в регистр обратной связи, отбрасывая его самый старый
// блок.
func (c *cbc) shift(block []byte) {
	n := c.block.BlockSize()
	copy(c.reg, c.reg[n:])
	copy(c.reg[len(c.reg)-n:], block)
}

// fbStream реализует режимы CFB и OFB по ГОСТ Р 34.13-2015. Оба используют
// n-битный регистр сдвига с обратной связью, инициализируемый IV (возможно,
// состоящим из нескольких блоков).
type fbStream struct {
	block   cipher.Block
	reg     []byte // регистр сдвига с обратной связью
	ks      []byte // текущий блок ключевого потока
	ksPos   int    // число уже использованных байт ks; len(ks) означает пополнение
	feed    []byte // блок, подаваемый обратно в регистр
	feedPos int
	started bool
	decrypt bool
	ofb     bool
	workers int // только расшифрование CFB; 0 - последовательный режим
}

func newFBStream(block cipher.Block, iv []byte, decrypt, ofb bool) (*fbStream, error) {
	if block == nil {
		return nil, errors.New("kuznec: feedback mode: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 {
		return nil, errors.New("kuznec: feedback mode: unsupported block size")
	}
	if len(iv) == 0 || len(iv)%n != 0 {
		return nil, IVSizeError(len(iv))
	}
	return &fbStream{
		block:   block,
		reg:     append([]byte(nil), iv...),
		ks:      make([]byte, n),
		ksPos:   n,
		feed:    make([]byte, n),
		decrypt: decrypt,
		ofb:     ofb,
	}, nil
}

// newCFB принимает IV любой длины не меньше блока: ГОСТ требует только m >= n.
// Для m, кратного n, используется быстрый fbStream, иначе - segStream.
func newCFB(block cipher.Block, iv []byte, decrypt bool) (cipher.Stream, error) {
	if block != nil {
		if n := block.BlockSize(); n > 0 && len(iv) > n && len(iv)%n != 0 {
			return newSegStream(block, iv, n, segCFB, decrypt)
		}
	}
	s, err := newFBStream(block, iv, decrypt, false)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// NewCFBEncrypter возвращает cipher.Stream, реализующий режим обратной связи
// по шифртексту (CFB) по ГОСТ Р 34.13-2015 с s = n. iv задаёт регистр сдвига
// длиной m >= n. Другие значения s даёт NewCFBSegmentEncrypter.
func NewCFBEncrypter(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newCFB(block, iv, false)
}

// NewCFBDecrypter возвращает cipher.Stream, реализующий расшифрование CFB.
func NewCFBDecrypter(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newCFB(block, iv, true)
}

// NewOFB возвращает cipher.Stream, реализующий режим обратной связи по
// выходу (OFB) по ГОСТ Р 34.13-2015. iv должен быть положительным кратным
// размеру блока; IV из нескольких блоков инициализирует регистр сдвига с
// обратной связью.
func NewOFB(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newFBStream(block, iv, false, true)
}

// XORKeyStream выполняет XOR src с ключевым потоком и записывает результат в
// dst. Паникует, если len(dst) < len(src). dst и src могут быть одним и тем же
// срезом; другие перекрытия не поддерживаются.
func (s *fbStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: feedback mode: output smaller than input")
	}
	for len(src) > 0 {
		if s.ksPos == len(s.ks) {
			if s.decrypt && !s.ofb && len(src) >= bsMinKuznechik*len(s.ks) &&
				(isBitsliced(s.block) || s.workers != 0 && workersFor(s.workers, len(src), grainFor(s.block)) > 1) {
				done := s.decryptBulk(dst, src)
				dst, src = dst[done:], src[done:]
				continue
			}
			s.refill()
		}
		m := len(s.ks) - s.ksPos
		if m > len(src) {
			m = len(src)
		}
		for i := 0; i < m; i++ {
			b := src[i]
			dst[i] = b ^ s.ks[s.ksPos+i]
			if !s.ofb {
				if s.decrypt {
					s.feed[s.feedPos+i] = b
				} else {
					s.feed[s.feedPos+i] = dst[i]
				}
			}
		}
		dst, src = dst[m:], src[m:]
		s.ksPos += m
		if !s.ofb {
			s.feedPos += m
		}
	}
}

func (s *fbStream) refill() {
	n := len(s.ks)
	if s.started {
		copy(s.reg, s.reg[n:])
		copy(s.reg[len(s.reg)-n:], s.feed)
	}
	s.block.Encrypt(s.ks, s.reg[:n])
	s.ksPos = 0
	s.started = true
	if s.ofb {
		copy(s.feed, s.ks)
		s.feedPos = n
	} else {
		s.feedPos = 0
	}
}
