package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// Режимы с параметром s из ГОСТ Р 34.13-2015: CTR, OFB и CFB вырабатывают
// гамму блоками по s байт, 0 < s <= n. Стандарт задаёт s в битах; здесь
// поддерживаются только значения, кратные 8. Остальные конструкторы пакета
// (NewCTR, NewOFB, NewCFB*) соответствуют случаю s = n и заметно быстрее.

// SegmentSizeError возвращается, когда s не находится в диапазоне от 1 байта до
// размера блока.
type SegmentSizeError int

func (e SegmentSizeError) Error() string {
	return "kuznec: invalid segment size " + strconv.Itoa(int(e)) +
		" bytes (must be between 1 and the block size)"
}

type segMode int

const (
	segCTR segMode = iota
	segOFB
	segCFB
)

type segStream struct {
	block     cipher.Block
	reg       []byte // CTR: счётчик; OFB и CFB: регистр сдвига длиной m
	out       []byte // E_K(MSB_n(reg))
	feed      []byte // CFB: блок шифртекста длиной s
	s, pos    int
	mode      segMode
	decrypt   bool
	exhausted bool
}

// NewCTRSegment реализует режим гаммирования с параметром s байт. iv - это
// синхропосылка длиной ровно n/2, как требует стандарт. Поток паникует с
// ErrCounterExhausted, если младшая половина счётчика завернулась бы.
func NewCTRSegment(block cipher.Block, iv []byte, s int) (cipher.Stream, error) {
	if block == nil {
		return nil, errors.New("kuznec: NewCTRSegment: nil block cipher")
	}
	n := block.BlockSize()
	if n != 8 && n != 16 {
		return nil, errors.New("kuznec: NewCTRSegment: block size must be 64 or 128 bits")
	}
	if len(iv) != n/2 {
		return nil, ICNError(len(iv))
	}
	ctr := make([]byte, n)
	copy(ctr, iv)
	return newSegStream(block, ctr, s, segCTR, false)
}

// NewOFBSegment реализует режим OFB с параметром s байт. len(iv) = m должно
// быть положительным кратным размеру блока.
func NewOFBSegment(block cipher.Block, iv []byte, s int) (cipher.Stream, error) {
	if block != nil {
		if n := block.BlockSize(); n > 0 && (len(iv) == 0 || len(iv)%n != 0) {
			return nil, IVSizeError(len(iv))
		}
	}
	return newSegStream(block, iv, s, segOFB, false)
}

// NewCFBSegmentEncrypter реализует зашифрование в режиме CFB с параметром
// s байт. len(iv) = m должно быть не меньше размера блока.
func NewCFBSegmentEncrypter(block cipher.Block, iv []byte, s int) (cipher.Stream, error) {
	return newSegStream(block, iv, s, segCFB, false)
}

// NewCFBSegmentDecrypter реализует расшифрование в режиме CFB с параметром
// s байт.
func NewCFBSegmentDecrypter(block cipher.Block, iv []byte, s int) (cipher.Stream, error) {
	return newSegStream(block, iv, s, segCFB, true)
}

func newSegStream(block cipher.Block, iv []byte, s int, mode segMode, decrypt bool) (cipher.Stream, error) {
	if block == nil {
		return nil, errors.New("kuznec: segment mode: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 {
		return nil, errors.New("kuznec: segment mode: unsupported block size")
	}
	if len(iv) < n {
		return nil, IVSizeError(len(iv))
	}
	if s < 1 || s > n {
		return nil, SegmentSizeError(s)
	}
	return &segStream{
		block:   block,
		reg:     append([]byte(nil), iv...),
		out:     make([]byte, n),
		feed:    make([]byte, s),
		s:       s,
		pos:     s,
		mode:    mode,
		decrypt: decrypt,
	}, nil
}

// XORKeyStream выполняет XOR src с гаммой и записывает результат в dst.
// dst и src должны совпадать или не перекрываться.
func (x *segStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: segment mode: output smaller than input")
	}
	for i, in := range src {
		if x.pos == x.s {
			x.refill()
		}
		out := in ^ x.out[x.pos]
		if x.mode == segCFB {
			if x.decrypt {
				x.feed[x.pos] = in
			} else {
				x.feed[x.pos] = out
			}
		}
		dst[i] = out
		x.pos++
		// Регистр CFB сдвигается, только когда собран весь блок шифртекста.
		if x.mode == segCFB && x.pos == x.s {
			m := len(x.reg)
			copy(x.reg, x.reg[x.s:])
			copy(x.reg[m-x.s:], x.feed)
		}
	}
}

func (x *segStream) refill() {
	n := len(x.out)
	if x.exhausted {
		panic(ErrCounterExhausted)
	}
	x.block.Encrypt(x.out, x.reg[:n])
	x.pos = 0
	switch x.mode {
	case segCTR:
		x.exhausted = incCounter(x.reg[n/2:])
	case segOFB:
		// Обратная связь OFB - весь выход шифра, независимо от s.
		copy(x.reg, x.reg[n:])
		copy(x.reg[len(x.reg)-n:], x.out)
	}
}
