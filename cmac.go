package kuznec

import (
	"crypto/cipher"
	"errors"
	"hash"
	"strconv"
)

// MACSizeError возвращается функцией NewMAC, когда запрошенный размер тега
// не находится в диапазоне от 1 до размера блока.
type MACSizeError int

func (e MACSizeError) Error() string {
	return "kuznec: invalid MAC size " + strconv.Itoa(int(e)) +
		" bytes (must be between 1 and the block size)"
}

// cmac реализует режим имитовставки (MAC) по ГОСТ Р 34.13-2015, который
// представляет собой OMAC1 (CMAC) в соответствии с RFC 4493.
type cmac struct {
	block   cipher.Block
	n       int
	k1, k2  []byte
	x       []byte // цепное значение
	buf     []byte // ожидающие байты, len(buf) <= n
	tagSize int
}

// NewMAC возвращает hash.Hash, реализующий режим имитовставки (MAC) по
// ГОСТ Р 34.13-2015 для заданного блочного шифра. Это OMAC1, также известный
// как CMAC (RFC 4493).
//
// block должен иметь блок размером 64 или 128 бит. tagSize выбирает, сколько
// байт возвращает Sum; ГОСТ Р 34.13-2015 обычно использует половину блока
// (8 байт для Kuznyechik), тогда как примеры RFC 4493 используют полный блок.
func NewMAC(block cipher.Block, tagSize int) (hash.Hash, error) {
	if block == nil {
		return nil, errors.New("kuznec: NewMAC: nil block cipher")
	}
	n := block.BlockSize()
	if n != 8 && n != 16 {
		return nil, errors.New("kuznec: NewMAC: block size must be 64 or 128 bits")
	}
	if tagSize < 1 || tagSize > n {
		return nil, MACSizeError(tagSize)
	}

	c := &cmac{
		block:   block,
		n:       n,
		x:       make([]byte, n),
		buf:     make([]byte, 0, n),
		tagSize: tagSize,
	}
	var zero [16]byte
	l := make([]byte, n)
	block.Encrypt(l, zero[:n])
	c.k1 = cmacShift(l, n, cmacRb(n))
	c.k2 = cmacShift(c.k1, n, cmacRb(n))
	return c, nil
}

// NewCMAC - псевдоним для NewMAC, названный по более распространённой
// аббревиатуре CMAC.
func NewCMAC(block cipher.Block, tagSize int) (hash.Hash, error) {
	return NewMAC(block, tagSize)
}

// MACSum вычисляет имитовставку для данных за один вызов.
func MACSum(block cipher.Block, data []byte, tagSize int) ([]byte, error) {
	h, err := NewMAC(block, tagSize)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// cmacRb возвращает константу приведения для размера блока:
// R_64 = 0^{59}||11011 и R_128 = 0^{120}||10000111 (RFC 8645, раздел 6.3.6).
func cmacRb(n int) byte {
	if n == 8 {
		return 0x1B
	}
	return 0x87
}

// cmacShift возвращает in, сдвинутый влево на один бит в GF(2^n), с
// приведением по rb, когда старший бит установлен.
func cmacShift(in []byte, n int, rb byte) []byte {
	out := make([]byte, n)
	var carry byte
	for i := n - 1; i >= 0; i-- {
		next := in[i] >> 7
		out[i] = in[i]<<1 | carry
		carry = next
	}
	// Приведение выполняется с помощью маски, а не ветвления: in получается
	// из секретного ключа, поэтому зависящее от данных ветвление раскрыло бы
	// его старший бит.
	out[n-1] ^= rb & (0 - (in[0] >> 7))
	return out
}

func (c *cmac) Size() int      { return c.tagSize }
func (c *cmac) BlockSize() int { return c.n }

// Write добавляет p в MAC. Она никогда не возвращает ошибку.
func (c *cmac) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(c.buf) == c.n {
			// Полный буфер с последующими данными относится к нефинальному блоку.
			c.process(c.buf)
			c.buf = c.buf[:0]
		}
		take := c.n - len(c.buf)
		if take > len(p) {
			take = len(p)
		}
		c.buf = append(c.buf, p[:take]...)
		p = p[take:]
	}
	return total, nil
}

// Sum добавляет текущий MAC к b, не изменяя состояние хеша.
func (c *cmac) Sum(b []byte) []byte {
	var m, t [16]byte
	if len(c.buf) == c.n {
		for i := 0; i < c.n; i++ {
			m[i] = c.buf[i] ^ c.k1[i]
		}
	} else {
		copy(m[:c.n], c.buf)
		m[len(c.buf)] = 0x80
		for i := 0; i < c.n; i++ {
			m[i] ^= c.k2[i]
		}
	}
	for i := 0; i < c.n; i++ {
		t[i] = c.x[i] ^ m[i]
	}
	c.block.Encrypt(t[:c.n], t[:c.n])
	return append(b, t[:c.tagSize]...)
}

// Reset сбрасывает MAC в начальное состояние, сохраняя производные подключи.
func (c *cmac) Reset() {
	clear(c.x)
	c.buf = c.buf[:0]
}

func (c *cmac) process(m []byte) {
	for i := 0; i < c.n; i++ {
		c.x[i] ^= m[i]
	}
	c.block.Encrypt(c.x, c.x)
}
