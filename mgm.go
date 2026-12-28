package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strconv"
)

// ErrMGMOpen возвращается функцией Open, когда шифртекст имеет неверный
// формат или тег аутентификации не совпадает.
var ErrMGMOpen = errors.New("kuznec: MGM authentication failed")

// TagSizeError возвращается функцией NewMGM, когда запрошенный размер тега
// находится вне диапазона, допускаемого RFC 9058.
type TagSizeError int

func (e TagSizeError) Error() string {
	return "kuznec: invalid MGM tag size " + strconv.Itoa(int(e)) +
		" bytes (must be between 4 and the block size)"
}

// mgm реализует многочленный режим Галуа (Multilinear Galois Mode, MGM)
// из RFC 9058 (ГОСТ 34.13-2018, изменение N 1; Р 1323565.1.026-2019).
type mgm struct {
	block     cipher.Block
	blockSize int
	tagSize   int
	workers   int // см. workersFor; 0 - последовательный режим
}

// mulXor вычисляет dst ^= x*y в GF(2^n) для настроенного размера блока.
func (m *mgm) mulXor(dst, x, y []byte) {
	if m.blockSize == 8 {
		mul64Xor(dst, x, y)
	} else {
		mul128Xor(dst, x, y)
	}
}

// NewMGM возвращает cipher.AEAD, реализующий MGM с заданным блочным шифром
// и размером тега аутентификации в байтах. block должен иметь 64-битный или
// 128-битный блок; tagSize должен быть от 4 до размера блока.
//
// Nonce должен быть ровно BlockSize байт длиной, и его старший бит должен
// быть равен нулю. Это соответствует (n-1)-битному ICN из RFC 9058. Как и в
// любом AEAD, nonce никогда не должен повторно использоваться с тем же ключом.
func NewMGM(block cipher.Block, tagSize int) (cipher.AEAD, error) {
	if block == nil {
		return nil, errors.New("kuznec: NewMGM: nil block cipher")
	}
	n := block.BlockSize()
	if n != 8 && n != 16 {
		return nil, errors.New("kuznec: NewMGM: block size must be 64 or 128 bits")
	}
	if tagSize < 4 || tagSize > n {
		return nil, TagSizeError(tagSize)
	}

	return &mgm{
		block:     block,
		blockSize: n,
		tagSize:   tagSize,
	}, nil
}

// NonceSize возвращает требуемую длину nonce, равную размеру блока.
func (m *mgm) NonceSize() int { return m.blockSize }

// Overhead возвращает длину тега в байтах.
func (m *mgm) Overhead() int { return m.tagSize }

// maxBytes возвращает наибольшее допустимое значение |A|+|P| в байтах.
// RFC 9058 требует 0 < |A|+|P| < 2^{n/2} бит.
func (m *mgm) maxBytes() uint64 {
	return uint64(1) << uint(m.blockSize*4-3)
}

func (m *mgm) checkNonceSize(nonce []byte) {
	if len(nonce) != m.blockSize {
		panic("kuznec: MGM: nonce must be " + strconv.Itoa(m.blockSize) + " bytes")
	}
}

func (m *mgm) checkNonce(nonce []byte) {
	m.checkNonceSize(nonce)
	if nonce[0]&0x80 != 0 {
		panic("kuznec: MGM: nonce must have its high bit clear")
	}
}

func (m *mgm) checkSizesSeal(pLen, aLen int) {
	if pLen == 0 && aLen == 0 {
		panic("kuznec: MGM: plaintext and associated data must not both be empty")
	}
	max := m.maxBytes()
	if uint64(aLen) >= max || uint64(pLen) >= max ||
		uint64(aLen)+uint64(pLen) >= max {
		panic("kuznec: MGM: input too large")
	}
}

func (m *mgm) checkSizesOpen(pLen, aLen int) error {
	if pLen == 0 && aLen == 0 {
		return ErrMGMOpen
	}
	max := m.maxBytes()
	if uint64(aLen) >= max || uint64(pLen) >= max ||
		uint64(aLen)+uint64(pLen) >= max {
		return ErrMGMOpen
	}
	return nil
}

// Seal шифрует и аутентифицирует открытый текст, аутентифицирует
// дополнительные данные additionalData и добавляет результат (шифртекст,
// за которым следует тег) к dst. Возвращает расширенный срез.
func (m *mgm) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	m.checkNonce(nonce)
	m.checkSizesSeal(len(plaintext), len(additionalData))

	ret, out := sliceForAppend(dst, len(plaintext)+m.tagSize)
	ct := out[:len(plaintext)]
	tag := out[len(plaintext):]

	// copy ведёт себя как memmove, поэтому это также обрабатывает
	// перекрытие dst и открытого текста.
	copy(ct, plaintext)
	m.crypt(ct, nonce)
	m.auth(tag, ct, additionalData, nonce)
	return ret
}

// Open проверяет и расшифровывает шифртекст (шифртекст, за которым следует
// тег), аутентифицирует дополнительные данные additionalData и добавляет
// открытый текст к dst. Если тег неверен, Open возвращает ErrMGMOpen и
// оставляет dst без изменений.
func (m *mgm) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	m.checkNonceSize(nonce)
	// Старший бит nonce приходит вместе с сообщением, поэтому при расшифровании
	// это ошибка проверки, а не паника.
	if nonce[0]&0x80 != 0 || len(ciphertext) < m.tagSize {
		return nil, ErrMGMOpen
	}
	ct := ciphertext[:len(ciphertext)-m.tagSize]
	tag := ciphertext[len(ciphertext)-m.tagSize:]
	if err := m.checkSizesOpen(len(ct), len(additionalData)); err != nil {
		return nil, err
	}

	var want [16]byte
	m.auth(want[:m.tagSize], ct, additionalData, nonce)
	ok := subtle.ConstantTimeCompare(want[:m.tagSize], tag) == 1
	clear(want[:])
	if !ok { // ctcheck:public исход проверки тега возвращается вызывающему коду
		return nil, ErrMGMOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	copy(out, ct)
	m.crypt(out, nonce)
	return ret, nil
}

// crypt выполняет XOR данных на месте с ключевым потоком MGM в режиме счётчика.
func (m *mgm) crypt(data, nonce []byte) {
	if len(data) == 0 {
		return
	}
	n := m.blockSize
	var y, ks [16]byte
	defer clear(y[:])
	defer clear(ks[:])
	copy(y[:n], nonce)
	y[0] &= 0x7f
	m.block.Encrypt(y[:n], y[:n]) // Y_1 = E_K(0^1 || ICN)

	// Целые блоки: ks_i = E_K(Y_i), Y_{i+1} = incr_r(Y_i). Счётчик - правая
	// половина Y; ctrXORParallel продвигает y дальше использованных блоков.
	if nb := len(data) / n; nb > 0 {
		ctrXORParallel(m.block, y[:n], n/2, data[:nb*n], data[:nb*n], m.workers, grainForMGMStream(m.block), true)
		data = data[nb*n:]
	}
	if len(data) > 0 {
		m.block.Encrypt(ks[:n], y[:n])
		for i := range data {
			data[i] ^= ks[i]
		}
	}
}

// auth вычисляет тег MGM по ct и ad и записывает первые tagSize байт в tag.
func (m *mgm) auth(tag, ct, ad, nonce []byte) {
	n := m.blockSize
	aBits := uint64(len(ad)) * 8
	cBits := uint64(len(ct)) * 8

	var z, h, sum, padded, lens, t [16]byte
	defer func() {
		clear(z[:])
		clear(h[:])
		clear(sum[:])
		clear(padded[:])
		clear(t[:])
	}()

	copy(z[:n], nonce)
	z[0] |= 0x80
	m.block.Encrypt(z[:n], z[:n]) // Z_1 = E_K(1^1 || ICN)

	nb := len(ad) / n
	m.macBlocks(z[:n], sum[:n], ad[:nb*n]) // H_i = E_K(Z_i), Z_{i+1} = incr_l(Z_i)
	ad = ad[nb*n:]
	if len(ad) > 0 {
		clear(padded[:n])
		copy(padded[:n], ad)
		m.block.Encrypt(h[:n], z[:n])
		m.mulXor(sum[:n], h[:n], padded[:n])
		incCounterCT(z[:n/2])
	}

	nb = len(ct) / n
	m.macBlocks(z[:n], sum[:n], ct[:nb*n])
	ct = ct[nb*n:]
	if len(ct) > 0 {
		clear(padded[:n])
		copy(padded[:n], ct)
		m.block.Encrypt(h[:n], z[:n])
		m.mulXor(sum[:n], h[:n], padded[:n])
		incCounterCT(z[:n/2])
	}

	m.block.Encrypt(h[:n], z[:n]) // H_{h+q+1} = E_K(Z_{h+q+1})
	putBigEndian(lens[:n/2], aBits)
	putBigEndian(lens[n/2:n], cBits)
	m.mulXor(sum[:n], h[:n], lens[:n])
	m.block.Encrypt(t[:n], sum[:n])
	copy(tag, t[:m.tagSize])
}

// macBlocks добавляет целые блоки данных в sum: для каждого блока он
// прибавляет H_i * data_i, где H_i = E_K(Z_i), а Z продвигается с помощью
// incr_l (левая половина Z является счётчиком). z продвигается дальше
// использованных блоков.
//
// Слагаемые независимы друг от друга, поэтому шифрование значений Z
// выполняется пакетами, а большие входные данные разделяются между
// горутинами; каждая часть начинается со своего Z, а частичные суммы
// складываются с помощью XOR.
func (m *mgm) macBlocks(z, sum, data []byte) {
	n := m.blockSize
	nb := len(data) / n
	if nb == 0 {
		return
	}
	parts := workersFor(m.workers, len(data), grainForMGM(m.block))
	if parts <= 1 {
		var part [16]byte
		m.macRange(z, data, 0, nb, part[:n])
		subtle.XORBytes(sum[:n], sum[:n], part[:n])
		clear(part[:])
	} else {
		partial := make([][16]byte, parts)
		runParallel(parts, func(p int) {
			lo, hi := partRange(nb, parts, p)
			m.macRange(z, data, lo, hi, partial[p][:n])
		})
		for p := range partial {
			subtle.XORBytes(sum[:n], sum[:n], partial[p][:n])
			clear(partial[p][:])
		}
	}
	addCounterCT(z[:n/2], uint64(nb))
}

// macRange добавляет H_i * data_i для блоков lo..hi-1 данных в acc, где Z_i -
// это z, продвинутый на lo. Она не изменяет z.
func (m *mgm) macRange(z, data []byte, lo, hi int, acc []byte) {
	n := m.blockSize
	var lz [16]byte
	sc := getScratch()
	defer putScratch(sc)
	defer clear(lz[:])
	copy(lz[:n], z)
	addCounterCT(lz[:n/2], uint64(lo))
	for i := lo; i < hi; {
		cnt := hi - i
		if cnt > batchBlocks {
			cnt = batchBlocks
		}
		hs := sc[:cnt*n]
		for j := 0; j < cnt; j++ {
			copy(hs[j*n:], lz[:n])
			incCounterCT(lz[:n/2])
		}
		encryptBlocks(m.block, hs, hs)
		for j := 0; j < cnt; j++ {
			m.mulXor(acc, hs[j*n:(j+1)*n], data[(i+j)*n:(i+j+1)*n])
		}
		i += cnt
	}
}

// mul128Xor вычисляет dst ^= x*y в GF(2^128) по модулю
// w^128 + w^7 + w^2 + w + 1.
func mul128Xor(dst, x, y []byte) {
	xhi := binary.BigEndian.Uint64(x[:8])
	xlo := binary.BigEndian.Uint64(x[8:16])
	yhi := binary.BigEndian.Uint64(y[:8])
	ylo := binary.BigEndian.Uint64(y[8:16])

	var zhi, zlo uint64
	ahi, alo := xhi, xlo
	// Младшие 64 бита y соответствуют степеням 0..63, старшие 64 бита -
	// степеням 64..127. a умножается на w на каждом шаге.
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((ylo >> uint(i)) & 1)
		zhi ^= ahi & mask
		zlo ^= alo & mask
		carry := ahi >> 63
		ahi = (ahi << 1) | (alo >> 63)
		alo = (alo << 1) ^ (0x87 & (0 - carry))
	}
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((yhi >> uint(i)) & 1)
		zhi ^= ahi & mask
		zlo ^= alo & mask
		carry := ahi >> 63
		ahi = (ahi << 1) | (alo >> 63)
		alo = (alo << 1) ^ (0x87 & (0 - carry))
	}

	binary.BigEndian.PutUint64(dst[:8], binary.BigEndian.Uint64(dst[:8])^zhi)
	binary.BigEndian.PutUint64(dst[8:16], binary.BigEndian.Uint64(dst[8:16])^zlo)
}

// mul64Xor вычисляет dst ^= x*y в GF(2^64) по модулю
// w^64 + w^4 + w^3 + w + 1.
func mul64Xor(dst, x, y []byte) {
	a := binary.BigEndian.Uint64(x)
	yv := binary.BigEndian.Uint64(y)
	var z uint64
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((yv >> uint(i)) & 1)
		z ^= a & mask
		carry := a >> 63
		a = (a << 1) ^ (0x1B & (0 - carry))
	}
	binary.BigEndian.PutUint64(dst, binary.BigEndian.Uint64(dst)^z)
}

// putBigEndian сохраняет v в b как целое число в порядке от старшего байта
// к младшему. len(b) должен быть не больше 8.
func putBigEndian(b []byte, v uint64) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

// sliceForAppend расширяет in на n байт и возвращает весь срез и новый
// хвост, по возможности повторно используя память in. Он повторяет
// вспомогательную функцию из реализаций AEAD пакета crypto/cipher.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
