package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strconv"
)

// ErrGCMACPKMOpen возвращается Open, когда шифртекст имеет неверный формат или
// тег аутентификации не совпадает.
var ErrGCMACPKMOpen = errors.New("kuznec: GCM-ACPKM authentication failed")

// gcmACPKM реализует режим аутентифицированного шифрования GCM-ACPKM из
// RFC 8645, раздел 6.2.3 (в ГОСТ 34.13 этого режима нет).
type gcmACPKM struct {
	newBlock      func([]byte) (cipher.Block, error)
	block         cipher.Block // K (K^1 для варианта Master): используется для H и E_K(ICB_0)
	key           []byte       // исходный ключ K (не используется вариантом Master)
	h             [32]byte     // подключ хеширования H = E_K(0^n), вычисляется один раз
	blockSize     int
	sectionBlocks int
	nonceSize     int
	tagSize       int
	workers       int // 0 - последовательный режим

	// master не nil для GCM-ACPKM-Master: тогда ключи секций берутся из вывода
	// ключей ACPKM-Master вместо цепочки ACPKM.
	master *gcmMasterParams
}

// gcmMasterParams хранит параметры ACPKM-Master экземпляра GCM-ACPKM-Master.
type gcmMasterParams struct {
	key  []byte // мастер-ключ K
	freq int    // частота мастер-ключа T* в байтах
}

// NewGCMACPKM возвращает cipher.AEAD, реализующий GCM-ACPKM с блочным шифром
// Kuznyechik. sectionSize - размер секции ACPKM N в байтах (в RFC 8645 он задан
// в битах) и должен быть положительным кратным BlockSize. Nonce (ICN) имеет
// длину 12 байт, а тег - 16 байт; для изменения этих параметров используйте
// NewGCMACPKMWith.
//
// Размер секции должен быть одинаковым с обеих сторон. NewGCMACPKM использует
// табличный NewCipher; чтобы использовать безтабличный шифр, вызовите
// NewGCMACPKMWith(NewCipherConstantTime, ...).
//
// Как и с любым AEAD, nonce никогда нельзя повторно использовать с одним и тем
// же ключом.
func NewGCMACPKM(key []byte, sectionSize int) (cipher.AEAD, error) {
	return NewGCMACPKMWith(NewCipher, key, sectionSize, 12, 16)
}

// NewGCMACPKMWith подобен NewGCMACPKM, но использует newBlock для создания
// блочных шифров. Он полезен для тестирования режима с другими 128-битными
// шифрами и для подключения NewCipherConstantTime.
//
// nonceSize - длина ICN в байтах. Для 128-битного блока RFC требует, чтобы
// инкрементируемая часть c = 8*(16-nonceSize) бит удовлетворяла 32 <= c <= 64,
// поэтому nonceSize должен быть от 8 до 12 байт. tagSize должен быть от 4 до 16
// байт.
func NewGCMACPKMWith(newBlock func([]byte) (cipher.Block, error), key []byte, sectionSize, nonceSize, tagSize int) (cipher.AEAD, error) {
	if newBlock == nil {
		return nil, errors.New("kuznec: NewGCMACPKMWith: nil block constructor")
	}
	if len(key) == 0 {
		return nil, errors.New("kuznec: NewGCMACPKM: empty key")
	}
	block, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	if block == nil {
		return nil, errors.New("kuznec: NewGCMACPKMWith: block constructor returned nil")
	}
	n := block.BlockSize()
	if err := checkGCMParams("NewGCMACPKM", n, sectionSize, nonceSize, tagSize); err != nil {
		return nil, err
	}
	a := &gcmACPKM{
		newBlock:      newBlock,
		block:         block,
		key:           append([]byte(nil), key...),
		blockSize:     n,
		sectionBlocks: sectionSize / n,
		nonceSize:     nonceSize,
		tagSize:       tagSize,
	}
	var zero [32]byte
	block.Encrypt(a.h[:n], zero[:n])
	return a, nil
}

// NonceSize возвращает требуемую длину nonce (ICN) в байтах.
// checkGCMParams проверяет параметры GCM-ACPKM и GCM-ACPKM-Master.
func checkGCMParams(name string, n, sectionSize, nonceSize, tagSize int) error {
	switch {
	case n != 16 && n != 32:
		return errors.New("kuznec: " + name + ": block size must be 128-bit or 256-bit")
	case sectionSize <= 0 || sectionSize%n != 0:
		return SectionSizeError(sectionSize)
	case nonceSize < n/2 || nonceSize > 3*n/4:
		return ICNError(nonceSize)
	case tagSize < 4 || tagSize > n:
		return TagSizeError(tagSize)
	}
	return nil
}

func (g *gcmACPKM) NonceSize() int { return g.nonceSize }

// Overhead возвращает длину тега в байтах.
func (g *gcmACPKM) Overhead() int { return g.tagSize }

func (g *gcmACPKM) checkNonce(nonce []byte) {
	if len(nonce) != g.nonceSize {
		panic("kuznec: GCM-ACPKM: nonce must be " + strconv.Itoa(g.nonceSize) + " bytes")
	}
}

// maxBytes возвращает наибольшую допустимую длину открытого текста. RFC 8645
// требует не более 2^{c-1}-2 блоков; битовый предел GCM гораздо больше для
// поддерживаемых размеров nonce, поэтому именно ограничение на число блоков
// имеет значение.
func (g *gcmACPKM) maxBytes() uint64 {
	c := g.blockSize*8 - g.nonceSize*8
	if c >= 60 {
		return uint64(1) << 61
	}
	return ((uint64(1) << (c - 1)) - 2) * uint64(g.blockSize)
}

func (g *gcmACPKM) checkSizesSeal(pLen, aLen int) {
	max := g.maxBytes()
	if uint64(aLen) >= max || uint64(pLen) >= max ||
		uint64(aLen)+uint64(pLen) >= max {
		panic("kuznec: GCM-ACPKM: input too large")
	}
}

func (g *gcmACPKM) checkSizesOpen(pLen, aLen int) error {
	max := g.maxBytes()
	if uint64(aLen) >= max || uint64(pLen) >= max ||
		uint64(aLen)+uint64(pLen) >= max {
		return ErrGCMACPKMOpen
	}
	return nil
}

// icb0 возвращает ICB_0 = ICN || 0^{c-1} || 1.
func (g *gcmACPKM) icb0(nonce []byte) []byte {
	icb0 := make([]byte, g.blockSize)
	copy(icb0, nonce)
	icb0[g.blockSize-1] = 1
	return icb0
}

// Seal шифрует и аутентифицирует открытый текст, аутентифицирует additionalData
// и добавляет результат (шифртекст, за которым следует тег) в dst. dst и
// plaintext должны перекрываться полностью или не перекрываться вовсе.
func (g *gcmACPKM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	g.checkNonce(nonce)
	g.checkSizesSeal(len(plaintext), len(additionalData))

	ret, out := sliceForAppend(dst, len(plaintext)+g.tagSize)
	ct := out[:len(plaintext)]
	icb0 := g.icb0(nonce)
	g.gctrTo(ct, icb0, plaintext)

	var tag [32]byte
	g.tagInto(&tag, icb0, additionalData, ct)
	copy(out[len(ct):], tag[:g.tagSize])
	clear(tag[:])
	return ret
}

// Open проверяет и расшифровывает шифртекст (шифртекст, за которым следует тег),
// аутентифицирует additionalData и добавляет открытый текст в dst. Если тег
// неверен, Open возвращает ErrGCMACPKMOpen и оставляет dst без изменений: до
// проверки тега ничего не расшифровывается.
func (g *gcmACPKM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	g.checkNonce(nonce)
	if len(ciphertext) < g.tagSize {
		return nil, ErrGCMACPKMOpen
	}
	ct := ciphertext[:len(ciphertext)-g.tagSize]
	tag := ciphertext[len(ciphertext)-g.tagSize:]
	if err := g.checkSizesOpen(len(ct), len(additionalData)); err != nil {
		return nil, err
	}

	icb0 := g.icb0(nonce)
	var want [32]byte
	g.tagInto(&want, icb0, additionalData, ct)
	ok := subtle.ConstantTimeCompare(want[:g.tagSize], tag) == 1
	clear(want[:])
	if !ok { // ctcheck:public исход проверки тега возвращается вызывающему коду
		return nil, ErrGCMACPKMOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	g.gctrTo(out, icb0, ct)
	return ret, nil
}

// tagInto вычисляет MSB_t(E_K(ICB_0) xor GHASH(A, C)) в первые tagSize байт out.
func (g *gcmACPKM) tagInto(out *[32]byte, icb0, ad, ct []byte) {
	var s [32]byte
	if g.blockSize == 16 {
		x := ghashWorkers(g.h[:16], ad, ct, g.workers)
		copy(s[:], x[:])
		clear(x[:])
	} else {
		s = ghash256(g.h[:], ad, ct)
	}
	g.block.Encrypt(out[:g.blockSize], icb0)
	subtle.XORBytes(out[:g.blockSize], out[:g.blockSize], s[:g.blockSize])
	clear(s[:])
}

// sections возвращает источник ключей секций для одного сообщения. Первая секция
// всегда использует g.block, которым источник не владеет.
func (g *gcmACPKM) sections() sectionSource {
	if g.master == nil {
		return newACPKMChain(g.newBlock, g.key, g.block, false)
	}
	kdf, err := g.newMasterKDF()
	if err != nil {
		panic(err)
	}
	return &masterChain{
		kdf:      kdf,
		newBlock: g.newBlock,
		keyLen:   len(g.master.key),
		first:    g.block,
	}
}

func (g *gcmACPKM) newMasterKDF() (*masterKDF, error) {
	block0, err := checkNewBlock(g.newBlock(g.master.key))
	if err != nil {
		return nil, err
	}
	kdf, err := newMasterKDF(block0, g.newBlock, g.master.key, g.master.freq, len(g.master.key))
	if err != nil {
		wipeBlock(block0)
		return nil, err
	}
	return kdf, nil
}

// gctr применяет GCTR: режим счётчика со счётчиком, инкрементируемым в его
// младших c битах, и повторным выводом ключа на каждой границе секции. Возвращает
// результат в новом срезе.
func (g *gcmACPKM) gctr(icb0, data []byte) []byte {
	out := make([]byte, len(data))
	g.gctrTo(out, icb0, data)
	return out
}

// gctrTo - это gctr, записывающий в out, который должен быть не короче len(data)
// и может быть тем же срезом, что и data. Он паникует, если ключ секции не может
// быть выведен.
func (g *gcmACPKM) gctrTo(out, icb0, data []byte) {
	if len(data) == 0 {
		return
	}
	src := g.sections()
	defer src.close()
	cursor := sectionCursor{src: src, sectionBlocks: g.sectionBlocks}

	// ctr всегда указывает на следующий блок: первый - Inc_c(ICB_0).
	ctr := append([]byte(nil), icb0...)
	incCounter(ctr[g.nonceSize:])
	var ks [32]byte
	defer clear(ks[:])
	// Целые блоки идут пачками, остаток - по одному блоку.
	start := 0
	if nb := len(data) / g.blockSize; nb >= 2 {
		start = nb * g.blockSize
		gr, parts := grainFor(g.block), 1
		if g.workers != 0 {
			parts = cursor.partsFor(g.workers, start, g.blockSize, gr)
		}
		if err := ctrSections(&cursor, ctr, g.nonceSize, out[:start], data[:start], parts, gr.chunk); err != nil {
			panic(err)
		}
	}
	for off := start; off < len(data); off += g.blockSize {
		block, err := cursor.cipher()
		if err != nil {
			panic(err)
		}
		block.Encrypt(ks[:g.blockSize], ctr)
		incCounter(ctr[g.nonceSize:])
		subtle.XORBytes(out[off:], data[off:], ks[:g.blockSize])
	}
}

// ghash вычисляет GHASH(A, C) в соответствии с определением GCM (RFC 8645, раздел 6.2.3).
func ghash(h, a, c []byte) [16]byte { return ghashWorkers(h, a, c, 0) }

func ghashWorkers(h, a, c []byte, workers int) [16]byte {
	var y [16]byte
	aLen, cLen := len(a), len(c)
	ghashParallelUpdate(&y, (*[16]byte)(h), a, workers)
	ghashParallelUpdate(&y, (*[16]byte)(h), c, workers)

	var lens [16]byte
	binary.BigEndian.PutUint64(lens[0:8], uint64(aLen)*8)
	binary.BigEndian.PutUint64(lens[8:16], uint64(cLen)*8)
	for i := 0; i < 16; i++ {
		y[i] ^= lens[i]
	}
	gcmMul(&y, &y, (*[16]byte)(h))
	return y
}

// ghashUpdate впитывает data в y, дополняя последний неполный блок нулями.
func ghashUpdate(y, h *[16]byte, data []byte) {
	for len(data) > 0 {
		n := subtle.XORBytes(y[:], y[:], data) // не больше len(y)
		gcmMul(y, y, h)
		data = data[n:]
	}
}

// gcmMul устанавливает dst = x*y в GF(2^128) по определению GCM: левый бит блока
// - коэффициент при x^0, а многочлен приведения -
// x^128 + x^7 + x^2 + x + 1.
func gcmMul(dst, x, y *[16]byte) {
	xhi := binary.BigEndian.Uint64(x[0:8])
	xlo := binary.BigEndian.Uint64(x[8:16])
	vhi := binary.BigEndian.Uint64(y[0:8])
	vlo := binary.BigEndian.Uint64(y[8:16])

	var zhi, zlo uint64
	step := func(bit uint64) {
		mask := uint64(0) - bit
		zhi ^= vhi & mask
		zlo ^= vlo & mask
		// Приведение выполняется с помощью маски, а не ветвления: V
		// выводится из секретного ключа хеширования H, поэтому ветвление по
		// его битам раскрыло бы H через время выполнения.
		carry := vlo & 1
		vlo = (vlo >> 1) | (vhi << 63)
		vhi >>= 1
		vhi ^= 0xe100000000000000 & (0 - carry)
	}
	for i := 0; i < 64; i++ {
		step((xhi >> (63 - uint(i))) & 1)
	}
	for i := 0; i < 64; i++ {
		step((xlo >> (63 - uint(i))) & 1)
	}
	binary.BigEndian.PutUint64(dst[0:8], zhi)
	binary.BigEndian.PutUint64(dst[8:16], zlo)
}
