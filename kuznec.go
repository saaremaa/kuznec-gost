// Пакет kuznec реализует блочные шифры ГОСТ Р 34.12-2015: «Кузнечик»
// (RFC 7801, блок 128 бит) и «Магму» (блок 64 бита). Оба используют ключ
// 256 бит.
//
// Шифр предоставляется через стандартный интерфейс crypto/cipher.Block, поэтому
// его можно сочетать с любым режимом работы из crypto/cipher:
//
//	block, err := kuznec.NewCipher(key) // len(key) == kuznec.KeySize
//	if err != nil {
//		// обработка ошибки
//	}
//	aead, err := cipher.NewGCM(block)
//	// aead.Seal(...), aead.Open(...)
//
// Шифры, возвращаемые NewCipher и NewCipherConstantTime, неизменяемы и
// безопасны для одновременного использования несколькими горутинами.
//
// «Магма» доступна через NewMagma и NewMagmaConstantTime (см. magma.go).
// Она тоже реализует crypto/cipher.Block с размером блока MagmaBlockSize и
// работает с режимами пакета, рассчитанными на 64-битный блок.
//
// NewCipher строит таблицы поиска и работает быстрее, но шаблон доступа к
// памяти в нём зависит от ключа. NewCipherConstantTime вычисляет S-блок как
// булеву схему в алгебраической нормальной форме и не использует секретные
// данные как индексы; он медленнее, но устойчив к атакам по времени доступа к
// кэшу.
//
// Кроме режимов из crypto/cipher, пакет реализует ГОСТ Р 34.13-2015: ECB,
// CBC, CFB, OFB, CTR, CTR-ACPKM, MGM, GCM-ACPKM и CMAC (NewMAC), а также
// варианты ACPKM-Master из RFC 8645 - CTR, GCM, CBC, CFB и OMAC. CBC, CFB и
// OFB принимают IV длиной в один или несколько блоков. ECB и CBC не добавляют
// дополнение; для этого есть PadZero, PadISO7816, PadAuto и UnpadISO7816.
//
// Для новых протоколов обычно достаточно NewGCMACPKM (блок 128 бит) или
// NewMGM (блоки 64 и 128 бит). Если нужна только конфиденциальность, подойдут
// NewCTR или NewCTRACPKM; для целостности добавьте NewMAC.
//
// Таблицы для NewCipher (объединённые S и L) занимают около 192 КиБ и
// строятся лениво при первом вызове. Байт 0 блока - самый старший (a_15),
// байт 15 - младший (a_0), как в стандарте и RFC 7801.
package kuznec

import (
	"crypto/cipher"
	"encoding/binary"
	"strconv"
	"sync"
)

const (
	// BlockSize - размер блока Kuznyechik в байтах (128 бит).
	BlockSize = 16

	// KeySize - размер ключа Kuznyechik в байтах (256 бит).
	KeySize = 32

	// numRoundKeys - количество раундовых ключей K_1..K_10.
	numRoundKeys = 10

	// numConstants - количество раундовых констант расписания ключей C_1..C_32.
	numConstants = 32
)

// KeySizeError возвращается NewCipher и NewCipherConstantTime, когда длина ключа
// не равна KeySize.
type KeySizeError int

func (k KeySizeError) Error() string {
	return "kuznec: invalid key size " + strconv.Itoa(int(k)) +
		" (must be " + strconv.Itoa(KeySize) + " bytes)"
}

// sBox - нелинейная биекция Pi' из ГОСТ Р 34.12-2015, раздел 4.1.
var sBox = [256]byte{
	0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16,
	0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
	0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA,
	0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
	0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21,
	0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
	0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0,
	0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
	0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB,
	0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
	0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12,
	0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
	0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7,
	0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
	0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E,
	0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
	0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9,
	0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
	0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC,
	0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
	0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44,
	0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
	0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F,
	0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
	0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7,
	0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
	0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE,
	0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
	0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B,
	0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
	0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0,
	0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6,
}

// sBoxInv - обратная к sBox (Pi^-1').
var sBoxInv = invertSBox(&sBox)

func invertSBox(s *[256]byte) (inv [256]byte) {
	for i, v := range s {
		inv[v] = byte(i)
	}
	return inv
}

// lCoeff хранит коэффициенты линейной функции l из стандарта (раздел 4.2):
// lCoeff[i] умножает байт i блока, где байт 0 - это a_15.
var lCoeff = [BlockSize]byte{
	148, 32, 133, 16, 194, 192, 1, 251,
	1, 192, 194, 16, 133, 32, 148, 1,
}

// gfMul умножает x и y в GF(2^8), определённом полиномом
// p(x) = x^8 + x^7 + x^6 + x + 1 (0x1C3).
func gfMul(x, y byte) byte {
	var z byte
	for ; y != 0; y >>= 1 {
		if y&1 != 0 {
			z ^= x
		}
		hi := x & 0x80
		x <<= 1
		if hi != 0 {
			x ^= 0xC3 // младший байт p(x)
		}
	}
	return z
}

// vec - 128-битное значение в порядке байтов стандарта (vec[0] - это a_15).
type vec [BlockSize]byte

// lin вычисляет линейную функцию l(a_15, ..., a_0).
func lin(a *vec) byte {
	var s byte
	for i, c := range lCoeff {
		s ^= gfMul(a[i], c)
	}
	return s
}

// rTransform применяет R(a_15||...||a_0) = l(a_15,...,a_0)||a_15||...||a_1.
func rTransform(a vec) vec {
	var out vec
	out[0] = lin(&a)
	copy(out[1:], a[:BlockSize-1])
	return out
}

// rInvTransform применяет R^-1(a_15||...||a_0) =
// a_14||...||a_0||l(a_14,...,a_0,a_15).
func rInvTransform(a vec) vec {
	var rot, out vec
	copy(rot[:], a[1:])
	rot[BlockSize-1] = a[0]
	copy(out[:], a[1:])
	out[BlockSize-1] = lin(&rot)
	return out
}

// lTransform применяет L = R^16.
func lTransform(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rTransform(a)
	}
	return a
}

// lInvTransform применяет L^-1 = (R^-1)^16.
func lInvTransform(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rInvTransform(a)
	}
	return a
}

// block - 128-битное значение, хранящееся в виде двух 64-битных половин в
// порядке от старшего байта: hi - байты 0..7, а lo - байты 8..15 байтового
// представления.
type block struct{ hi, lo uint64 }

func loadBlock(b []byte) block {
	return block{
		hi: binary.BigEndian.Uint64(b[0:8]),
		lo: binary.BigEndian.Uint64(b[8:16]),
	}
}

func (x block) store(b []byte) {
	binary.BigEndian.PutUint64(b[0:8], x.hi)
	binary.BigEndian.PutUint64(b[8:16], x.lo)
}

func (x block) xor(y block) block {
	return block{x.hi ^ y.hi, x.lo ^ y.lo}
}

func blockFromVec(v vec) block { return loadBlock(v[:]) }

// table - таблица поиска для каждой байтовой позиции: table[j][v] - вклад
// значения v в байтовой позиции j в результат 128-битного преобразования.
type table [BlockSize][256]block

// lookup вычисляет табличное преобразование x, выполняя XOR вкладов всех
// 16 байтов x.
func (t *table) lookup(x block) block {
	var r block
	for j := 0; j < 8; j++ {
		e := &t[j][byte(x.hi>>(56-8*uint(j)))]
		r.hi ^= e.hi
		r.lo ^= e.lo
	}
	for j := 8; j < BlockSize; j++ {
		e := &t[j][byte(x.lo>>(56-8*uint(j-8)))]
		r.hi ^= e.hi
		r.lo ^= e.lo
	}
	return r
}

// tables хранит предвычисленные таблицы преобразований и раундовые константы.
// Они записываются один раз под once и после этого доступны только для чтения.
var tables struct {
	once sync.Once

	ls     table // v в позиции j -> L(S(v))
	lInv   table // v в позиции j -> L^-1(v)
	sInvL  table // v в позиции j -> L^-1(S^-1(v))
	consts [numConstants]block
}

// initTables строит таблицы поиска и константы расписания ключей. Функция
// идемпотентна и безопасна для одновременного использования.
func initTables() {
	tables.once.Do(buildTables)
}

func buildTables() {
	// L и L^-1 линейны над GF(2^8), поэтому образ значения v в байтовой
	// позиции j равен v, умноженному (побайтово) на образ единичного вектора
	// с 1 в позиции j.
	for j := 0; j < BlockSize; j++ {
		var unit vec
		unit[j] = 1
		col, colInv := lTransform(unit), lInvTransform(unit)

		for v := 0; v < 256; v++ {
			tables.ls[j][v] = scale(col, sBox[v])
			tables.lInv[j][v] = scale(colInv, byte(v))
			tables.sInvL[j][v] = scale(colInv, sBoxInv[v])
		}
	}

	// C_i = L(Vec_128(i)), i = 1..32.
	for i := 1; i <= numConstants; i++ {
		var v vec
		v[BlockSize-1] = byte(i)
		tables.consts[i-1] = blockFromVec(lTransform(v))
	}
}

// scale умножает каждый байт v на k в GF(2^8).
func scale(v vec, k byte) block {
	var out vec
	for i, b := range v {
		out[i] = gfMul(b, k)
	}
	return blockFromVec(out)
}

// invS применяет S^-1 (побайтово Pi^-1) к x.
func invS(x block) block {
	var v vec
	x.store(v[:])
	for i, b := range v {
		v[i] = sBoxInv[b]
	}
	return blockFromVec(v)
}

// expandKey выводит раундовые ключи K_1..K_10 (возвращаются с нулевой
// индексацией) из 256-битного ключа с помощью расписания ключей на основе сети
// Фейстеля из раздела 4.4.
func expandKey(key []byte) (rk [numRoundKeys]block) {
	k1, k2 := loadBlock(key[:BlockSize]), loadBlock(key[BlockSize:])
	rk[0], rk[1] = k1, k2

	for i := 1; i <= 4; i++ {
		// Восемь раундов Фейстеля F[C_j](a1, a0) = (LSX[C_j](a1) xor a0, a1).
		for j := 0; j < 8; j++ {
			c := tables.consts[8*(i-1)+j]
			k1, k2 = tables.ls.lookup(k1.xor(c)).xor(k2), k1
		}
		rk[2*i], rk[2*i+1] = k1, k2
	}
	return rk
}

// kuznechik - экземпляр Kuznyechik, привязанный к ключу. Он неизменяем после
// создания.
type kuznechik struct {
	enc [numRoundKeys]block // K_1..K_10
	dec [numRoundKeys]block // K_1, затем L^-1(K_2..K_10)
}

// NewCipher создаёт шифр Kuznyechik для заданного ключа, длина которого должна
// быть ровно KeySize байт. Возвращаемый cipher.Block безопасен для
// одновременного использования.
func NewCipher(key []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	initTables()

	c := new(kuznechik)
	c.enc = expandKey(key)

	// Расшифрование вносит L^-1 в раундовые ключи (L^-1 линейна), что позволяет
	// каждому раунду расшифрования использовать одну объединённую таблицу
	// S^-1/L^-1. K_1 остаётся как есть: он применяется после последнего
	// обратного S.
	c.dec[0] = c.enc[0]
	for i := 1; i < numRoundKeys; i++ {
		c.dec[i] = tables.lInv.lookup(c.enc[i])
	}
	return c, nil
}

// BlockSize возвращает размер блока шифра, BlockSize.
func (c *kuznechik) BlockSize() int { return BlockSize }

// wipe уничтожает расписание ключей. Она вызывается режимами с перешифровкой
// ключа только для созданных ими шифров и никогда для переданного вызывающему
// шифра: уничтоженный шифр нельзя использовать повторно.
func (c *kuznechik) wipe() { *c = kuznechik{} }

// Encrypt шифрует первый блок из src в dst. Она вызывает панику, если src или
// dst короче BlockSize. dst и src могут быть одним и тем же срезом.
func (c *kuznechik) Encrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.encryptBlock(loadBlock(src)).store(dst)
}

// Decrypt расшифровывает первый блок из src в dst. Она вызывает панику, если
// src или dst короче BlockSize. dst и src могут быть одним и тем же срезом.
func (c *kuznechik) Decrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.decryptBlock(loadBlock(src)).store(dst)
}

// encryptBlock вычисляет X[K_10] LSX[K_9] ... LSX[K_1] (x).
func (c *kuznechik) encryptBlock(x block) block {
	for i := 0; i < numRoundKeys-1; i++ {
		x = tables.ls.lookup(x.xor(c.enc[i]))
	}
	return x.xor(c.enc[numRoundKeys-1])
}

// decryptBlock вычисляет X[K_1] S^-1 L^-1 X[K_2] ... S^-1 L^-1 X[K_10] (x),
// переорганизованно так, что каждый раунд состоит из одного XOR и одного
// табличного поиска: начальный L^-1 применяется сначала, обратный L каждого
// раундового ключа применён заранее (c.dec), а S^-1 с последующим L^-1
// следующего раунда объединены в одну таблицу.
func (c *kuznechik) decryptBlock(x block) block {
	x = tables.lInv.lookup(x)
	for i := numRoundKeys - 1; i >= 2; i-- {
		x = tables.sInvL.lookup(x.xor(c.dec[i]))
	}
	x = invS(x.xor(c.dec[1]))
	return x.xor(c.dec[0])
}

// checkBuffers проверяет требования к длине из контракта cipher.Block.
// Пересечение буферов проверять не нужно: Encrypt и Decrypt читают весь
// входной блок до записи выходных данных, поэтому работа на месте всегда
// безопасна.
func checkBuffers(dst, src []byte) {
	if len(src) < BlockSize {
		panic("kuznec: input not full block")
	}
	if len(dst) < BlockSize {
		panic("kuznec: output not full block")
	}
}
