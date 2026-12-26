package kuznec

import (
	"crypto/cipher"
	"sync"
)

// Безтабличная реализация «Кузнечика». S-блок вычисляется логической схемой
// (bitslice_gen.go), линейный слой - умножение на замаскированную
// двоичную матрицу. Секретные данные не используются как индексы массивов,
// поэтому реализация устойчива к атакам по времени доступа к кэшу, но работает
// медленнее табличной.
//
// Матрицы L и константы расписания строятся один раз; при работе они читаются
// по фиксированным индексам.

// ctTables хранит матрицы L и L^-1 и константы расписания ключей.
// Инициализируется один раз.
var ctTables struct {
	once sync.Once

	// lin и linInv - строки двоичных матриц L и L^-1: строка i - образ
	// единичного вектора с установленным битом i.
	lin    [128]block
	linInv [128]block

	consts [numConstants]block
}

// initCTTables строит матрицы L и открытые константы расписания ключей. Она не
// строит большие таблицы
// поиска, используемые табличным шифром.
func initCTTables() {
	ctTables.once.Do(buildCTTables)
}

func buildCTTables() {
	// L и L^-1 линейны над GF(2), поэтому определяются образами 128
	// единичных векторов. Строки индексируются номером бита в порядке
	// big-endian: бит 0 - самый старший бит байта 0.
	for i := 0; i < 128; i++ {
		var v vec
		v[i/8] = 1 << uint(7-i%8)
		ctTables.lin[i] = blockFromVec(lTransformCT(v))
		ctTables.linInv[i] = blockFromVec(lInvTransformCT(v))
	}

	// C_i = L(Vec_128(i)), i = 1..32. Константы открыты, поэтому здесь
	// подходит обычное (не за постоянное время) линейное преобразование.
	for i := 1; i <= numConstants; i++ {
		var v vec
		v[BlockSize-1] = byte(i)
		ctTables.consts[i-1] = blockFromVec(lTransform(v))
	}
}

// transpose8 транспонирует битовую матрицу 8x8, строки которой - байты x.
// Преобразование обратно самому себе.
func transpose8(x uint64) uint64 {
	t := (x ^ x>>7) & 0x00aa00aa00aa00aa
	x ^= t ^ t<<7
	t = (x ^ x>>14) & 0x0000cccc0000cccc
	x ^= t ^ t<<14
	t = (x ^ x>>28) & 0x00000000f0f0f0f0
	return x ^ t ^ t<<28
}

// bytePlanes раскладывает 16 байт x в восемь битовых плоскостей по 16
// дорожек: бит j плоскости i - бит i байта j (байты считаются с младшего конца
// lo, затем hi; подстановке порядок дорожек безразличен).
func bytePlanes(x block) (p [8]uint64) {
	lo, hi := transpose8(x.lo), transpose8(x.hi)
	for i := range p {
		p[i] = lo>>(8*i)&0xff | (hi>>(8*i)&0xff)<<8
	}
	return p
}

// fromBytePlanes обратна bytePlanes. Дорожки выше 16-й отбрасываются.
func fromBytePlanes(p *[8]uint64) block {
	var lo, hi uint64
	for i, v := range p {
		lo |= (v & 0xff) << (8 * i)
		hi |= (v >> 8 & 0xff) << (8 * i)
	}
	return block{hi: transpose8(hi), lo: transpose8(lo)}
}

// ctS применяет S-блок (Pi) к каждому байту x: все 16 байт проходят через
// схему bsSBox одновременно, по дорожке на байт.
func ctS(x block) block {
	p := bytePlanes(x)
	bsSBox(&p)
	return fromBytePlanes(&p)
}

// ctSInv применяет обратный S-блок (Pi^-1) к каждому байту x.
func ctSInv(x block) block {
	p := bytePlanes(x)
	bsSBoxInv(&p)
	return fromBytePlanes(&p)
}

// gfMulCT умножает x и y в GF(2^8) по модулю x^8+x^7+x^6+x+1 без ветвлений и
// обращений к памяти, зависящих от секретных данных.
func gfMulCT(x, y byte) byte {
	var z byte
	for i := 0; i < 8; i++ {
		mask := byte(0) - (y & 1) // 0x00 или 0xff
		z ^= x & mask

		hi := byte(0) - (x >> 7) // 0x00 или 0xff
		x = (x << 1) ^ (0xC3 & hi)
		y >>= 1
	}
	return z
}

// linCT - эквивалент lin без ветвлений.
func linCT(a *vec) byte {
	var s byte
	for i, c := range lCoeff {
		s ^= gfMulCT(a[i], c)
	}
	return s
}

// rTransformCT - эквивалент rTransform без ветвлений.
func rTransformCT(a vec) vec {
	var out vec
	out[0] = linCT(&a)
	copy(out[1:], a[:BlockSize-1])
	return out
}

// rInvTransformCT - эквивалент rInvTransform без ветвлений.
func rInvTransformCT(a vec) vec {
	var rot, out vec
	copy(rot[:], a[1:])
	rot[BlockSize-1] = a[0]
	copy(out[:], a[1:])
	out[BlockSize-1] = linCT(&rot)
	return out
}

// lTransformCT применяет L = R^16 без ветвлений, зависящих от секретных данных.
func lTransformCT(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rTransformCT(a)
	}
	return a
}

// lInvTransformCT применяет L^-1 = (R^-1)^16 без ветвлений, зависящих от
// секретных данных.
func lInvTransformCT(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rInvTransformCT(a)
	}
	return a
}

// ctL применяет L к x умножением x на двоичную матрицу L. Каждая строка
// выбирается маской, поэтому шаблон доступа не зависит от x.
func ctL(x block) block {
	var out block
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((x.hi >> uint(63-i)) & 1)
		out.hi ^= ctTables.lin[i].hi & mask
		out.lo ^= ctTables.lin[i].lo & mask
	}
	for i := 64; i < 128; i++ {
		mask := uint64(0) - ((x.lo >> uint(127-i)) & 1)
		out.hi ^= ctTables.lin[i].hi & mask
		out.lo ^= ctTables.lin[i].lo & mask
	}
	return out
}

// ctLInv применяет L^-1 к x.
func ctLInv(x block) block {
	var out block
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((x.hi >> uint(63-i)) & 1)
		out.hi ^= ctTables.linInv[i].hi & mask
		out.lo ^= ctTables.linInv[i].lo & mask
	}
	for i := 64; i < 128; i++ {
		mask := uint64(0) - ((x.lo >> uint(127-i)) & 1)
		out.hi ^= ctTables.linInv[i].hi & mask
		out.lo ^= ctTables.linInv[i].lo & mask
	}
	return out
}

// expandKeyCT - эквивалент expandKey за постоянное время.
func expandKeyCT(key []byte) (rk [numRoundKeys]block) {
	k1, k2 := loadBlock(key[:BlockSize]), loadBlock(key[BlockSize:])
	rk[0], rk[1] = k1, k2

	for i := 1; i <= 4; i++ {
		for j := 0; j < 8; j++ {
			c := ctTables.consts[8*(i-1)+j]
			k1, k2 = ctL(ctS(k1.xor(c))).xor(k2), k1
		}
		rk[2*i], rk[2*i+1] = k1, k2
	}
	return rk
}

// kuznechikCT - безтабличный экземпляр Kuznyechik, привязанный к ключу. После
// создания он неизменяем.
type kuznechikCT struct {
	enc [numRoundKeys]block
}

// NewCipherConstantTime создаёт безтабличный шифр Kuznyechik для заданного
// ключа, длина которого должна быть ровно KeySize байт. В отличие от NewCipher,
// возвращаемая реализация не индексирует таблицы секретными данными, поэтому
// шаблон доступа к памяти не зависит от ключа и открытого текста. Она медленнее
// NewCipher.
//
// Возвращаемый cipher.Block безопасен для одновременного использования.
func NewCipherConstantTime(key []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	initCTTables()

	c := new(kuznechikCT)
	c.enc = expandKeyCT(key)
	return c, nil
}

// NewCipherTableFree - псевдоним NewCipherConstantTime.
func NewCipherTableFree(key []byte) (cipher.Block, error) {
	return NewCipherConstantTime(key)
}

// BlockSize возвращает размер блока шифра, BlockSize.
func (c *kuznechikCT) BlockSize() int { return BlockSize }

// wipe уничтожает расписание ключей; см. kuznechik.wipe.
func (c *kuznechikCT) wipe() { *c = kuznechikCT{} }

// Encrypt шифрует первый блок src в dst. Паникует, если src или dst короче
// BlockSize. dst и src могут быть одним и тем же срезом.
func (c *kuznechikCT) Encrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.encryptBlock(loadBlock(src)).store(dst)
}

// Decrypt расшифровывает первый блок src в dst. Паникует, если src или dst
// короче BlockSize. dst и src могут быть одним и тем же срезом.
func (c *kuznechikCT) Decrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.decryptBlock(loadBlock(src)).store(dst)
}

// encryptBlock вычисляет X[K_10] LSX[K_9] ... LSX[K_1] (x).
func (c *kuznechikCT) encryptBlock(x block) block {
	for i := 0; i < numRoundKeys-1; i++ {
		x = ctL(ctS(x.xor(c.enc[i])))
	}
	return x.xor(c.enc[numRoundKeys-1])
}

// decryptBlock вычисляет X[K_1] S^-1 L^-1 X[K_2] ... S^-1 L^-1 X[K_10] (x).
func (c *kuznechikCT) decryptBlock(x block) block {
	x = x.xor(c.enc[numRoundKeys-1])
	for k := numRoundKeys - 1; k >= 2; k-- {
		x = ctSInv(ctLInv(x))
		x = x.xor(c.enc[k-1])
	}
	x = ctSInv(ctLInv(x))
	return x.xor(c.enc[0])
}
