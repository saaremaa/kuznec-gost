package kuznec

import (
	"crypto/cipher"
	"math/bits"
	"sync"
)

// Безтабличная реализация «Кузнечика». S-блок вычисляется как булева схема в
// алгебраической нормальной форме, линейный слой - умножение на замаскированную
// двоичную матрицу. Секретные данные не используются как индексы массивов,
// поэтому реализация устойчива к атакам по времени доступа к кэшу, но работает
// медленнее табличной.
//
// Таблицы АНФ строятся один раз из открытой таблицы S-блока; при работе они
// читаются по фиксированным индексам.

// anfTables хранит алгебраическую нормальную форму S-блока и обратного к нему,
// а также константы расписания ключей. Инициализируется один раз.
var anfTables struct {
	once sync.Once

	// s[o] перечисляет мономы (в виде битовых масок) с ненулевым
	// коэффициентом в выходном бите o S-блока. Установленный бит i в маске
	// означает "включить входной бит i".
	s    [8][]uint16
	sInv [8][]uint16

	// lin и linInv - строки двоичных матриц L и L^-1: строка i - образ
	// единичного вектора с установленным битом i.
	lin    [128]block
	linInv [128]block

	consts [numConstants]block
}

// initANFTables строит представление S-блоков в алгебраической нормальной
// форме и открытые константы расписания ключей. Она не строит большие таблицы
// поиска, используемые табличным шифром.
func initANFTables() {
	anfTables.once.Do(buildANFTables)
}

func buildANFTables() {
	for o := 0; o < 8; o++ {
		var s, sInv [256]uint8
		for x := 0; x < 256; x++ {
			s[x] = (sBox[x] >> uint(o)) & 1
			sInv[x] = (sBoxInv[x] >> uint(o)) & 1
		}
		mobius(s[:])
		mobius(sInv[:])
		anfTables.s[o] = terms(s[:])
		anfTables.sInv[o] = terms(sInv[:])
	}

	// L и L^-1 линейны над GF(2), поэтому определяются образами 128
	// единичных векторов. Строки индексируются номером бита в порядке
	// big-endian: бит 0 - самый старший бит байта 0.
	for i := 0; i < 128; i++ {
		var v vec
		v[i/8] = 1 << uint(7-i%8)
		anfTables.lin[i] = blockFromVec(lTransformCT(v))
		anfTables.linInv[i] = blockFromVec(lInvTransformCT(v))
	}

	// C_i = L(Vec_128(i)), i = 1..32. Константы открыты, поэтому здесь
	// подходит обычное (не за постоянное время) линейное преобразование.
	for i := 1; i <= numConstants; i++ {
		var v vec
		v[BlockSize-1] = byte(i)
		anfTables.consts[i-1] = blockFromVec(lTransform(v))
	}
}

// terms собирает индексы m, для которых a[m] не равен нулю.
func terms(a []uint8) []uint16 {
	out := make([]uint16, 0, 256)
	for m, c := range a {
		if c != 0 {
			out = append(out, uint16(m))
		}
	}
	return out
}

// mobius преобразует таблицу истинности булевой функции восьми переменных в
// её алгебраическую нормальную форму на месте. После преобразования a[m] -
// коэффициент монома, являющегося произведением переменных из m.
func mobius(a []uint8) {
	for i := 0; i < 8; i++ {
		bit := 1 << uint(i)
		for m := 0; m < 256; m++ {
			if m&bit != 0 {
				a[m] ^= a[m^bit]
			}
		}
	}
}

// ctS применяет S-блок (Pi) к каждому байту x, используя битслайсовую схему
// в алгебраической нормальной форме. Реализация выполняет фиксированный объём
// работы независимо от значения x.
func ctS(x block) block { return ctSBox(x, &anfTables.s) }

// ctSInv применяет обратный S-блок (Pi^-1) к каждому байту x.
func ctSInv(x block) block { return ctSBox(x, &anfTables.sInv) }

func ctSBox(x block, anf *[8][]uint16) block {
	var in [BlockSize]byte
	x.store(in[:])

	// Транспонируем 16 байт в восемь 16-битных битовых плоскостей: бит j
	// плоскости plane[i] - бит i байта j.
	var planes [8]uint16
	for j := 0; j < BlockSize; j++ {
		for i := 0; i < 8; i++ {
			planes[i] |= uint16((in[j]>>uint(i))&1) << uint(j)
		}
	}

	// Вычисляем каждый моном один раз. prod[m] - побитовое И входных
	// плоскостей, выбранных m; моном 0 - пустое произведение, то есть все
	// единицы.
	var prod [256]uint16
	prod[0] = ^uint16(0)
	for m := 1; m < 256; m++ {
		low := m & -m
		i := bits.TrailingZeros(uint(low))
		prod[m] = prod[m^low] & planes[i]
	}

	// Суммируем мономы, входящие в АНФ каждого выходного бита. Списки
	// термов содержат только открытые константы, поэтому их длины и индексы
	// не зависят от входа.
	var out [8]uint16
	for o := 0; o < 8; o++ {
		var v uint16
		for _, m := range anf[o] {
			v ^= prod[m]
		}
		out[o] = v
	}

	// Транспонируем выходные плоскости обратно в байты.
	var outBytes [BlockSize]byte
	for j := 0; j < BlockSize; j++ {
		for i := 0; i < 8; i++ {
			outBytes[j] |= byte((out[i]>>uint(j))&1) << uint(i)
		}
	}
	return loadBlock(outBytes[:])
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
		out.hi ^= anfTables.lin[i].hi & mask
		out.lo ^= anfTables.lin[i].lo & mask
	}
	for i := 64; i < 128; i++ {
		mask := uint64(0) - ((x.lo >> uint(127-i)) & 1)
		out.hi ^= anfTables.lin[i].hi & mask
		out.lo ^= anfTables.lin[i].lo & mask
	}
	return out
}

// ctLInv применяет L^-1 к x.
func ctLInv(x block) block {
	var out block
	for i := 0; i < 64; i++ {
		mask := uint64(0) - ((x.hi >> uint(63-i)) & 1)
		out.hi ^= anfTables.linInv[i].hi & mask
		out.lo ^= anfTables.linInv[i].lo & mask
	}
	for i := 64; i < 128; i++ {
		mask := uint64(0) - ((x.lo >> uint(127-i)) & 1)
		out.hi ^= anfTables.linInv[i].hi & mask
		out.lo ^= anfTables.linInv[i].lo & mask
	}
	return out
}

// expandKeyCT - эквивалент expandKey за постоянное время.
func expandKeyCT(key []byte) (rk [numRoundKeys]block) {
	k1, k2 := loadBlock(key[:BlockSize]), loadBlock(key[BlockSize:])
	rk[0], rk[1] = k1, k2

	for i := 1; i <= 4; i++ {
		for j := 0; j < 8; j++ {
			c := anfTables.consts[8*(i-1)+j]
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
	initANFTables()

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
