package kuznec

import (
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
)

// Реализация «Магмы» по ГОСТ Р 34.12-2015, раздел 5: 64-битный блок,
// 256-битный ключ и 32 раунда сети Фейстеля.
//
// Обозначения стандарта:
//
//	a = a1||a0        a0, a1 из V_32; блок хранится big-endian, байты 0..3 -
//	                  это a1, байты 4..7 - a0
//	t                 восемь 4-битных S-блоков pi_0..pi_7; pi_i применяется к
//	                  i-му полубайту с младшего конца
//	g[k](a)           rotl11(t(a + k mod 2^32))
//	G[k](a1, a0)      (a0, g[k](a0) xor a1)
//	G*[k](a1, a0)     (g[k](a0) xor a1) || a0

const (
	// MagmaBlockSize - размер блока Magma в байтах (64 бита).
	MagmaBlockSize = 8

	// MagmaKeySize - размер ключа Magma в байтах (256 бит).
	MagmaKeySize = 32

	// magmaRounds - число раундов и раундовых ключей K_1..K_32.
	magmaRounds = 32
)

// magmaSBox хранит замены pi'_0..pi'_7 из раздела 5.1.1.
var magmaSBox = [8][16]byte{
	{12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1},
	{6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15},
	{11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0},
	{12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11},
	{7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12},
	{5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0},
	{8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7},
	{1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2},
}

// magmaByteTab[p][v] - это t, применённое к байту v на позиции p
// (p = 0 - младший байт 32-битного слова), уже сдвинутое на место. Младший
// полубайт v проходит через pi_{2p}, старший - через pi_{2p+1}. Таблицы
// строятся один раз при запуске программы и содержат только открытые
// константы.
var magmaByteTab = buildMagmaByteTab()

func buildMagmaByteTab() (tab [4][256]uint32) {
	for p := 0; p < 4; p++ {
		for v := 0; v < 256; v++ {
			lo := uint32(magmaSBox[2*p][v&15])
			hi := uint32(magmaSBox[2*p+1][v>>4])
			tab[p][v] = (hi<<4 | lo) << (8 * uint(p))
		}
	}
	return tab
}

// magmaCoef[m] - коэффициенты монома m (битовая маска по четырём входным
// битам) в алгебраической нормальной форме всех S-блоков сразу: бит 4i+o
// установлен, если моном входит в выходной бит o функции pi_i. Используется
// безтабличным вариантом и содержит только открытые константы.
var magmaCoef = buildMagmaCoef()

func buildMagmaCoef() (coef [16]uint32) {
	for i := 0; i < 8; i++ {
		for o := 0; o < 4; o++ {
			var a [16]uint8
			for x := 0; x < 16; x++ {
				a[x] = (magmaSBox[i][x] >> uint(o)) & 1
			}
			for bit := 1; bit < 16; bit <<= 1 {
				for m := 0; m < 16; m++ {
					if m&bit != 0 {
						a[m] ^= a[m^bit]
					}
				}
			}
			for m, c := range a {
				coef[m] |= uint32(c) << uint(4*i+o)
			}
		}
	}
	return coef
}

// magmaT применяет t с помощью таблиц поиска (шаблон обращения к памяти
// зависит от данных).
func magmaT(x uint32) uint32 {
	return magmaByteTab[0][byte(x)] |
		magmaByteTab[1][byte(x>>8)] |
		magmaByteTab[2][byte(x>>16)] |
		magmaByteTab[3][byte(x>>24)]
}

// magmaNibble растягивает младший бит каждой тетрады на всю тетраду.
func magmaNibble(x uint32) uint32 {
	x &= 0x11111111
	x |= x << 1
	return x | x<<2
}

// magmaTCT вычисляет t без таблиц. Все восемь S-блоков считаются сразу: по
// дорожке на тетраду. Для каждого из 16 мономов значение на всех дорожках
// маскируется коэффициентами magmaCoef. Объём работы не зависит от x, а
// обращения к памяти идут по открытым индексам.
func magmaTCT(x uint32) uint32 {
	a, b := magmaNibble(x), magmaNibble(x>>1)
	c, d := magmaNibble(x>>2), magmaNibble(x>>3)
	ab, ac, bc := a&b, a&c, b&c
	ad, bd, cd := a&d, b&d, c&d
	abc := ab & c
	k := &magmaCoef
	return k[0] ^ a&k[1] ^ b&k[2] ^ ab&k[3] ^
		c&k[4] ^ ac&k[5] ^ bc&k[6] ^ abc&k[7] ^
		d&k[8] ^ ad&k[9] ^ bd&k[10] ^ ab&d&k[11] ^
		cd&k[12] ^ ac&d&k[13] ^ bc&d&k[14] ^ abc&d&k[15]
}

// magma - экземпляр Magma, привязанный к ключу. После создания он неизменяем.
type magma struct {
	ks [magmaRounds]uint32 // K_1..K_32
	rk [magmaRounds]uint32 // K_32..K_1, порядок для расшифрования (пакетные пути)
	ct bool                // использовать безтабличное вычисление S-блоков
}

// newMagma разворачивает ключ, как описано в разделе 5.3.
func newMagma(key []byte, ct bool) (*magma, error) {
	if len(key) != MagmaKeySize {
		return nil, KeySizeError(len(key))
	}
	c := &magma{ct: ct}
	c.rekey(key)
	return c, nil
}

// rekey разворачивает ключ длиной MagmaKeySize в существующем объекте.
func (c *magma) rekey(key []byte) {
	var k [8]uint32
	for i := range k {
		k[i] = binary.BigEndian.Uint32(key[4*i:])
	}
	for i := 0; i < 24; i++ { // K_1..K_24: K_1..K_8 трижды
		c.ks[i] = k[i%8]
	}
	for i := 24; i < magmaRounds; i++ { // K_25..K_32: K_8..K_1
		c.ks[i] = k[31-i]
	}
	for i := range c.rk {
		c.rk[i] = c.ks[magmaRounds-1-i]
	}
}

// NewMagma создаёт шифр Magma (ГОСТ Р 34.12-2015, раздел 5) для заданного
// ключа, длина которого должна быть ровно MagmaKeySize байт. Возвращаемый
// cipher.Block имеет размер блока MagmaBlockSize и безопасен при конкурентном
// использовании.
//
// NewMagma использует байтовые таблицы поиска с индексацией по секретным
// данным и поэтому не защищён от атак по времени через кэш; см.
// NewMagmaConstantTime.
//
// Magma работает со всеми режимами этого пакета, принимающими 64-битные
// блоки: ECB, CBC, CFB, OFB, CTR, MAC и MGM, а также с режимами ACPKM через
// конструкторы *With.
func NewMagma(key []byte) (cipher.Block, error) {
	c, err := newMagma(key, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// NewMagmaConstantTime подобен NewMagma, но вычисляет S-блоки как булевы
// полиномы вместо обращения к таблицам, поэтому ни один массив не
// индексируется секретными данными. Он медленнее, чем NewMagma.
func NewMagmaConstantTime(key []byte) (cipher.Block, error) {
	c, err := newMagma(key, true)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// BlockSize возвращает MagmaBlockSize.
func (c *magma) BlockSize() int { return MagmaBlockSize }

// wipe уничтожает расписание ключей; см. kuznechik.wipe.
func (c *magma) wipe() { *c = magma{} }

// g вычисляет g[k](a) = rotl11(t(a + k mod 2^32)).
func (c *magma) g(a, k uint32) uint32 {
	if c.ct {
		return bits.RotateLeft32(magmaTCT(a+k), 11)
	}
	return bits.RotateLeft32(magmaT(a+k), 11)
}

// Encrypt шифрует первый блок из src в dst. Паникует, если src или dst короче
// MagmaBlockSize. dst и src могут быть одним и тем же срезом.
func (c *magma) Encrypt(dst, src []byte) {
	checkMagmaBuffers(dst, src)
	a1 := binary.BigEndian.Uint32(src[0:4])
	a0 := binary.BigEndian.Uint32(src[4:8])

	// G[K_1] ... G[K_31], затем G*[K_32].
	for i := 0; i < magmaRounds-1; i++ {
		a1, a0 = a0, c.g(a0, c.ks[i])^a1
	}
	a1 = c.g(a0, c.ks[magmaRounds-1]) ^ a1

	binary.BigEndian.PutUint32(dst[0:4], a1)
	binary.BigEndian.PutUint32(dst[4:8], a0)
}

// Decrypt расшифровывает первый блок из src в dst. Паникует, если src или dst
// короче MagmaBlockSize. dst и src могут быть одним и тем же срезом.
func (c *magma) Decrypt(dst, src []byte) {
	checkMagmaBuffers(dst, src)
	a1 := binary.BigEndian.Uint32(src[0:4])
	a0 := binary.BigEndian.Uint32(src[4:8])

	// G[K_32] ... G[K_2], затем G*[K_1].
	for i := magmaRounds - 1; i > 0; i-- {
		a1, a0 = a0, c.g(a0, c.ks[i])^a1
	}
	a1 = c.g(a0, c.ks[0]) ^ a1

	binary.BigEndian.PutUint32(dst[0:4], a1)
	binary.BigEndian.PutUint32(dst[4:8], a0)
}

// checkMagmaBuffers проверяет требования к длине из контракта cipher.Block.
// Как и в Kuznyechik, весь входной блок читается до записи любого выходного,
// поэтому работа на месте безопасна.
func checkMagmaBuffers(dst, src []byte) {
	if len(src) < MagmaBlockSize {
		panic("kuznec: Magma: input not full block")
	}
	if len(dst) < MagmaBlockSize {
		panic("kuznec: Magma: output not full block")
	}
}
