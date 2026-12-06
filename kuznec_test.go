package kuznec

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// Тестовые векторы: RFC 7801 (ГОСТ Р 34.12-2015), раздел 5, с проверенными
// исправлениями.
// ---------------------------------------------------------------------------

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

var (
	rfcKey    = mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	rfcPlain  = mustHex("1122334455667700ffeeddccbbaa9988")
	rfcCipher = mustHex("7f679d90bebc24305a468d42b9d4edcd")
)

// Pi' и Pi^-1' в том виде, как они приведены в RFC 7801, раздел 4.1 (в десятичном виде).
var rfcPi = [256]byte{
	252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
	233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
	249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
	5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
	235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
	181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
	21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
	50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
	223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
	224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
	167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
	173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
	7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
	225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
	32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
	89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
}

var rfcPiInv = [256]byte{
	165, 45, 50, 143, 14, 48, 56, 192, 84, 230, 158, 57, 85, 126, 82, 145,
	100, 3, 87, 90, 28, 96, 7, 24, 33, 114, 168, 209, 41, 198, 164, 63,
	224, 39, 141, 12, 130, 234, 174, 180, 154, 99, 73, 229, 66, 228, 21, 183,
	200, 6, 112, 157, 65, 117, 25, 201, 170, 252, 77, 191, 42, 115, 132, 213,
	195, 175, 43, 134, 167, 177, 178, 91, 70, 211, 159, 253, 212, 15, 156, 47,
	155, 67, 239, 217, 121, 182, 83, 127, 193, 240, 35, 231, 37, 94, 181, 30,
	162, 223, 166, 254, 172, 34, 249, 226, 74, 188, 53, 202, 238, 120, 5, 107,
	81, 225, 89, 163, 242, 113, 86, 17, 106, 137, 148, 101, 140, 187, 119, 60,
	123, 40, 171, 210, 49, 222, 196, 95, 204, 207, 118, 44, 184, 216, 46, 54,
	219, 105, 179, 20, 149, 190, 98, 161, 59, 22, 102, 233, 92, 108, 109, 173,
	55, 97, 75, 185, 227, 186, 241, 160, 133, 131, 218, 71, 197, 176, 51, 250,
	150, 111, 110, 194, 246, 80, 255, 93, 169, 142, 23, 27, 151, 125, 236, 88,
	247, 31, 251, 124, 9, 13, 122, 103, 69, 135, 220, 232, 79, 29, 78, 4,
	235, 248, 243, 62, 61, 189, 138, 136, 221, 205, 11, 19, 152, 2, 147, 128,
	144, 208, 36, 52, 203, 237, 244, 206, 153, 16, 68, 64, 146, 58, 1, 38,
	18, 26, 72, 104, 245, 129, 139, 199, 214, 32, 10, 8, 0, 76, 215, 116,
}

// RFC 7801, раздел 5.1: S, применённое четыре раза.
var rfcSChain = []string{
	"ffeeddccbbaa99881122334455667700",
	"b66cd8887d38e8d77765aeea0c9a7efc",
	"559d8dd7bd06cbfe7e7b262523280d39",
	"0c3322fed531e4630d80ef5c5a81c50b",
	"23ae65633f842d29c5df529c13f5acda",
}

// RFC 7801, раздел 5.2: R, применённое четыре раза.
var rfcRChain = []string{
	"00000000000000000000000000000100",
	"94000000000000000000000000000001",
	"a5940000000000000000000000000000",
	"64a59400000000000000000000000000",
	"0d64a594000000000000000000000000",
}

// RFC 7801, раздел 5.3: L, применённое четыре раза.
var rfcLChain = []string{
	"64a59400000000000000000000000000",
	"d456584dd0e3e84cc3166e4b7fa2890d",
	"79d26221b87b584cd42fbc4ffea5de9a",
	"0e93691a0cfc60408b7b68f66b513c13",
	"e6a8094fee0aa204fd97bcb0b44b8580",
}

// RFC 7801, раздел 5.4: константы C_1..C_8.
var rfcConsts = []string{
	"6ea276726c487ab85d27bd10dd849401",
	"dc87ece4d890f4b3ba4eb92079cbeb02",
	"b2259a96b4d88e0be7690430a44f7f03",
	"7bcd1b0b73e32ba5b79cb140f2551504",
	"156f6d791fab511deabb0c502fd18105",
	"a74af7efab73df160dd208608b9efe06",
	"c9e8819dc73ba5ae50f5b570561a6a07",
	"f6593616e6055689adfba18027aa2a08",
}

// RFC 7801, раздел 5.4: раундовые ключи K_1..K_10.
var rfcRoundKeys = []string{
	"8899aabbccddeeff0011223344556677",
	"fedcba98765432100123456789abcdef",
	"db31485315694343228d6aef8cc78c44",
	"3d4553d8e9cfec6815ebadc40a9ffd04",
	"57646468c44a5e28d3e59246f429f1ac",
	"bd079435165c6432b532e82834da581b",
	"51e640757e8745de705727265a0098b1",
	"5a7925017b9fdd3ed72a91a22286f984",
	"bb44e25378c73123a5f32f73cdb6e517",
	"72e9dd7416bcf45b755dbaa88e4a4043",
}

// RFC 7801, раздел 5.5: состояния после X[K_1], S и L первого раунда.
const (
	rfcEncX1   = "99bb99ff99bb99ffffffffffffffffff"
	rfcEncSX1  = "e87de8b6e87de8b6b6b6b6b6b6b6b6b6"
	rfcEncLSX1 = "e297b686e355b0a1cf4a2f9249140830"
)

// RFC 7801, раздел 5.5: LSX[K_i]...LSX[K_1](a) для i = 1..9.
var rfcEncRounds = []string{
	"e297b686e355b0a1cf4a2f9249140830",
	"285e497a0862d596b36f4258a1c69072",
	"0187a3a429b567841ad50d29207cc34e",
	"ec9bdba057d4f4d77c5d70619dcad206",
	"1357fd11de9257290c2a1473eb6bcde1",
	"28ae31e7d4c2354261027ef0b32897df",
	"07e223d56002c013d3f5e6f714b86d2d",
	"cd8ef6cd97e0e092a8e4cca61b38bf65",
	"0d8e40e4a800d06b2f1b37ea379ead8e",
}

// RFC 7801, раздел 5.6: X[K_10](b) и L^-1 X[K_10](b).
const (
	rfcDecX10     = "0d8e40e4a800d06b2f1b37ea379ead8e"
	rfcDecLinvX10 = "8a6b930a52211b45c5baa43ff8b91319"
)

// RFC 7801, раздел 5.6: результат каждого обратного раунда S^-1 L^-1 X[K_k],
// k = 10..2.
var rfcDecRounds = []string{
	"76ca149eef27d1b10d17e3d5d68e5a72",
	"5d9b06d41b9d1d2d04df7755363e94a9",
	"79487192aa45709c115559d6e9280f6e",
	"ae506924c8ce331bb918fc5bdfb195fa",
	"bbffbfc8939eaaffafb8e22769e323aa",
	"3cc2f07cc07a8bec0f3ea0ed2ae33e4a",
	"f36f01291d0b96d591e228b72d011c36",
	"1c4b0c1e950182b1ce696af5c0bfc5df",
	"99bb99ff99bb99ffffffffffffffffff",
}

// RFC 7801, раздел 5.4: промежуточные значения сети Фейстеля.
const (
	rfcKSX1C1  = "e63bdcc9a09594475d369f2399d1f276" // X[C_1](K_1)
	rfcKSSX1C1 = "0998ca37a7947aabb78f4a5ae81b748a" // SX[C_1](K_1)
	rfcKLSX1C1 = "3d0940999db75d6a9257071d5e6144a6" // LSX[C_1](K_1)
	rfcKF1a    = "c3d5fa01ebe36f7a9374427ad7ca8949" // F[C_1](K_1,K_2), левая
	rfcKF1b    = "8899aabbccddeeff0011223344556677" // F[C_1](K_1,K_2), правая
	rfcKF2a    = "37777748e56453377d5e262d90903f87" // F[C_2]F[C_1](K_1,K_2), левая
	rfcKF2b    = "c3d5fa01ebe36f7a9374427ad7ca8949" // F[C_2]F[C_1](K_1,K_2), правая
)

// ---------------------------------------------------------------------------
// Независимая эталонная реализация, написанная непосредственно по тексту
// RFC 7801, раздел 4. Она намеренно не разделяет код с kuznec.go (другой
// алгоритм умножения в поле, таблицы S-блоков взяты из RFC, обычные срезы
// байтов, без таблиц поиска и без свёртки раундовых ключей), чтобы совпадение
// между ними было содержательным.
// ---------------------------------------------------------------------------

// refMul умножает в GF(2)[x]/(x^8+x^7+x^6+x+1): умножение без переносов,
// за которым следует приведение по модулю 0x1C3.
func refMul(a, b byte) byte {
	var p uint16
	for i := uint(0); i < 8; i++ {
		if b>>i&1 == 1 {
			p ^= uint16(a) << i
		}
	}
	for bit := uint(15); bit >= 8; bit-- {
		if p>>bit&1 == 1 {
			p ^= 0x1C3 << (bit - 8)
		}
	}
	return byte(p)
}

// refCoeffs - коэффициенты l(a_15,...,a_0) в порядке a_15..a_0.
var refCoeffs = []byte{148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1}

func refL1(a []byte) byte { // функция l
	var s byte
	for i := 0; i < 16; i++ {
		s ^= refMul(refCoeffs[i], a[i])
	}
	return s
}

func refR(a []byte) []byte {
	return append([]byte{refL1(a)}, a[:15]...)
}

func refRInv(a []byte) []byte {
	rot := append(append([]byte{}, a[1:]...), a[0])
	return append(append([]byte{}, a[1:]...), refL1(rot))
}

func refL(a []byte) []byte {
	for i := 0; i < 16; i++ {
		a = refR(a)
	}
	return a
}

func refLInv(a []byte) []byte {
	for i := 0; i < 16; i++ {
		a = refRInv(a)
	}
	return a
}

func refS(a []byte) []byte {
	out := make([]byte, 16)
	for i, b := range a {
		out[i] = rfcPi[b]
	}
	return out
}

func refSInv(a []byte) []byte {
	out := make([]byte, 16)
	for i, b := range a {
		out[i] = rfcPiInv[b]
	}
	return out
}

func refX(k, a []byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = k[i] ^ a[i]
	}
	return out
}

func refLSX(k, a []byte) []byte { return refL(refS(refX(k, a))) }

func refConst(i int) []byte { // C_i = L(Vec_128(i))
	v := make([]byte, 16)
	v[15] = byte(i)
	return refL(v)
}

// refF - шаг Фейстеля F[c](a1, a0) = (LSX[c](a1) xor a0, a1).
func refF(c, a1, a0 []byte) ([]byte, []byte) {
	return refX(refLSX(c, a1), a0), a1
}

func refRoundKeys(key []byte) [][]byte {
	a1, a0 := key[:16], key[16:]
	keys := [][]byte{a1, a0}
	for i := 1; i <= 4; i++ {
		for j := 1; j <= 8; j++ {
			a1, a0 = refF(refConst(8*(i-1)+j), a1, a0)
		}
		keys = append(keys, a1, a0)
	}
	return keys
}

// refEncrypt возвращает шифртекст и состояние после каждого раунда LSX.
func refEncrypt(rk [][]byte, a []byte) (out []byte, rounds [][]byte) {
	for i := 0; i < 9; i++ {
		a = refLSX(rk[i], a)
		rounds = append(rounds, a)
	}
	return refX(rk[9], a), rounds
}

// refDecrypt возвращает открытый текст и состояние после каждого обратного
// раунда S^-1 L^-1 X[K_k], k = 10..2 (раздел 4.5.2 с исправлением EID 9234).
func refDecrypt(rk [][]byte, b []byte) (out []byte, rounds [][]byte) {
	a := b
	for k := 10; k >= 2; k-- {
		a = refSInv(refLInv(refX(rk[k-1], a)))
		rounds = append(rounds, a)
	}
	return refX(rk[0], a), rounds
}

// ---------------------------------------------------------------------------
// Вспомогательные функции.
// ---------------------------------------------------------------------------

func blockBytes(b block) []byte {
	out := make([]byte, 16)
	b.store(out)
	return out
}

func toVec(b []byte) (v vec) {
	copy(v[:], b)
	return v
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func newCipher(t testing.TB, key []byte) *kuznechik {
	t.Helper()
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	return c.(*kuznechik)
}

func expectHex(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if g := hx(got); g != want {
		t.Errorf("%s:\n got  %s\n want %s", what, g, want)
	}
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	return b
}

// ---------------------------------------------------------------------------
// Таблицы и базовые преобразования.
// ---------------------------------------------------------------------------

func TestSBoxMatchesSpec(t *testing.T) {
	if sBox != rfcPi {
		t.Error("sBox differs from Pi' in RFC 7801")
	}
	if sBoxInv != rfcPiInv {
		t.Error("sBoxInv differs from Pi^-1' in RFC 7801")
	}
	for i := 0; i < 256; i++ {
		if sBoxInv[sBox[i]] != byte(i) {
			t.Fatalf("sBoxInv[sBox[%d]] = %d", i, sBoxInv[sBox[i]])
		}
	}
}

func TestGFMul(t *testing.T) {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if got, want := gfMul(byte(a), byte(b)), refMul(byte(a), byte(b)); got != want {
				t.Fatalf("gfMul(%#x, %#x) = %#x, reference gives %#x", a, b, got, want)
			}
		}
	}
	// Выборочные проверки: 1 является единицей, а 2*0x80 сокращается по
	// полиному (x * x^7 = x^8 = x^7 + x^6 + x + 1 = 0xC3).
	if gfMul(0x57, 1) != 0x57 || gfMul(1, 0x57) != 0x57 {
		t.Error("1 is not the multiplicative identity")
	}
	if got := gfMul(2, 0x80); got != 0xC3 {
		t.Errorf("gfMul(2, 0x80) = %#x, want 0xc3", got)
	}
}

func chain(t *testing.T, name string, steps []string, f func(vec) vec) {
	t.Helper()
	for i := 0; i+1 < len(steps); i++ {
		got := f(toVec(mustHex(steps[i])))
		if hx(got[:]) != steps[i+1] {
			t.Errorf("%s step %d: f(%s) = %x, want %s", name, i+1, steps[i], got, steps[i+1])
		}
	}
}

func TestTransformationS(t *testing.T) {
	// В рабочем коде нет отдельного S; его безтабличным эквивалентом является
	// S-блок, поэтому проверяем эталонное S (использующее таблицу из RFC) и
	// рабочий sBox по цепочке из RFC.
	chain(t, "S", rfcSChain, func(v vec) vec {
		var out vec
		for i, b := range v {
			out[i] = sBox[b]
		}
		return out
	})
	chain(t, "refS", rfcSChain, func(v vec) vec { return toVec(refS(v[:])) })
}

func TestTransformationR(t *testing.T) {
	chain(t, "R", rfcRChain, rTransform)
	chain(t, "refR", rfcRChain, func(v vec) vec { return toVec(refR(v[:])) })
}

func TestTransformationL(t *testing.T) {
	chain(t, "L", rfcLChain, lTransform)
	chain(t, "refL", rfcLChain, func(v vec) vec { return toVec(refL(v[:])) })

	// L^-1 должен обращать каждый шаг из RFC в обратном порядке.
	for i := len(rfcLChain) - 1; i > 0; i-- {
		got := lInvTransform(toVec(mustHex(rfcLChain[i])))
		if hx(got[:]) != rfcLChain[i-1] {
			t.Errorf("L^-1(%s) = %x, want %s", rfcLChain[i], got, rfcLChain[i-1])
		}
	}
}

func TestRAndLInverses(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		v := toVec(randBytes(r, 16))
		if got := rInvTransform(rTransform(v)); got != v {
			t.Fatalf("R^-1(R(%x)) = %x", v, got)
		}
		if got := rTransform(rInvTransform(v)); got != v {
			t.Fatalf("R(R^-1(%x)) = %x", v, got)
		}
		if got := lInvTransform(lTransform(v)); got != v {
			t.Fatalf("L^-1(L(%x)) = %x", v, got)
		}
		if got, want := lTransform(v), toVec(refL(v[:])); got != want {
			t.Fatalf("L(%x) = %x, reference gives %x", v, got, want)
		}
		if got, want := lInvTransform(v), toVec(refLInv(v[:])); got != want {
			t.Fatalf("L^-1(%x) = %x, reference gives %x", v, got, want)
		}
	}
}

func TestLookupTables(t *testing.T) {
	initTables()
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 500; i++ {
		x := randBytes(r, 16)
		xb := loadBlock(x)
		if got, want := blockBytes(tables.ls.lookup(xb)), refL(refS(x)); !bytes.Equal(got, want) {
			t.Fatalf("ls(%x) = %x, want L(S(x)) = %x", x, got, want)
		}
		if got, want := blockBytes(tables.lInv.lookup(xb)), refLInv(x); !bytes.Equal(got, want) {
			t.Fatalf("lInv(%x) = %x, want %x", x, got, want)
		}
		if got, want := blockBytes(tables.sInvL.lookup(xb)), refLInv(refSInv(x)); !bytes.Equal(got, want) {
			t.Fatalf("sInvL(%x) = %x, want %x", x, got, want)
		}
		if got, want := blockBytes(invS(xb)), refSInv(x); !bytes.Equal(got, want) {
			t.Fatalf("invS(%x) = %x, want %x", x, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Расписание ключей.
// ---------------------------------------------------------------------------

func TestRoundConstants(t *testing.T) {
	initTables()
	for i, want := range rfcConsts {
		expectHex(t, fmt.Sprintf("C_%d", i+1), blockBytes(tables.consts[i]), want)
		expectHex(t, fmt.Sprintf("refC_%d", i+1), refConst(i+1), want)
	}
	for i := 1; i <= numConstants; i++ {
		if got, want := blockBytes(tables.consts[i-1]), refConst(i); !bytes.Equal(got, want) {
			t.Errorf("C_%d = %x, reference gives %x", i, got, want)
		}
	}
}

func TestKeyScheduleIntermediates(t *testing.T) {
	// Проверяет эталонную реализацию по разобранному в RFC примеру сети Фейстеля...
	k1, k2 := rfcKey[:16], rfcKey[16:]
	c1, c2 := refConst(1), refConst(2)
	expectHex(t, "X[C_1](K_1)", refX(c1, k1), rfcKSX1C1)
	expectHex(t, "SX[C_1](K_1)", refS(refX(c1, k1)), rfcKSSX1C1)
	expectHex(t, "LSX[C_1](K_1)", refLSX(c1, k1), rfcKLSX1C1)
	a1, a0 := refF(c1, k1, k2)
	expectHex(t, "F[C_1](K_1,K_2) left", a1, rfcKF1a)
	expectHex(t, "F[C_1](K_1,K_2) right", a0, rfcKF1b)
	a1, a0 = refF(c2, a1, a0)
	expectHex(t, "F[C_2]F[C_1] left", a1, rfcKF2a)
	expectHex(t, "F[C_2]F[C_1] right", a0, rfcKF2b)

	// ...и рабочую табличную раундовую функцию по нему.
	initTables()
	p1 := tables.ls.lookup(loadBlock(k1).xor(tables.consts[0]))
	expectHex(t, "production LSX[C_1](K_1)", blockBytes(p1), rfcKLSX1C1)
}

func TestExpandKey(t *testing.T) {
	initTables()
	got := expandKey(rfcKey)
	ref := refRoundKeys(rfcKey)
	for i, want := range rfcRoundKeys {
		expectHex(t, fmt.Sprintf("K_%d", i+1), blockBytes(got[i]), want)
		expectHex(t, fmt.Sprintf("refK_%d", i+1), ref[i], want)
	}
}

// ---------------------------------------------------------------------------
// Шифрование и расшифрование: векторы из RFC.
// ---------------------------------------------------------------------------

func TestRFC7801Encrypt(t *testing.T) {
	c, err := NewCipher(rfcKey)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, BlockSize)
	c.Encrypt(dst, rfcPlain)
	expectHex(t, "ciphertext", dst, hx(rfcCipher))
}

func TestRFC7801Decrypt(t *testing.T) {
	c, err := NewCipher(rfcKey)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, BlockSize)
	c.Decrypt(dst, rfcCipher)
	expectHex(t, "plaintext", dst, hx(rfcPlain))
}

func TestRFC7801EncryptRounds(t *testing.T) {
	// Эталонная трассировка по RFC (проверяет эталонную реализацию)...
	rk := refRoundKeys(rfcKey)
	expectHex(t, "X[K_1](a)", refX(rk[0], rfcPlain), rfcEncX1)
	expectHex(t, "SX[K_1](a)", refS(refX(rk[0], rfcPlain)), rfcEncSX1)
	expectHex(t, "LSX[K_1](a)", refLSX(rk[0], rfcPlain), rfcEncLSX1)
	out, rounds := refEncrypt(rk, rfcPlain)
	for i, want := range rfcEncRounds {
		expectHex(t, fmt.Sprintf("ref LSX round %d", i+1), rounds[i], want)
	}
	expectHex(t, "ref ciphertext", out, hx(rfcCipher))

	// ...и рабочие раунды по той же трассировке.
	c := newCipher(t, rfcKey)
	x := loadBlock(rfcPlain)
	for i := 0; i < numRoundKeys-1; i++ {
		x = tables.ls.lookup(x.xor(c.enc[i]))
		expectHex(t, fmt.Sprintf("LSX round %d", i+1), blockBytes(x), rfcEncRounds[i])
	}
}

func TestRFC7801DecryptRounds(t *testing.T) {
	rk := refRoundKeys(rfcKey)
	expectHex(t, "X[K_10](b)", refX(rk[9], rfcCipher), rfcDecX10)
	expectHex(t, "L^-1 X[K_10](b)", refLInv(refX(rk[9], rfcCipher)), rfcDecLinvX10)
	out, rounds := refDecrypt(rk, rfcCipher)
	for i, want := range rfcDecRounds {
		expectHex(t, fmt.Sprintf("ref inverse round K_%d", 10-i), rounds[i], want)
	}
	expectHex(t, "ref plaintext", out, hx(rfcPlain))

	// Рабочая реализация: свёрнутая реализация отслеживает эталонное
	// состояние через L^-1 (переносимое ею состояние - это L^-1 состояния
	// спецификации, то есть до того, как S^-1 следующего раунда объединено с
	// его L^-1).
	c := newCipher(t, rfcKey)
	x := tables.lInv.lookup(loadBlock(rfcCipher))
	for i := numRoundKeys - 1; i >= 2; i-- {
		x = tables.sInvL.lookup(x.xor(c.dec[i]))
		// x равно L^-1 состояния спецификации после раунда K_(i+1).
		want := refLInv(mustHex(rfcDecRounds[numRoundKeys-1-i]))
		if got := blockBytes(x); !bytes.Equal(got, want) {
			t.Errorf("folded state after K_%d:\n got  %x\n want %x", i+1, got, want)
		}
	}
}

// Векторы раздела 5 с одним ключом и несколькими открытыми текстами,
// проверяемые в обоих направлениях по эталонной реализации.
func TestEncryptDecryptMatchReference(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 300; i++ {
		key, pt := randBytes(r, KeySize), randBytes(r, BlockSize)
		c := newCipher(t, key)
		rk := refRoundKeys(key)

		ct := make([]byte, BlockSize)
		c.Encrypt(ct, pt)
		if want, _ := refEncrypt(rk, pt); !bytes.Equal(ct, want) {
			t.Fatalf("key %x\nEncrypt(%x) = %x, reference gives %x", key, pt, ct, want)
		}

		back := make([]byte, BlockSize)
		c.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Fatalf("key %x: Decrypt(Encrypt(%x)) = %x", key, pt, back)
		}

		// Расшифрование произвольного блока также должно совпадать с эталоном
		// (расшифрование - это перестановка, а не только обратная к
		// шифрованию функция на образах pt).
		arb := randBytes(r, BlockSize)
		c.Decrypt(back, arb)
		if want, _ := refDecrypt(rk, arb); !bytes.Equal(back, want) {
			t.Fatalf("key %x\nDecrypt(%x) = %x, reference gives %x", key, arb, back, want)
		}
	}
}

func TestEdgeCaseKeysAndBlocks(t *testing.T) {
	keys := [][]byte{
		make([]byte, KeySize),
		bytes.Repeat([]byte{0xff}, KeySize),
		bytes.Repeat([]byte{0x55}, KeySize),
	}
	blocks := [][]byte{
		make([]byte, BlockSize),
		bytes.Repeat([]byte{0xff}, BlockSize),
		mustHex("00000000000000000000000000000001"),
		mustHex("80000000000000000000000000000000"),
	}
	for _, key := range keys {
		c := newCipher(t, key)
		rk := refRoundKeys(key)
		for _, pt := range blocks {
			ct := make([]byte, BlockSize)
			c.Encrypt(ct, pt)
			if want, _ := refEncrypt(rk, pt); !bytes.Equal(ct, want) {
				t.Errorf("key %x pt %x: got %x, want %x", key, pt, ct, want)
			}
			back := make([]byte, BlockSize)
			c.Decrypt(back, ct)
			if !bytes.Equal(back, pt) {
				t.Errorf("key %x: round trip of %x gave %x", key, pt, back)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Контракт cipher.Block.
// ---------------------------------------------------------------------------

func TestBlockSize(t *testing.T) {
	c := newCipher(t, rfcKey)
	if c.BlockSize() != 16 || BlockSize != 16 {
		t.Errorf("BlockSize = %d / %d, want 16", c.BlockSize(), BlockSize)
	}
	if KeySize != 32 {
		t.Errorf("KeySize = %d, want 32", KeySize)
	}
}

func TestNewCipherKeySize(t *testing.T) {
	for _, n := range []int{0, 1, 16, 24, 31, 33, 64} {
		c, err := NewCipher(make([]byte, n))
		if c != nil || err == nil {
			t.Errorf("NewCipher(%d bytes) = (%v, %v), want error", n, c, err)
			continue
		}
		kse, ok := err.(KeySizeError)
		if !ok || int(kse) != n {
			t.Errorf("NewCipher(%d bytes) error = %#v, want KeySizeError(%d)", n, err, n)
		}
		if msg := err.Error(); !strings.Contains(msg, strconv.Itoa(n)) || !strings.Contains(msg, "32") {
			t.Errorf("error message %q should mention %d and 32", msg, n)
		}
	}
	if c, err := NewCipher(nil); c != nil || err == nil {
		t.Error("NewCipher(nil) must fail")
	}
	if _, err := NewCipher(make([]byte, KeySize)); err != nil {
		t.Errorf("NewCipher(32 bytes): %v", err)
	}
}

func TestKeyIsNotRetained(t *testing.T) {
	key := append([]byte{}, rfcKey...)
	c, _ := NewCipher(key)
	for i := range key {
		key[i] = 0
	}
	dst := make([]byte, BlockSize)
	c.Encrypt(dst, rfcPlain)
	expectHex(t, "ciphertext after key buffer is zeroed", dst, hx(rfcCipher))
}

func TestShortBuffersPanic(t *testing.T) {
	c := newCipher(t, rfcKey)
	full := make([]byte, BlockSize)
	short := make([]byte, BlockSize-1)
	cases := map[string]func(){
		"Encrypt short src": func() { c.Encrypt(full, short) },
		"Encrypt short dst": func() { c.Encrypt(short, full) },
		"Decrypt short src": func() { c.Decrypt(full, short) },
		"Decrypt short dst": func() { c.Decrypt(short, full) },
		"Encrypt nil":       func() { c.Encrypt(nil, nil) },
	}
	for name, f := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: expected panic", name)
				}
			}()
			f()
		}()
	}
}

func TestLongerBuffersUseFirstBlockOnly(t *testing.T) {
	c := newCipher(t, rfcKey)
	src := append(append([]byte{}, rfcPlain...), 0xAA, 0xBB)
	dst := bytes.Repeat([]byte{0xEE}, BlockSize+2)
	c.Encrypt(dst, src)
	expectHex(t, "first block", dst[:BlockSize], hx(rfcCipher))
	if dst[BlockSize] != 0xEE || dst[BlockSize+1] != 0xEE {
		t.Error("Encrypt wrote beyond the first block")
	}
}

func TestInPlace(t *testing.T) {
	c := newCipher(t, rfcKey)
	buf := append([]byte{}, rfcPlain...)
	c.Encrypt(buf, buf)
	expectHex(t, "in-place encrypt", buf, hx(rfcCipher))
	c.Decrypt(buf, buf)
	expectHex(t, "in-place decrypt", buf, hx(rfcPlain))
}

func TestSrcNotModified(t *testing.T) {
	c := newCipher(t, rfcKey)
	src := append([]byte{}, rfcPlain...)
	c.Encrypt(make([]byte, BlockSize), src)
	if !bytes.Equal(src, rfcPlain) {
		t.Error("Encrypt modified src")
	}
	src = append([]byte{}, rfcCipher...)
	c.Decrypt(make([]byte, BlockSize), src)
	if !bytes.Equal(src, rfcCipher) {
		t.Error("Decrypt modified src")
	}
}

// ---------------------------------------------------------------------------
// Использование с режимами crypto/cipher.
// ---------------------------------------------------------------------------

func TestGCMRoundTrip(t *testing.T) {
	block := newCipher(t, rfcKey)
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := mustHex("000102030405060708090a0b")
	aad := []byte("header")

	r := rand.New(rand.NewSource(4))
	for _, n := range []int{0, 1, 15, 16, 17, 64, 1000} {
		pt := randBytes(r, n)
		sealed := aead.Seal(nil, nonce, pt, aad)
		if len(sealed) != n+aead.Overhead() {
			t.Fatalf("n=%d: sealed length %d, want %d", n, len(sealed), n+aead.Overhead())
		}
		got, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: Open = (%x, %v)", n, got, err)
		}

		// Подделка должна обнаруживаться.
		bad := append([]byte{}, sealed...)
		bad[len(bad)-1] ^= 1
		if _, err := aead.Open(nil, nonce, bad, aad); err == nil {
			t.Errorf("n=%d: tampered tag accepted", n)
		}
		if _, err := aead.Open(nil, nonce, sealed, []byte("Header")); err == nil {
			t.Errorf("n=%d: wrong AAD accepted", n)
		}
	}
}

func TestCTRAndCBCModes(t *testing.T) {
	block := newCipher(t, rfcKey)
	r := rand.New(rand.NewSource(5))
	iv := randBytes(r, BlockSize)

	pt := randBytes(r, 5*BlockSize+3)
	ct := make([]byte, len(pt))
	cipher.NewCTR(block, iv).XORKeyStream(ct, pt)
	back := make([]byte, len(pt))
	cipher.NewCTR(block, iv).XORKeyStream(back, ct)
	if !bytes.Equal(back, pt) {
		t.Error("CTR round trip failed")
	}

	pt = randBytes(r, 6*BlockSize)
	ct = make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)
	back = make([]byte, len(pt))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(back, ct)
	if !bytes.Equal(back, pt) {
		t.Error("CBC round trip failed")
	}
}

// ---------------------------------------------------------------------------
// Параллелизм (запускать с -race).
// ---------------------------------------------------------------------------

func TestConcurrentFirstUse(t *testing.T) {
	// Принудительно запускаем ленивое построение таблиц параллельно. На данный
	// момент другие тесты не выполняются, поэтому сброс Once безопасен.
	tables.once = sync.Once{}

	const workers = 16
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := NewCipher(rfcKey)
			if err != nil {
				t.Error(err)
				return
			}
			dst := make([]byte, BlockSize)
			for i := 0; i < 100; i++ {
				c.Encrypt(dst, rfcPlain)
				if !bytes.Equal(dst, rfcCipher) {
					t.Errorf("concurrent Encrypt gave %x", dst)
					return
				}
				c.Decrypt(dst, rfcCipher)
				if !bytes.Equal(dst, rfcPlain) {
					t.Errorf("concurrent Decrypt gave %x", dst)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestSharedCipherConcurrentUse(t *testing.T) {
	c, err := NewCipher(rfcKey)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := make([]byte, BlockSize)
			for i := 0; i < 200; i++ {
				c.Encrypt(dst, rfcPlain)
				if !bytes.Equal(dst, rfcCipher) {
					t.Errorf("shared cipher Encrypt gave %x", dst)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Фаззинг-тесты, примеры, бенчмарки.
// ---------------------------------------------------------------------------

func FuzzRoundTrip(f *testing.F) {
	f.Add(rfcKey, rfcPlain)
	f.Add(make([]byte, KeySize), make([]byte, BlockSize))
	f.Fuzz(func(t *testing.T, key, pt []byte) {
		if len(key) != KeySize || len(pt) != BlockSize {
			t.Skip()
		}
		c := newCipher(t, key)
		ct := make([]byte, BlockSize)
		c.Encrypt(ct, pt)
		if want, _ := refEncrypt(refRoundKeys(key), pt); !bytes.Equal(ct, want) {
			t.Fatalf("Encrypt mismatch: got %x, want %x", ct, want)
		}
		back := make([]byte, BlockSize)
		c.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Fatalf("round trip: got %x, want %x", back, pt)
		}
	})
}

func BenchmarkNewCipher(b *testing.B) {
	initTables()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := NewCipher(rfcKey); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncrypt(b *testing.B) {
	c := newCipher(b, rfcKey)
	dst := make([]byte, BlockSize)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Encrypt(dst, rfcPlain)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	c := newCipher(b, rfcKey)
	dst := make([]byte, BlockSize)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Decrypt(dst, rfcCipher)
	}
}

func BenchmarkGCMSeal1K(b *testing.B) {
	aead, err := cipher.NewGCM(newCipher(b, rfcKey))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	pt := make([]byte, 1024)
	out := make([]byte, 0, len(pt)+aead.Overhead())
	b.SetBytes(int64(len(pt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = aead.Seal(out[:0], nonce, pt, nil)
	}
}
