// Package kuznec implements the Kuznyechik block cipher specified by the
// Russian standard GOST R 34.12-2015 (RFC 7801): a 128-bit block cipher with
// a 256-bit key.
//
// The cipher is exposed through the standard crypto/cipher.Block interface, so
// it can be combined with any mode of operation from crypto/cipher:
//
//	block, err := kuznec.NewCipher(key) // len(key) == kuznec.KeySize
//	if err != nil {
//		// handle error
//	}
//	aead, err := cipher.NewGCM(block)
//	// aead.Seal(...), aead.Open(...)
//
// Ciphers returned by NewCipher and NewCipherConstantTime are immutable and
// safe for concurrent use by multiple goroutines.
//
// # Constant-time variant
//
// NewCipher is table-driven and therefore not hardened against cache-timing
// attacks: its memory access pattern depends on secret data.  For settings
// where that matters, NewCipherConstantTime provides a table-free
// implementation that evaluates the S-box as a bitsliced Boolean circuit and
// implements the linear layer as a masked binary-matrix multiplication.  It is
// considerably slower but has a data-independent memory access pattern.
//
// # GOST R 34.13-2015 modes
//
// The package also implements the modes from GOST R 34.13-2015:
//
//   - NewECBEncrypter, NewECBDecrypter: electronic codebook mode.
//   - NewCBCEncrypter, NewCBCDecrypter: cipher block chaining.
//   - NewCFBEncrypter, NewCFBDecrypter: cipher feedback.
//   - NewOFB: output feedback.
//   - NewCTR: counter mode with an ICN and a c-bit counter.
//   - NewCTRACPKM: CTR with the ACPKM internal re-keying mechanism (RFC 8645).
//   - NewMGM: Multilinear Galois Mode, an AEAD scheme (RFC 9058).
//   - NewGCMACPKM: GCM with ACPKM internal re-keying (RFC 8645).
//   - NewMAC (alias NewCMAC): message authentication code, OMAC1/CMAC.
//   - NewCTRACPKMMaster, NewGCMACPKMMaster, NewCBCACPKMMasterEncrypter and
//     Decrypter, NewCFBACPKMMasterEncrypter and Decrypter, NewOMACACPKMMaster:
//     the modes of RFC 8645, section 6.3, that derive every section key from a
//     master key (see MasterConfig and ACPKMMaster).
//
// The feedback modes (CBC, CFB, OFB) accept an IV of one or more blocks, as
// required by the standard, and use the whole IV as the initial contents of
// their feedback shift register.  The ECB and CBC modes do not add padding;
// PadZero, PadISO7816, PadAuto and UnpadISO7816 implement the three padding
// procedures of the standard.
//
// For new designs prefer an AEAD: NewGCMACPKM (128-bit blocks) or NewMGM
// (64- and 128-bit blocks).  For confidentiality alone prefer NewCTR, or
// NewCTRACPKM for long messages, and add NewMAC when integrity is needed.
// CBC, CFB and OFB are mainly useful for interoperability with existing
// protocols.  ECB should only be used for single blocks and test vectors.
//
// # Implementation notes
//
// The default cipher returned by NewCipher is table-driven: the combined S and
// L transformations are precomputed into 4 KiB-per-position lookup tables
// (about 192 KiB in total), built lazily and exactly once on the first call to
// NewCipher. As with other table-driven software implementations, the memory
// access pattern depends on secret data, so this variant is not hardened
// against cache-timing attacks.  Use NewCipherConstantTime when that matters.
//
// Byte order follows the notation of the standard (and RFC 7801): byte 0 of a
// block is a_15, the most significant byte, and byte 15 is a_0.
package kuznec

import (
	"crypto/cipher"
	"encoding/binary"
	"strconv"
	"sync"
)

const (
	// BlockSize is the Kuznyechik block size in bytes (128 bits).
	BlockSize = 16

	// KeySize is the Kuznyechik key size in bytes (256 bits).
	KeySize = 32

	// numRoundKeys is the number of round keys K_1..K_10.
	numRoundKeys = 10

	// numConstants is the number of key-schedule round constants C_1..C_32.
	numConstants = 32
)

// KeySizeError is returned by NewCipher and NewCipherConstantTime when the key
// length is not KeySize.
type KeySizeError int

func (k KeySizeError) Error() string {
	return "kuznec: invalid key size " + strconv.Itoa(int(k)) +
		" (must be " + strconv.Itoa(KeySize) + " bytes)"
}

// sBox is the nonlinear bijection Pi' of GOST R 34.12-2015, section 4.1.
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

// sBoxInv is the inverse of sBox (Pi^-1').
var sBoxInv = invertSBox(&sBox)

func invertSBox(s *[256]byte) (inv [256]byte) {
	for i, v := range s {
		inv[v] = byte(i)
	}
	return inv
}

// lCoeff holds the coefficients of the linear function l of the standard
// (section 4.2): lCoeff[i] multiplies byte i of a block, where byte 0 is a_15.
var lCoeff = [BlockSize]byte{
	148, 32, 133, 16, 194, 192, 1, 251,
	1, 192, 194, 16, 133, 32, 148, 1,
}

// gfMul multiplies x and y in GF(2^8) defined by the polynomial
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
			x ^= 0xC3 // low byte of p(x)
		}
	}
	return z
}

// vec is a 128-bit value in the byte order of the standard (vec[0] is a_15).
type vec [BlockSize]byte

// lin computes the linear function l(a_15, ..., a_0).
func lin(a *vec) byte {
	var s byte
	for i, c := range lCoeff {
		s ^= gfMul(a[i], c)
	}
	return s
}

// rTransform applies R(a_15||...||a_0) = l(a_15,...,a_0)||a_15||...||a_1.
func rTransform(a vec) vec {
	var out vec
	out[0] = lin(&a)
	copy(out[1:], a[:BlockSize-1])
	return out
}

// rInvTransform applies R^-1(a_15||...||a_0) =
// a_14||...||a_0||l(a_14,...,a_0,a_15).
func rInvTransform(a vec) vec {
	var rot, out vec
	copy(rot[:], a[1:])
	rot[BlockSize-1] = a[0]
	copy(out[:], a[1:])
	out[BlockSize-1] = lin(&rot)
	return out
}

// lTransform applies L = R^16.
func lTransform(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rTransform(a)
	}
	return a
}

// lInvTransform applies L^-1 = (R^-1)^16.
func lInvTransform(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rInvTransform(a)
	}
	return a
}

// block is a 128-bit value held in two big-endian 64-bit halves: hi is bytes
// 0..7 and lo is bytes 8..15 of the byte representation.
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

// table is a per-byte-position lookup table: table[j][v] is the contribution
// of value v at byte position j to the result of a 128-bit transformation.
type table [BlockSize][256]block

// lookup evaluates a table-driven transformation of x by XOR-ing the
// contributions of all 16 bytes of x.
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

// tables holds the precomputed transformation tables and round constants.
// They are written once under once and are read-only afterwards.
var tables struct {
	once sync.Once

	ls     table // v at position j -> L(S(v))
	lInv   table // v at position j -> L^-1(v)
	sInvL  table // v at position j -> L^-1(S^-1(v))
	consts [numConstants]block
}

// initTables builds the lookup tables and key-schedule constants. It is
// idempotent and safe for concurrent use.
func initTables() {
	tables.once.Do(buildTables)
}

func buildTables() {
	// L and L^-1 are linear over GF(2^8), so the image of value v placed at
	// byte position j equals v multiplied (bytewise) by the image of the unit
	// vector with 1 at position j.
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

// scale multiplies every byte of v by k in GF(2^8).
func scale(v vec, k byte) block {
	var out vec
	for i, b := range v {
		out[i] = gfMul(b, k)
	}
	return blockFromVec(out)
}

// invS applies S^-1 (bytewise Pi^-1) to x.
func invS(x block) block {
	var v vec
	x.store(v[:])
	for i, b := range v {
		v[i] = sBoxInv[b]
	}
	return blockFromVec(v)
}

// expandKey derives the round keys K_1..K_10 (returned zero-indexed) from a
// 256-bit key using the Feistel-based key schedule of section 4.4.
func expandKey(key []byte) (rk [numRoundKeys]block) {
	k1, k2 := loadBlock(key[:BlockSize]), loadBlock(key[BlockSize:])
	rk[0], rk[1] = k1, k2

	for i := 1; i <= 4; i++ {
		// Eight Feistel rounds F[C_j](a1, a0) = (LSX[C_j](a1) xor a0, a1).
		for j := 0; j < 8; j++ {
			c := tables.consts[8*(i-1)+j]
			k1, k2 = tables.ls.lookup(k1.xor(c)).xor(k2), k1
		}
		rk[2*i], rk[2*i+1] = k1, k2
	}
	return rk
}

// kuznechik is a Kuznyechik instance bound to a key. It is immutable after
// construction.
type kuznechik struct {
	enc [numRoundKeys]block // K_1..K_10
	dec [numRoundKeys]block // K_1, then L^-1(K_2..K_10)
}

// NewCipher creates a Kuznyechik cipher for the given key, which must be
// exactly KeySize bytes long. The returned cipher.Block is safe for concurrent
// use.
func NewCipher(key []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	initTables()

	c := new(kuznechik)
	c.enc = expandKey(key)

	// Decryption folds L^-1 into the round keys (L^-1 is linear), which lets
	// each decryption round use a single combined S^-1/L^-1 table. K_1 stays
	// as is: it is applied after the last inverse S.
	c.dec[0] = c.enc[0]
	for i := 1; i < numRoundKeys; i++ {
		c.dec[i] = tables.lInv.lookup(c.enc[i])
	}
	return c, nil
}

// BlockSize returns the cipher block size, BlockSize.
func (c *kuznechik) BlockSize() int { return BlockSize }

// wipe destroys the key schedule.  It is called by the re-keying modes on
// ciphers they created themselves, never on a cipher handed out to a caller:
// a wiped cipher must not be used again.
func (c *kuznechik) wipe() { *c = kuznechik{} }

// Encrypt encrypts the first block of src into dst. It panics if src or dst is
// shorter than BlockSize. dst and src may be the same slice.
func (c *kuznechik) Encrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.encryptBlock(loadBlock(src)).store(dst)
}

// Decrypt decrypts the first block of src into dst. It panics if src or dst is
// shorter than BlockSize. dst and src may be the same slice.
func (c *kuznechik) Decrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.decryptBlock(loadBlock(src)).store(dst)
}

// encryptBlock computes X[K_10] LSX[K_9] ... LSX[K_1] (x).
func (c *kuznechik) encryptBlock(x block) block {
	for i := 0; i < numRoundKeys-1; i++ {
		x = tables.ls.lookup(x.xor(c.enc[i]))
	}
	return x.xor(c.enc[numRoundKeys-1])
}

// decryptBlock computes X[K_1] S^-1 L^-1 X[K_2] ... S^-1 L^-1 X[K_10] (x),
// reorganised so that every round is one XOR and one table lookup:
// the leading L^-1 is applied up front, the inverse-L of every round key is
// pre-applied (c.dec), and S^-1 followed by the next round's L^-1 is a single
// table.
func (c *kuznechik) decryptBlock(x block) block {
	x = tables.lInv.lookup(x)
	for i := numRoundKeys - 1; i >= 2; i-- {
		x = tables.sInvL.lookup(x.xor(c.dec[i]))
	}
	x = invS(x.xor(c.dec[1]))
	return x.xor(c.dec[0])
}

// checkBuffers enforces the length requirements of the cipher.Block contract.
// Buffer overlap needs no check: Encrypt and Decrypt read the whole input block
// before writing any output, so in-place operation is always safe.
func checkBuffers(dst, src []byte) {
	if len(src) < BlockSize {
		panic("kuznec: input not full block")
	}
	if len(dst) < BlockSize {
		panic("kuznec: output not full block")
	}
}
