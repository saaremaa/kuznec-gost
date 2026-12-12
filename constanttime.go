package kuznec

import (
	"crypto/cipher"
	"math/bits"
	"sync"
)

// This file contains a table-free implementation of Kuznyechik.  The
// table-driven NewCipher is considerably faster, but its memory access
// pattern depends on secret data.  NewCipherConstantTime instead evaluates
// the S-box as a bitsliced Boolean circuit in algebraic normal form and
// implements the linear layer as a masked binary-matrix multiplication.  No
// array is indexed by secret data, so the implementation is suitable for
// settings where cache-timing attacks matter.
//
// The S-box circuit is derived once from the public S-box table.  Deriving it
// touches only public constants; the resulting arrays are read at fixed,
// data-independent indices at run time.

// anfTables holds the algebraic normal form of the S-box and its inverse,
// together with the key-schedule constants.  It is initialised once.
var anfTables struct {
	once sync.Once

	// s[o] lists the monomials (as bit masks) with a non-zero coefficient
	// in output bit o of the S-box.  A set bit i in a mask means "include
	// input bit i".
	s    [8][]uint16
	sInv [8][]uint16

	// lin and linInv are the rows of the binary matrices of L and L^-1:
	// row i is the image of the unit vector with bit i set.
	lin    [128]block
	linInv [128]block

	consts [numConstants]block
}

// initANFTables builds the ANF representation of the S-boxes and the public
// key-schedule constants.  It does not build the large lookup tables used by
// the table-driven cipher.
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

	// L and L^-1 are linear over GF(2), so they are determined by the
	// images of the 128 unit vectors.  Rows are indexed by the bit number
	// in big-endian order: bit 0 is the most significant bit of byte 0.
	for i := 0; i < 128; i++ {
		var v vec
		v[i/8] = 1 << uint(7-i%8)
		anfTables.lin[i] = blockFromVec(lTransformCT(v))
		anfTables.linInv[i] = blockFromVec(lInvTransformCT(v))
	}

	// C_i = L(Vec_128(i)), i = 1..32.  The constants are public, so the
	// ordinary (non-constant-time) linear transform is fine here.
	for i := 1; i <= numConstants; i++ {
		var v vec
		v[BlockSize-1] = byte(i)
		anfTables.consts[i-1] = blockFromVec(lTransform(v))
	}
}

// terms collects the indices m for which a[m] is non-zero.
func terms(a []uint8) []uint16 {
	out := make([]uint16, 0, 256)
	for m, c := range a {
		if c != 0 {
			out = append(out, uint16(m))
		}
	}
	return out
}

// mobius converts a truth table of a Boolean function of eight variables
// into its algebraic normal form in place.  After the transform a[m] is the
// coefficient of the monomial that is the product of the variables in m.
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

// ctS applies the S-box (Pi) to every byte of x using a bitsliced ANF
// circuit.  The implementation performs a fixed amount of work regardless of
// the value of x.
func ctS(x block) block { return ctSBox(x, &anfTables.s) }

// ctSInv applies the inverse S-box (Pi^-1) to every byte of x.
func ctSInv(x block) block { return ctSBox(x, &anfTables.sInv) }

func ctSBox(x block, anf *[8][]uint16) block {
	var in [BlockSize]byte
	x.store(in[:])

	// Transpose the 16 bytes into eight 16-bit bit planes: bit j of
	// plane[i] is bit i of byte j.
	var planes [8]uint16
	for j := 0; j < BlockSize; j++ {
		for i := 0; i < 8; i++ {
			planes[i] |= uint16((in[j]>>uint(i))&1) << uint(j)
		}
	}

	// Evaluate every monomial once.  prod[m] is the bitwise AND of the
	// input planes selected by m; monomial 0 is the empty product, i.e.
	// all ones.
	var prod [256]uint16
	prod[0] = ^uint16(0)
	for m := 1; m < 256; m++ {
		low := m & -m
		i := bits.TrailingZeros(uint(low))
		prod[m] = prod[m^low] & planes[i]
	}

	// Sum the monomials that appear in the ANF of each output bit.  The
	// term lists contain only public constants, so their lengths and
	// indices do not depend on the input.
	var out [8]uint16
	for o := 0; o < 8; o++ {
		var v uint16
		for _, m := range anf[o] {
			v ^= prod[m]
		}
		out[o] = v
	}

	// Transpose the output planes back into bytes.
	var outBytes [BlockSize]byte
	for j := 0; j < BlockSize; j++ {
		for i := 0; i < 8; i++ {
			outBytes[j] |= byte((out[i]>>uint(j))&1) << uint(i)
		}
	}
	return loadBlock(outBytes[:])
}

// gfMulCT multiplies x and y in GF(2^8) modulo x^8+x^7+x^6+x+1 without
// branches or secret-dependent memory accesses.
func gfMulCT(x, y byte) byte {
	var z byte
	for i := 0; i < 8; i++ {
		mask := byte(0) - (y & 1) // 0x00 or 0xff
		z ^= x & mask

		hi := byte(0) - (x >> 7) // 0x00 or 0xff
		x = (x << 1) ^ (0xC3 & hi)
		y >>= 1
	}
	return z
}

// linCT is the branch-free equivalent of lin.
func linCT(a *vec) byte {
	var s byte
	for i, c := range lCoeff {
		s ^= gfMulCT(a[i], c)
	}
	return s
}

// rTransformCT is the branch-free equivalent of rTransform.
func rTransformCT(a vec) vec {
	var out vec
	out[0] = linCT(&a)
	copy(out[1:], a[:BlockSize-1])
	return out
}

// rInvTransformCT is the branch-free equivalent of rInvTransform.
func rInvTransformCT(a vec) vec {
	var rot, out vec
	copy(rot[:], a[1:])
	rot[BlockSize-1] = a[0]
	copy(out[:], a[1:])
	out[BlockSize-1] = linCT(&rot)
	return out
}

// lTransformCT applies L = R^16 without secret-dependent branches.
func lTransformCT(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rTransformCT(a)
	}
	return a
}

// lInvTransformCT applies L^-1 = (R^-1)^16 without secret-dependent
// branches.
func lInvTransformCT(a vec) vec {
	for i := 0; i < BlockSize; i++ {
		a = rInvTransformCT(a)
	}
	return a
}

// ctL applies L to x by multiplying x with the binary matrix of L.  Each
// row is selected with a mask, so the access pattern is independent of x.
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

// ctLInv applies L^-1 to x.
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

// expandKeyCT is the constant-time equivalent of expandKey.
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

// kuznechikCT is a table-free Kuznyechik instance bound to a key.  It is
// immutable after construction.
type kuznechikCT struct {
	enc [numRoundKeys]block
}

// NewCipherConstantTime creates a table-free Kuznyechik cipher for the given
// key, which must be exactly KeySize bytes long.  Unlike NewCipher, the
// returned implementation does not index any table with secret data, so its
// memory access pattern is independent of the key and the plaintext.  It is
// slower than NewCipher.
//
// The returned cipher.Block is safe for concurrent use.
func NewCipherConstantTime(key []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	initANFTables()

	c := new(kuznechikCT)
	c.enc = expandKeyCT(key)
	return c, nil
}

// NewCipherTableFree is an alias for NewCipherConstantTime.
func NewCipherTableFree(key []byte) (cipher.Block, error) {
	return NewCipherConstantTime(key)
}

// BlockSize returns the cipher block size, BlockSize.
func (c *kuznechikCT) BlockSize() int { return BlockSize }

// wipe destroys the key schedule; see kuznechik.wipe.
func (c *kuznechikCT) wipe() { *c = kuznechikCT{} }

// Encrypt encrypts the first block of src into dst.  It panics if src or dst
// is shorter than BlockSize.  dst and src may be the same slice.
func (c *kuznechikCT) Encrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.encryptBlock(loadBlock(src)).store(dst)
}

// Decrypt decrypts the first block of src into dst.  It panics if src or dst
// is shorter than BlockSize.  dst and src may be the same slice.
func (c *kuznechikCT) Decrypt(dst, src []byte) {
	checkBuffers(dst, src)
	c.decryptBlock(loadBlock(src)).store(dst)
}

// encryptBlock computes X[K_10] LSX[K_9] ... LSX[K_1] (x).
func (c *kuznechikCT) encryptBlock(x block) block {
	for i := 0; i < numRoundKeys-1; i++ {
		x = ctL(ctS(x.xor(c.enc[i])))
	}
	return x.xor(c.enc[numRoundKeys-1])
}

// decryptBlock computes X[K_1] S^-1 L^-1 X[K_2] ... S^-1 L^-1 X[K_10] (x).
func (c *kuznechikCT) decryptBlock(x block) block {
	x = x.xor(c.enc[numRoundKeys-1])
	for k := numRoundKeys - 1; k >= 2; k-- {
		x = ctSInv(ctLInv(x))
		x = x.xor(c.enc[k-1])
	}
	x = ctSInv(ctLInv(x))
	return x.xor(c.enc[0])
}
