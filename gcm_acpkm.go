package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strconv"
)

// ErrGCMACPKMOpen is returned by Open when the ciphertext is malformed or the
// authentication tag does not match.
var ErrGCMACPKMOpen = errors.New("kuznec: GCM-ACPKM authentication failed")

// gcmACPKM implements the GCM-ACPKM authenticated encryption mode of
// GOST R 34.13-2015 (RFC 8645, section 6.2.3).
type gcmACPKM struct {
	newBlock      func([]byte) (cipher.Block, error)
	block         cipher.Block // initial key K, used for H and E_K(ICB_0)
	key           []byte       // initial key K
	blockSize     int
	sectionBlocks int
	nonceSize     int
	tagSize       int
}

// NewGCMACPKM returns a cipher.AEAD implementing GCM-ACPKM with the Kuznyechik
// block cipher. sectionSize is the ACPKM section size N in bytes (RFC 8645
// states it in bits) and must be a positive multiple of BlockSize. The nonce
// (ICN) is 12 bytes and the tag is 16 bytes; use NewGCMACPKMWith to change
// those parameters.
//
// The section size must be the same on both sides.  NewGCMACPKM uses the
// table-driven NewCipher; to use the table-free cipher call
// NewGCMACPKMWith(NewCipherConstantTime, ...).
//
// As with any AEAD, a nonce must never be reused with the same key.
func NewGCMACPKM(key []byte, sectionSize int) (cipher.AEAD, error) {
	return NewGCMACPKMWith(NewCipher, key, sectionSize, 12, 16)
}

// NewGCMACPKMWith is like NewGCMACPKM but uses newBlock to construct block
// ciphers. It is useful for testing the mode with other 128-bit ciphers and
// for plugging in NewCipherConstantTime.
//
// nonceSize is the length of the ICN in bytes. For a 128-bit block the RFC
// requires the incremented part c = 8*(16-nonceSize) bits to satisfy
// 32 <= c <= 64, so nonceSize must be between 8 and 12 bytes. tagSize must be
// between 4 and 16 bytes.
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
	if n != 16 {
		return nil, errors.New("kuznec: NewGCMACPKM: only 128-bit block ciphers are supported")
	}
	if sectionSize <= 0 || sectionSize%n != 0 {
		return nil, SectionSizeError(sectionSize)
	}
	if nonceSize < n/2 || nonceSize > 3*n/4 {
		return nil, ICNError(nonceSize)
	}
	if tagSize < 4 || tagSize > n {
		return nil, TagSizeError(tagSize)
	}
	return &gcmACPKM{
		newBlock:      newBlock,
		block:         block,
		key:           append([]byte(nil), key...),
		blockSize:     n,
		sectionBlocks: sectionSize / n,
		nonceSize:     nonceSize,
		tagSize:       tagSize,
	}, nil
}

// NonceSize returns the required nonce (ICN) length in bytes.
func (g *gcmACPKM) NonceSize() int { return g.nonceSize }

// Overhead returns the tag length in bytes.
func (g *gcmACPKM) Overhead() int { return g.tagSize }

func (g *gcmACPKM) checkNonce(nonce []byte) {
	if len(nonce) != g.nonceSize {
		panic("kuznec: GCM-ACPKM: nonce must be " + strconv.Itoa(g.nonceSize) + " bytes")
	}
}

// maxBytes returns the largest allowed plaintext length. RFC 8645 requires
// at most 2^{c-1}-2 blocks; the GCM bit limit is far larger for the supported
// nonce sizes, so the block limit is what matters.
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

// icb0 returns ICB_0 = ICN || 0^{c-1} || 1.
func (g *gcmACPKM) icb0(nonce []byte) []byte {
	icb0 := make([]byte, g.blockSize)
	copy(icb0, nonce)
	icb0[g.blockSize-1] = 1
	return icb0
}

// Seal encrypts and authenticates plaintext, authenticates additionalData,
// and appends the result (ciphertext followed by the tag) to dst.
func (g *gcmACPKM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	g.checkNonce(nonce)
	g.checkSizesSeal(len(plaintext), len(additionalData))

	icb0 := g.icb0(nonce)
	ct := g.gctr(icb0, plaintext)
	tag := g.tag(icb0, additionalData, ct)

	ret, out := sliceForAppend(dst, len(ct)+g.tagSize)
	copy(out, ct)
	copy(out[len(ct):], tag)
	return ret
}

// Open verifies and decrypts ciphertext (ciphertext followed by the tag),
// authenticates additionalData, and appends the plaintext to dst. If the tag
// is invalid, Open returns ErrGCMACPKMOpen and leaves dst unchanged.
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
	want := g.tag(icb0, additionalData, ct)
	if subtle.ConstantTimeCompare(want, tag) != 1 {
		return nil, ErrGCMACPKMOpen
	}

	pt := g.gctr(icb0, ct)
	ret, out := sliceForAppend(dst, len(pt))
	copy(out, pt)
	return ret, nil
}

// tag computes MSB_t(E_K(ICB_0) xor GHASH(A, C)).
func (g *gcmACPKM) tag(icb0, ad, ct []byte) []byte {
	var h, ek, s [16]byte
	var zero [16]byte
	g.block.Encrypt(h[:], zero[:])
	s = ghash(h[:], ad, ct)
	g.block.Encrypt(ek[:], icb0)
	for i := range ek {
		ek[i] ^= s[i]
	}
	return ek[:g.tagSize]
}

// gctr applies GCTR: counter mode with the counter incremented in its low c
// bits and the key re-derived with ACPKM at every section boundary.
func (g *gcmACPKM) gctr(icb0, data []byte) []byte {
	out := make([]byte, len(data))
	if len(data) == 0 {
		return out
	}
	block := g.block
	key := g.key
	ctr := append([]byte(nil), icb0...)
	var ks [16]byte
	idx := 0
	for off := 0; off < len(data); {
		if idx > 0 && idx%g.sectionBlocks == 0 {
			nextKey, err := ACPKM(block, key)
			if err != nil {
				panic(err)
			}
			nextBlock, err := g.newBlock(nextKey)
			if err != nil {
				panic(err)
			}
			if nextBlock == nil {
				panic("kuznec: GCM-ACPKM: block constructor returned nil")
			}
			key, block = nextKey, nextBlock
		}
		incCounter(ctr[g.nonceSize:])
		block.Encrypt(ks[:], ctr)
		m := len(data) - off
		if m > g.blockSize {
			m = g.blockSize
		}
		for i := 0; i < m; i++ {
			out[off+i] = data[off+i] ^ ks[i]
		}
		off += m
		idx++
	}
	return out
}

// ghash computes GHASH(A, C) as defined for GCM (RFC 8645, section 6.2.3).
func ghash(h, a, c []byte) [16]byte {
	var y, pad [16]byte
	aLen, cLen := len(a), len(c)

	for len(a) >= 16 {
		for i := 0; i < 16; i++ {
			y[i] ^= a[i]
		}
		gcmMul(&y, &y, (*[16]byte)(h))
		a = a[16:]
	}
	if len(a) > 0 {
		clear(pad[:])
		copy(pad[:], a)
		for i := 0; i < 16; i++ {
			y[i] ^= pad[i]
		}
		gcmMul(&y, &y, (*[16]byte)(h))
	}

	for len(c) >= 16 {
		for i := 0; i < 16; i++ {
			y[i] ^= c[i]
		}
		gcmMul(&y, &y, (*[16]byte)(h))
		c = c[16:]
	}
	if len(c) > 0 {
		clear(pad[:])
		copy(pad[:], c)
		for i := 0; i < 16; i++ {
			y[i] ^= pad[i]
		}
		gcmMul(&y, &y, (*[16]byte)(h))
	}

	var lens [16]byte
	binary.BigEndian.PutUint64(lens[0:8], uint64(aLen)*8)
	binary.BigEndian.PutUint64(lens[8:16], uint64(cLen)*8)
	for i := 0; i < 16; i++ {
		y[i] ^= lens[i]
	}
	gcmMul(&y, &y, (*[16]byte)(h))
	return y
}

// gcmMul sets dst = x*y in GF(2^128) as defined for GCM: the leftmost bit of
// a block is the coefficient of x^0 and the reduction polynomial is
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
		// Reduction is applied with a mask rather than a branch: V is
		// derived from the secret hash key H, so branching on its bits
		// would leak H through timing.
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
