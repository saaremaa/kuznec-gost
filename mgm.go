package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strconv"
)

// ErrMGMOpen is returned by Open when the ciphertext is malformed or the
// authentication tag does not match.
var ErrMGMOpen = errors.New("kuznec: MGM authentication failed")

// TagSizeError is returned by NewMGM when the requested tag size is outside
// the range allowed by RFC 9058.
type TagSizeError int

func (e TagSizeError) Error() string {
	return "kuznec: invalid MGM tag size " + strconv.Itoa(int(e)) +
		" bytes (must be between 4 and the block size)"
}

// mgm implements the Multilinear Galois Mode (MGM) of RFC 9058 /
// GOST R 34.13-2015.
type mgm struct {
	block     cipher.Block
	blockSize int
	tagSize   int
}

// mulXor computes dst ^= x*y in GF(2^n) for the configured block size.
func (m *mgm) mulXor(dst, x, y []byte) {
	if m.blockSize == 8 {
		mul64Xor(dst, x, y)
	} else {
		mul128Xor(dst, x, y)
	}
}

// NewMGM returns a cipher.AEAD implementing MGM with the given block cipher
// and authentication tag size in bytes.  block must have a 64-bit or 128-bit
// block; tagSize must be between 4 and the block size.
//
// The nonce must be exactly BlockSize bytes long and its most significant bit
// must be zero.  This represents the (n-1)-bit ICN of RFC 9058.  As with any
// AEAD, a nonce must never be reused with the same key.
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

// NonceSize returns the required nonce length, which is the block size.
func (m *mgm) NonceSize() int { return m.blockSize }

// Overhead returns the tag length in bytes.
func (m *mgm) Overhead() int { return m.tagSize }

// maxBytes returns the largest allowed value of |A|+|P| in bytes.  RFC 9058
// requires 0 < |A|+|P| < 2^{n/2} bits.
func (m *mgm) maxBytes() uint64 {
	return uint64(1) << uint(m.blockSize*4-3)
}

func (m *mgm) checkNonce(nonce []byte) {
	if len(nonce) != m.blockSize {
		panic("kuznec: MGM: nonce must be " + strconv.Itoa(m.blockSize) + " bytes")
	}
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

// Seal encrypts and authenticates plaintext, authenticates additionalData,
// and appends the result (ciphertext followed by the tag) to dst.  It returns
// the extended slice.
func (m *mgm) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	m.checkNonce(nonce)
	m.checkSizesSeal(len(plaintext), len(additionalData))

	ret, out := sliceForAppend(dst, len(plaintext)+m.tagSize)
	ct := out[:len(plaintext)]
	tag := out[len(plaintext):]

	// copy is memmove, so this also handles dst aliasing plaintext.
	copy(ct, plaintext)
	m.crypt(ct, nonce)
	m.auth(tag, ct, additionalData, nonce)
	return ret
}

// Open verifies and decrypts ciphertext (ciphertext followed by the tag),
// authenticates additionalData, and appends the plaintext to dst.  If the tag
// is invalid, Open returns ErrMGMOpen and leaves dst unchanged.
func (m *mgm) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	m.checkNonce(nonce)
	if len(ciphertext) < m.tagSize {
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
	if !ok {
		return nil, ErrMGMOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	copy(out, ct)
	m.crypt(out, nonce)
	return ret, nil
}

// crypt XORs data in place with the MGM counter-mode keystream.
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

	for len(data) >= n {
		m.block.Encrypt(ks[:n], y[:n])
		for i := 0; i < n; i++ {
			data[i] ^= ks[i]
		}
		incCounter(y[n/2 : n]) // Y_{i+1} = incr_r(Y_i)
		data = data[n:]
	}
	if len(data) > 0 {
		m.block.Encrypt(ks[:n], y[:n])
		for i := range data {
			data[i] ^= ks[i]
		}
	}
}

// auth computes the MGM tag over ct and ad and writes the first tagSize bytes
// to tag.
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

	for len(ad) >= n {
		m.block.Encrypt(h[:n], z[:n]) // H_i = E_K(Z_i)
		m.mulXor(sum[:n], h[:n], ad[:n])
		incCounter(z[:n/2]) // Z_{i+1} = incr_l(Z_i)
		ad = ad[n:]
	}
	if len(ad) > 0 {
		clear(padded[:n])
		copy(padded[:n], ad)
		m.block.Encrypt(h[:n], z[:n])
		m.mulXor(sum[:n], h[:n], padded[:n])
		incCounter(z[:n/2])
	}

	for len(ct) >= n {
		m.block.Encrypt(h[:n], z[:n])
		m.mulXor(sum[:n], h[:n], ct[:n])
		incCounter(z[:n/2])
		ct = ct[n:]
	}
	if len(ct) > 0 {
		clear(padded[:n])
		copy(padded[:n], ct)
		m.block.Encrypt(h[:n], z[:n])
		m.mulXor(sum[:n], h[:n], padded[:n])
		incCounter(z[:n/2])
	}

	m.block.Encrypt(h[:n], z[:n]) // H_{h+q+1} = E_K(Z_{h+q+1})
	putBigEndian(lens[:n/2], aBits)
	putBigEndian(lens[n/2:n], cBits)
	m.mulXor(sum[:n], h[:n], lens[:n])
	m.block.Encrypt(t[:n], sum[:n])
	copy(tag, t[:m.tagSize])
}

// mul128Xor computes dst ^= x*y in GF(2^128) modulo
// w^128 + w^7 + w^2 + w + 1.
func mul128Xor(dst, x, y []byte) {
	xhi := binary.BigEndian.Uint64(x[:8])
	xlo := binary.BigEndian.Uint64(x[8:16])
	yhi := binary.BigEndian.Uint64(y[:8])
	ylo := binary.BigEndian.Uint64(y[8:16])

	var zhi, zlo uint64
	ahi, alo := xhi, xlo
	// The low 64 bits of y correspond to degrees 0..63, the high 64
	// bits to degrees 64..127.  a is multiplied by w on every step.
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

// mul64Xor computes dst ^= x*y in GF(2^64) modulo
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

// putBigEndian stores v in b as a big-endian integer.  len(b) must be at most
// 8.
func putBigEndian(b []byte, v uint64) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

// sliceForAppend extends in by n bytes and returns the whole slice and the
// new tail, reusing in's storage when possible.  It mirrors the helper used
// by crypto/cipher's AEAD implementations.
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
