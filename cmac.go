package kuznec

import (
	"crypto/cipher"
	"errors"
	"hash"
	"strconv"
)

// MACSizeError is returned by NewMAC when the requested tag size is not
// between 1 and the block size.
type MACSizeError int

func (e MACSizeError) Error() string {
	return "kuznec: invalid MAC size " + strconv.Itoa(int(e)) +
		" bytes (must be between 1 and the block size)"
}

// cmac implements the message authentication code (MAC) mode of GOST R
// 34.13-2015, which is OMAC1 (CMAC) as defined in RFC 4493.
type cmac struct {
	block   cipher.Block
	n       int
	k1, k2  []byte
	x       []byte // chaining value
	buf     []byte // pending bytes, len(buf) <= n
	tagSize int
}

// NewMAC returns a hash.Hash implementing the message authentication code
// (MAC) mode of GOST R 34.13-2015 for the given block cipher. It is OMAC1,
// also known as CMAC (RFC 4493).
//
// block must have a 64-bit or 128-bit block. tagSize selects how many bytes
// Sum returns; GOST R 34.13-2015 commonly uses half a block (8 bytes for
// Kuznyechik), while RFC 4493 examples use the full block.
func NewMAC(block cipher.Block, tagSize int) (hash.Hash, error) {
	if block == nil {
		return nil, errors.New("kuznec: NewMAC: nil block cipher")
	}
	n := block.BlockSize()
	if n != 8 && n != 16 {
		return nil, errors.New("kuznec: NewMAC: block size must be 64 or 128 bits")
	}
	if tagSize < 1 || tagSize > n {
		return nil, MACSizeError(tagSize)
	}

	c := &cmac{
		block:   block,
		n:       n,
		x:       make([]byte, n),
		buf:     make([]byte, 0, n),
		tagSize: tagSize,
	}
	var zero [16]byte
	l := make([]byte, n)
	block.Encrypt(l, zero[:n])
	c.k1 = cmacShift(l, n, cmacRb(n))
	c.k2 = cmacShift(c.k1, n, cmacRb(n))
	return c, nil
}

// NewCMAC is an alias for NewMAC, named after the more common CMAC acronym.
func NewCMAC(block cipher.Block, tagSize int) (hash.Hash, error) {
	return NewMAC(block, tagSize)
}

// MACSum computes the MAC of data in one call.
func MACSum(block cipher.Block, data []byte, tagSize int) ([]byte, error) {
	h, err := NewMAC(block, tagSize)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// cmacRb returns the reduction constant for a block size: R_64 = 0^{59}||11011
// and R_128 = 0^{120}||10000111 (RFC 8645, section 6.3.6).
func cmacRb(n int) byte {
	if n == 8 {
		return 0x1B
	}
	return 0x87
}

// cmacShift returns in shifted left by one bit in GF(2^n), reduced by rb when
// the most significant bit is set.
func cmacShift(in []byte, n int, rb byte) []byte {
	out := make([]byte, n)
	var carry byte
	for i := n - 1; i >= 0; i-- {
		next := in[i] >> 7
		out[i] = in[i]<<1 | carry
		carry = next
	}
	// Apply the reduction with a mask rather than a branch: in is derived
	// from the secret key, so a data-dependent branch would leak its top bit.
	out[n-1] ^= rb & (0 - (in[0] >> 7))
	return out
}

func (c *cmac) Size() int      { return c.tagSize }
func (c *cmac) BlockSize() int { return c.n }

// Write adds p to the MAC. It never returns an error.
func (c *cmac) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(c.buf) == c.n {
			// A full buffer followed by more data is a non-final block.
			c.process(c.buf)
			c.buf = c.buf[:0]
		}
		take := c.n - len(c.buf)
		if take > len(p) {
			take = len(p)
		}
		c.buf = append(c.buf, p[:take]...)
		p = p[take:]
	}
	return total, nil
}

// Sum appends the current MAC to b without changing the hash state.
func (c *cmac) Sum(b []byte) []byte {
	var m, t [16]byte
	if len(c.buf) == c.n {
		for i := 0; i < c.n; i++ {
			m[i] = c.buf[i] ^ c.k1[i]
		}
	} else {
		copy(m[:c.n], c.buf)
		m[len(c.buf)] = 0x80
		for i := 0; i < c.n; i++ {
			m[i] ^= c.k2[i]
		}
	}
	for i := 0; i < c.n; i++ {
		t[i] = c.x[i] ^ m[i]
	}
	c.block.Encrypt(t[:c.n], t[:c.n])
	return append(b, t[:c.tagSize]...)
}

// Reset resets the MAC to its initial state, keeping the derived subkeys.
func (c *cmac) Reset() {
	clear(c.x)
	c.buf = c.buf[:0]
}

func (c *cmac) process(m []byte) {
	for i := 0; i < c.n; i++ {
		c.x[i] ^= m[i]
	}
	c.block.Encrypt(c.x, c.x)
}
