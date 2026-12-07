package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// IVSizeError is returned by the feedback-mode constructors (CBC, CFB, OFB)
// when the initialization vector is empty or its length is not a multiple of
// the block size.
type IVSizeError int

func (e IVSizeError) Error() string {
	return "kuznec: invalid IV size " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size)"
}

// ecb implements the electronic codebook (ECB) mode of GOST R 34.13-2015.
// It is a thin cipher.BlockMode wrapper: the caller is responsible for
// padding the data to a multiple of the block size.
type ecb struct {
	block   cipher.Block
	decrypt bool
}

// NewECBEncrypter returns a cipher.BlockMode that encrypts in ECB mode.
// The length of every CryptBlocks input must be a multiple of the block size.
//
// ECB encrypts equal blocks to equal ciphertext blocks and must not be used
// for data longer than one block unless the protocol requires it.
func NewECBEncrypter(block cipher.Block) (cipher.BlockMode, error) {
	return newECB(block, false)
}

// NewECBDecrypter returns a cipher.BlockMode that decrypts in ECB mode.
func NewECBDecrypter(block cipher.Block) (cipher.BlockMode, error) {
	return newECB(block, true)
}

func newECB(block cipher.Block, decrypt bool) (cipher.BlockMode, error) {
	if block == nil {
		return nil, errors.New("kuznec: ECB: nil block cipher")
	}
	if block.BlockSize() <= 0 {
		return nil, errors.New("kuznec: ECB: unsupported block size")
	}
	return &ecb{block: block, decrypt: decrypt}, nil
}

func (e *ecb) BlockSize() int { return e.block.BlockSize() }

// CryptBlocks encrypts or decrypts whole blocks. It panics if len(src) is not
// a multiple of the block size or if dst is too small.
func (e *ecb) CryptBlocks(dst, src []byte) {
	n := e.block.BlockSize()
	if len(src)%n != 0 {
		panic("kuznec: ECB: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: ECB: output smaller than input")
	}
	for len(src) > 0 {
		if e.decrypt {
			e.block.Decrypt(dst[:n], src[:n])
		} else {
			e.block.Encrypt(dst[:n], src[:n])
		}
		dst, src = dst[n:], src[n:]
	}
}

// cbc implements the cipher block chaining (CBC) mode of GOST R 34.13-2015.
//
// Unlike crypto/cipher's CBC, the initialization vector may be longer than
// one block: the standard treats the IV as the initial contents of an
// n-bit-wide feedback shift register, so an IV of k blocks seeds the first k
// steps of the chain.
type cbc struct {
	block   cipher.Block
	reg     []byte // feedback shift register, len(reg) is a multiple of n
	tmp     []byte
	decrypt bool
}

// NewCBCEncrypter returns a cipher.BlockMode that encrypts in CBC mode.
// iv must be a positive multiple of the block size. The length of every
// CryptBlocks input must be a multiple of the block size.
func NewCBCEncrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error) {
	return newCBC(block, iv, false)
}

// NewCBCDecrypter returns a cipher.BlockMode that decrypts in CBC mode.
func NewCBCDecrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error) {
	return newCBC(block, iv, true)
}

func newCBC(block cipher.Block, iv []byte, decrypt bool) (cipher.BlockMode, error) {
	if block == nil {
		return nil, errors.New("kuznec: CBC: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 {
		return nil, errors.New("kuznec: CBC: unsupported block size")
	}
	if len(iv) == 0 || len(iv)%n != 0 {
		return nil, IVSizeError(len(iv))
	}
	return &cbc{
		block:   block,
		reg:     append([]byte(nil), iv...),
		tmp:     make([]byte, n),
		decrypt: decrypt,
	}, nil
}

func (c *cbc) BlockSize() int { return c.block.BlockSize() }

// CryptBlocks encrypts or decrypts whole blocks. It panics if len(src) is not
// a multiple of the block size or if dst is too small.
func (c *cbc) CryptBlocks(dst, src []byte) {
	n := c.block.BlockSize()
	if len(src)%n != 0 {
		panic("kuznec: CBC: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: CBC: output smaller than input")
	}
	for len(src) > 0 {
		if c.decrypt {
			// Save the ciphertext block before dst may overwrite src.
			copy(c.tmp, src[:n])
			c.block.Decrypt(dst[:n], src[:n])
			for i := 0; i < n; i++ {
				dst[i] ^= c.reg[i]
			}
			c.shift(c.tmp)
		} else {
			for i := 0; i < n; i++ {
				c.tmp[i] = src[i] ^ c.reg[i]
			}
			c.block.Encrypt(dst[:n], c.tmp)
			c.shift(dst[:n])
		}
		dst, src = dst[n:], src[n:]
	}
}

// shift feeds block into the feedback register, discarding its oldest block.
func (c *cbc) shift(block []byte) {
	n := c.block.BlockSize()
	copy(c.reg, c.reg[n:])
	copy(c.reg[len(c.reg)-n:], block)
}

// fbStream implements the CFB and OFB modes of GOST R 34.13-2015. Both use an
// n-bit feedback shift register seeded with the (possibly multi-block) IV.
type fbStream struct {
	block   cipher.Block
	reg     []byte // feedback shift register
	ks      []byte // current keystream block
	ksPos   int    // bytes of ks already consumed; len(ks) means refill
	feed    []byte // block fed back into the register
	feedPos int
	started bool
	decrypt bool
	ofb     bool
}

func newFBStream(block cipher.Block, iv []byte, decrypt, ofb bool) (*fbStream, error) {
	if block == nil {
		return nil, errors.New("kuznec: feedback mode: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 {
		return nil, errors.New("kuznec: feedback mode: unsupported block size")
	}
	if len(iv) == 0 || len(iv)%n != 0 {
		return nil, IVSizeError(len(iv))
	}
	return &fbStream{
		block:   block,
		reg:     append([]byte(nil), iv...),
		ks:      make([]byte, n),
		ksPos:   n,
		feed:    make([]byte, n),
		decrypt: decrypt,
		ofb:     ofb,
	}, nil
}

// NewCFBEncrypter returns a cipher.Stream implementing the cipher feedback
// (CFB) mode of GOST R 34.13-2015. iv must be a positive multiple of the block
// size; a multi-block IV seeds the feedback shift register.
func NewCFBEncrypter(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newFBStream(block, iv, false, false)
}

// NewCFBDecrypter returns a cipher.Stream implementing CFB decryption.
func NewCFBDecrypter(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newFBStream(block, iv, true, false)
}

// NewOFB returns a cipher.Stream implementing the output feedback (OFB) mode
// of GOST R 34.13-2015. iv must be a positive multiple of the block size; a
// multi-block IV seeds the feedback shift register.
func NewOFB(block cipher.Block, iv []byte) (cipher.Stream, error) {
	return newFBStream(block, iv, false, true)
}

// XORKeyStream XORs src with the keystream and writes the result to dst.
// It panics if len(dst) < len(src). dst and src may be the same slice; other
// overlaps are not supported.
func (s *fbStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: feedback mode: output smaller than input")
	}
	for len(src) > 0 {
		if s.ksPos == len(s.ks) {
			s.refill()
		}
		m := len(s.ks) - s.ksPos
		if m > len(src) {
			m = len(src)
		}
		for i := 0; i < m; i++ {
			b := src[i]
			dst[i] = b ^ s.ks[s.ksPos+i]
			if !s.ofb {
				if s.decrypt {
					s.feed[s.feedPos+i] = b
				} else {
					s.feed[s.feedPos+i] = dst[i]
				}
			}
		}
		dst, src = dst[m:], src[m:]
		s.ksPos += m
		if !s.ofb {
			s.feedPos += m
		}
	}
}

func (s *fbStream) refill() {
	n := len(s.ks)
	if s.started {
		copy(s.reg, s.reg[n:])
		copy(s.reg[len(s.reg)-n:], s.feed)
	}
	s.block.Encrypt(s.ks, s.reg[:n])
	s.ksPos = 0
	s.started = true
	if s.ofb {
		copy(s.feed, s.ks)
		s.feedPos = n
	} else {
		s.feedPos = 0
	}
}
