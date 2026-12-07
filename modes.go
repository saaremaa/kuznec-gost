package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// SectionSizeError is returned by NewCTRACPKM and NewCTRACPKMWith when the
// section size is not a positive multiple of the block size.
type SectionSizeError int

func (e SectionSizeError) Error() string {
	return "kuznec: invalid section size " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size)"
}

// ICNError is returned by NewCTR and NewCTRACPKM when the initial counter
// nonce has a length that cannot be used with the block size.
type ICNError int

func (e ICNError) Error() string {
	return "kuznec: invalid initial counter nonce size " + strconv.Itoa(int(e)) +
		" bytes"
}

// acpkmD is the constant D from RFC 8645, section 6.2.1: the 1024-bit string
// 80 81 82 ... fe ff.
var acpkmD = func() (d [128]byte) {
	for i := range d {
		d[i] = byte(0x80 + i)
	}
	return
}()

// ACPKM computes the ACPKM key transformation defined by RFC 8645:
//
//	K' = MSB_k(E_K(D_1) | ... | E_K(D_J)),  J = ceil(k / n).
//
// block must be a cipher instance keyed with key.  The returned slice has the
// same length as key.
func ACPKM(block cipher.Block, key []byte) ([]byte, error) {
	if block == nil {
		return nil, errors.New("kuznec: ACPKM: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 || n > len(acpkmD) {
		return nil, errors.New("kuznec: ACPKM: unsupported block size")
	}
	if len(key) == 0 {
		return nil, errors.New("kuznec: ACPKM: empty key")
	}
	j := (len(key) + n - 1) / n
	if j*n > len(acpkmD) {
		return nil, errors.New("kuznec: ACPKM: key too long")
	}

	out := make([]byte, 0, j*n)
	buf := make([]byte, n)
	for i := 0; i < j; i++ {
		block.Encrypt(buf, acpkmD[i*n:(i+1)*n])
		out = append(out, buf...)
	}
	return out[:len(key)], nil
}

// ctrStream implements the counter mode of GOST R 34.13-2015: the counter
// block is ICN followed by zeros, and only its low c bits are incremented.
type ctrStream struct {
	block    cipher.Block
	ctr      []byte
	incStart int
	buf      []byte
	bufPos   int
}

// NewCTR returns a cipher.Stream implementing the counter mode (CTR) of
// GOST R 34.13-2015 for the given block cipher and initial counter nonce.
//
// icn is the ICN in V_{n-c}; for a 128-bit block its length must be between
// 4 and 12 bytes.  The c = 8*(n-len(icn)) low bits of the counter are
// incremented.  Unlike NewCTRACPKM, NewCTR never changes the key.
func NewCTR(block cipher.Block, icn []byte) (cipher.Stream, error) {
	if block == nil {
		return nil, errors.New("kuznec: NewCTR: nil block cipher")
	}
	n := block.BlockSize()
	if n <= 0 || n > 64 {
		return nil, errors.New("kuznec: NewCTR: unsupported block size")
	}
	if len(icn) < n/4 || len(icn) > n-4 {
		return nil, ICNError(len(icn))
	}

	s := &ctrStream{
		block:    block,
		ctr:      make([]byte, n),
		incStart: len(icn),
		buf:      make([]byte, n),
		bufPos:   n,
	}
	copy(s.ctr, icn)
	return s, nil
}

// XORKeyStream XORs src with the CTR keystream and writes the result to dst.
// It panics if len(dst) < len(src).  dst and src may be the same slice; other
// overlaps are not supported.
func (s *ctrStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CTR: output smaller than input")
	}
	if len(src) == 0 {
		return
	}
	for len(src) > 0 {
		if s.bufPos == len(s.buf) {
			s.block.Encrypt(s.buf, s.ctr)
			s.bufPos = 0
			incCounter(s.ctr[s.incStart:])
		}
		n := len(s.buf) - s.bufPos
		if n > len(src) {
			n = len(src)
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ s.buf[s.bufPos+i]
		}
		dst = dst[n:]
		src = src[n:]
		s.bufPos += n
	}
}

// ctrACPKM implements the CTR-ACPKM stream cipher of RFC 8645, section 6.2.2.
type ctrACPKM struct {
	newBlock func([]byte) (cipher.Block, error)
	block    cipher.Block
	key      []byte // current section key
	ctr      []byte // current counter block
	incStart int    // first byte of the incremented part of ctr

	sectionBlocks  int // blocks per section
	blockInSection int

	buf    []byte // current keystream block
	bufPos int

	err error
}

// NewCTRACPKM returns a cipher.Stream implementing the CTR-ACPKM encryption
// mode of GOST R 34.13-2015 (RFC 8645) with the Kuznyechik block cipher.
//
// key must be KeySize bytes.  icn is the initial counter nonce ICN in
// V_{n-c}; for a 128-bit block its length must be between 4 and 12 bytes.
// sectionSize is the section size N in bytes (RFC 8645 states it in bits) and
// must be a positive multiple of BlockSize.
//
// The section size must be the same on both sides.  The gost-engine
// implementation (OpenSSL 3) of Kuznyechik CTR-ACPKM uses 4096 bytes; very
// small sections are useful only for testing and slow encryption down
// considerably.
//
// NewCTRACPKM uses the table-driven NewCipher.  To use the table-free cipher
// call NewCTRACPKMWith(NewCipherConstantTime, ...).
//
// The returned stream is stateful: successive calls to XORKeyStream continue
// the same message.  Create a new stream for every message and use a unique
// ICN for every message encrypted under the same key.
func NewCTRACPKM(key, icn []byte, sectionSize int) (cipher.Stream, error) {
	return NewCTRACPKMWith(NewCipher, key, icn, sectionSize)
}

// NewCTRACPKMWith is like NewCTRACPKM but uses newBlock to construct block
// ciphers.  It is useful for testing the mode with other ciphers and for
// plugging in NewCipherConstantTime.  The initial cipher is newBlock(key);
// section keys are derived with ACPKM and passed to newBlock as well.
func NewCTRACPKMWith(newBlock func([]byte) (cipher.Block, error), key, icn []byte, sectionSize int) (cipher.Stream, error) {
	if newBlock == nil {
		return nil, errors.New("kuznec: NewCTRACPKMWith: nil block constructor")
	}
	block, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	if block == nil {
		return nil, errors.New("kuznec: NewCTRACPKMWith: block constructor returned nil")
	}
	return newCTRACPKM(block, key, icn, sectionSize, newBlock)
}

func newCTRACPKM(block cipher.Block, key, icn []byte, sectionSize int, newBlock func([]byte) (cipher.Block, error)) (*ctrACPKM, error) {
	n := block.BlockSize()
	if n <= 0 || n > 64 {
		return nil, errors.New("kuznec: NewCTRACPKM: unsupported block size")
	}
	if sectionSize <= 0 || sectionSize%n != 0 {
		return nil, SectionSizeError(sectionSize)
	}
	// c = 8*(n - len(icn)) is the number of counter bits.  RFC 8645
	// requires 32 <= c <= 3n/4.
	if len(icn) < n/4 || len(icn) > n-4 {
		return nil, ICNError(len(icn))
	}
	if len(key) == 0 {
		return nil, errors.New("kuznec: NewCTRACPKM: empty key")
	}

	s := &ctrACPKM{
		newBlock:      newBlock,
		block:         block,
		key:           append([]byte(nil), key...),
		ctr:           make([]byte, n),
		incStart:      len(icn),
		sectionBlocks: sectionSize / n,
		buf:           make([]byte, n),
		bufPos:        n,
	}
	copy(s.ctr, icn)
	return s, nil
}

// XORKeyStream XORs src with the CTR-ACPKM keystream and writes the result to
// dst.  It panics if len(dst) < len(src).  dst and src may be the same slice;
// other overlaps are not supported.
func (s *ctrACPKM) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CTR-ACPKM: output smaller than input")
	}
	if len(src) == 0 {
		return
	}
	for len(src) > 0 {
		if s.bufPos == len(s.buf) {
			s.nextBlock()
			s.bufPos = 0
		}
		n := len(s.buf) - s.bufPos
		if n > len(src) {
			n = len(src)
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ s.buf[s.bufPos+i]
		}
		dst = dst[n:]
		src = src[n:]
		s.bufPos += n
	}
}

func (s *ctrACPKM) nextBlock() {
	if s.err != nil {
		panic(s.err)
	}
	if s.blockInSection == s.sectionBlocks {
		key, err := ACPKM(s.block, s.key)
		if err != nil {
			s.err = err
			panic(err)
		}
		block, err := s.newBlock(key)
		if err != nil {
			s.err = err
			panic(err)
		}
		if block == nil {
			s.err = errors.New("kuznec: CTR-ACPKM: block constructor returned nil")
			panic(s.err)
		}
		s.block = block
		s.key = key
		s.blockInSection = 0
	}

	s.block.Encrypt(s.buf, s.ctr)
	s.blockInSection++
	incCounter(s.ctr[s.incStart:])
}

// incCounter increments the big-endian integer in b modulo 2^{8*len(b)}.
func incCounter(b []byte) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}
