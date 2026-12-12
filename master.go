package kuznec

import (
	"crypto/cipher"
	"errors"
	"hash"
)

// This file implements the modes of RFC 8645, section 6.3, that re-key
// internally with the ACPKM-Master mechanism.  The initial key K is used only
// as a master key for deriving section keys (see MasterConfig and
// ACPKMMaster); every section of a message (N bytes) is processed with its own
// key.  Compared with the plain ACPKM modes they additionally give backward
// security of the section keys, at the price of some extra work every T*
// bytes of derived key material.
//
// Limits on the message length: the key stream of the key derivation is a
// CTR stream whose counter occupies half a block, so a message that would
// need more key material than the counter can address makes the mode panic
// with ErrCounterExhausted rather than repeat key material.  For a 128-bit
// block that limit is far beyond any practical message size.

// masterSetup validates the parameters common to the ACPKM-Master modes whose
// section key material is the key itself, and returns the key derivation
// generator and the block size.
func masterSetup(key []byte, cfg MasterConfig) (kdf *masterKDF, n int, err error) {
	if err := checkRekeyKeyLen(len(key)); err != nil {
		return nil, 0, err
	}
	newBlock := cfg.newBlock()
	block0, err := checkNewBlock(newBlock(key))
	if err != nil {
		return nil, 0, err
	}
	n = block0.BlockSize()
	if n < 8 || n > 64 {
		wipeBlock(block0)
		return nil, 0, errors.New("kuznec: ACPKM-Master: unsupported block size")
	}
	if err := cfg.check(n, len(key)); err != nil {
		wipeBlock(block0)
		return nil, 0, err
	}
	kdf, err = newMasterKDF(block0, newBlock, key, cfg.KeyFrequency, len(key))
	if err != nil {
		wipeBlock(block0)
		return nil, 0, err
	}
	return kdf, n, nil
}

// newMasterSource builds a section source for modes whose section key is the
// whole key material.
func newMasterSource(key []byte, cfg MasterConfig) (src sectionSource, n int, err error) {
	kdf, n, err := masterSetup(key, cfg)
	if err != nil {
		return nil, 0, err
	}
	return &masterChain{kdf: kdf, newBlock: cfg.newBlock(), keyLen: len(key)}, n, nil
}

// NewCTRACPKMMaster returns a cipher.Stream implementing the CTR-ACPKM-Master
// encryption mode of RFC 8645, section 6.3.2.
//
// key is the master key (16 to 64 bytes).  icn is the initial counter nonce:
// for a 128-bit block its length must be between 4 and 12 bytes.  Use a
// unique ICN for every message under the same key.  See MasterConfig for the
// section size N and the master key frequency T*.
//
// The stream is stateful and panics with ErrCounterExhausted instead of
// letting the counter wrap around.
func NewCTRACPKMMaster(key, icn []byte, cfg MasterConfig) (cipher.Stream, error) {
	src, n, err := newMasterSource(key, cfg)
	if err != nil {
		return nil, err
	}
	s, err := newCTRACPKMStream(src, n, icn, cfg.SectionSize)
	if err != nil {
		src.close()
		return nil, err
	}
	return s, nil
}

// NewGCMACPKMMaster returns a cipher.AEAD implementing the GCM-ACPKM-Master
// authenticated encryption mode of RFC 8645, section 6.3.3.  Only 128-bit
// block ciphers are supported.
//
// key is the master key (16 to 64 bytes).  nonceSize is the ICN length in
// bytes (8 to 12) and tagSize the tag length (4 to 16); 12 and 16 are the
// usual choices.  See MasterConfig for the section size N and the master key
// frequency T*.  As with any AEAD, a nonce must never be reused with the
// same key.
func NewGCMACPKMMaster(key []byte, nonceSize, tagSize int, cfg MasterConfig) (cipher.AEAD, error) {
	kdf, n, err := masterSetup(key, cfg)
	if err != nil {
		return nil, err
	}
	if n != 16 {
		kdf.close()
		return nil, errors.New("kuznec: NewGCMACPKMMaster: only 128-bit block ciphers are supported")
	}
	if cfg.SectionSize <= 0 || cfg.SectionSize%n != 0 {
		kdf.close()
		return nil, SectionSizeError(cfg.SectionSize)
	}
	if nonceSize < n/2 || nonceSize > 3*n/4 {
		kdf.close()
		return nil, ICNError(nonceSize)
	}
	if tagSize < 4 || tagSize > n {
		kdf.close()
		return nil, TagSizeError(tagSize)
	}

	// K^1 is the first section key; it also keys H and E_K(ICB_0).  The
	// instance keeps its own long-lived cipher for it.
	newBlock := cfg.newBlock()
	mat, err := kdf.next()
	if err != nil {
		kdf.close()
		return nil, err
	}
	k1, err := checkNewBlock(newBlock(mat))
	clear(mat)
	kdf.close()
	if err != nil {
		return nil, err
	}

	g := &gcmACPKM{
		newBlock:      newBlock,
		block:         k1,
		blockSize:     n,
		sectionBlocks: cfg.SectionSize / n,
		nonceSize:     nonceSize,
		tagSize:       tagSize,
		master: &gcmMasterParams{
			key:  append([]byte(nil), key...),
			freq: cfg.KeyFrequency,
		},
	}
	var zero [16]byte
	k1.Encrypt(g.h[:], zero[:])
	return g, nil
}

// cbcMaster implements CBC-ACPKM-Master (RFC 8645, section 6.3.4).
type cbcMaster struct {
	cursor  sectionCursor
	n       int
	prev    []byte // C_{j-1}
	tmp     []byte
	decrypt bool
}

// NewCBCACPKMMasterEncrypter returns a cipher.BlockMode that encrypts in
// CBC-ACPKM-Master mode (RFC 8645, section 6.3.4).  iv must be exactly one
// block and unpredictable.  Every CryptBlocks input must be a multiple of the
// block size; padding is up to the caller.  See MasterConfig for the
// parameters.
func NewCBCACPKMMasterEncrypter(key, iv []byte, cfg MasterConfig) (cipher.BlockMode, error) {
	return newCBCMaster(key, iv, cfg, false)
}

// NewCBCACPKMMasterDecrypter is the decrypting counterpart of
// NewCBCACPKMMasterEncrypter.
func NewCBCACPKMMasterDecrypter(key, iv []byte, cfg MasterConfig) (cipher.BlockMode, error) {
	return newCBCMaster(key, iv, cfg, true)
}

func newCBCMaster(key, iv []byte, cfg MasterConfig, decrypt bool) (cipher.BlockMode, error) {
	src, n, err := newMasterSource(key, cfg)
	if err != nil {
		return nil, err
	}
	if len(iv) != n {
		src.close()
		return nil, IVSizeError(len(iv))
	}
	if cfg.SectionSize <= 0 || cfg.SectionSize%n != 0 {
		src.close()
		return nil, SectionSizeError(cfg.SectionSize)
	}
	first, err := src.next()
	if err != nil {
		src.close()
		return nil, err
	}
	return &cbcMaster{
		cursor:  sectionCursor{src: src, block: first, sectionBlocks: cfg.SectionSize / n},
		n:       n,
		prev:    append([]byte(nil), iv...),
		tmp:     make([]byte, n),
		decrypt: decrypt,
	}, nil
}

func (c *cbcMaster) BlockSize() int { return c.n }

// CryptBlocks encrypts or decrypts whole blocks.  It panics if len(src) is not
// a multiple of the block size, if dst is too small, or if a section key
// cannot be derived.  dst and src may be the same slice.
func (c *cbcMaster) CryptBlocks(dst, src []byte) {
	n := c.n
	if len(src)%n != 0 {
		panic("kuznec: CBC-ACPKM-Master: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: CBC-ACPKM-Master: output smaller than input")
	}
	for len(src) > 0 {
		block, err := c.cursor.cipher()
		if err != nil {
			panic(err)
		}
		if c.decrypt {
			copy(c.tmp, src[:n])
			block.Decrypt(dst[:n], src[:n])
			for i := 0; i < n; i++ {
				dst[i] ^= c.prev[i]
			}
			copy(c.prev, c.tmp)
		} else {
			for i := 0; i < n; i++ {
				c.tmp[i] = src[i] ^ c.prev[i]
			}
			block.Encrypt(dst[:n], c.tmp)
			copy(c.prev, dst[:n])
		}
		dst, src = dst[n:], src[n:]
	}
}

// cfbMaster implements CFB-ACPKM-Master (RFC 8645, section 6.3.5).
type cfbMaster struct {
	cursor  sectionCursor
	n       int
	reg     []byte // C_{j-1}
	ks      []byte // E_{K^i}(C_{j-1}) for the current block
	ksPos   int
	feed    []byte // C_j being assembled
	decrypt bool
}

// NewCFBACPKMMasterEncrypter returns a cipher.Stream that encrypts in
// CFB-ACPKM-Master mode (RFC 8645, section 6.3.5).  iv must be exactly one
// block and unpredictable.  See MasterConfig for the parameters.
func NewCFBACPKMMasterEncrypter(key, iv []byte, cfg MasterConfig) (cipher.Stream, error) {
	return newCFBMaster(key, iv, cfg, false)
}

// NewCFBACPKMMasterDecrypter is the decrypting counterpart of
// NewCFBACPKMMasterEncrypter.
func NewCFBACPKMMasterDecrypter(key, iv []byte, cfg MasterConfig) (cipher.Stream, error) {
	return newCFBMaster(key, iv, cfg, true)
}

func newCFBMaster(key, iv []byte, cfg MasterConfig, decrypt bool) (cipher.Stream, error) {
	src, n, err := newMasterSource(key, cfg)
	if err != nil {
		return nil, err
	}
	if len(iv) != n {
		src.close()
		return nil, IVSizeError(len(iv))
	}
	if cfg.SectionSize <= 0 || cfg.SectionSize%n != 0 {
		src.close()
		return nil, SectionSizeError(cfg.SectionSize)
	}
	first, err := src.next()
	if err != nil {
		src.close()
		return nil, err
	}
	return &cfbMaster{
		cursor:  sectionCursor{src: src, block: first, sectionBlocks: cfg.SectionSize / n},
		n:       n,
		reg:     append([]byte(nil), iv...),
		ks:      make([]byte, n),
		ksPos:   n,
		feed:    make([]byte, 0, n),
		decrypt: decrypt,
	}, nil
}

// XORKeyStream encrypts or decrypts src into dst.  It panics if len(dst) <
// len(src) or if a section key cannot be derived.  dst and src may be the
// same slice; other overlaps are not supported.
func (s *cfbMaster) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CFB-ACPKM-Master: output smaller than input")
	}
	for len(src) > 0 {
		if s.ksPos == s.n {
			block, err := s.cursor.cipher()
			if err != nil {
				panic(err)
			}
			block.Encrypt(s.ks, s.reg)
			s.ksPos = 0
			s.feed = s.feed[:0]
		}
		m := s.n - s.ksPos
		if m > len(src) {
			m = len(src)
		}
		for i := 0; i < m; i++ {
			b := src[i]
			dst[i] = b ^ s.ks[s.ksPos+i]
			if s.decrypt {
				s.feed = append(s.feed, b)
			} else {
				s.feed = append(s.feed, dst[i])
			}
		}
		dst, src = dst[m:], src[m:]
		s.ksPos += m
		if s.ksPos == s.n {
			copy(s.reg, s.feed)
		}
	}
}

// omacMaster implements OMAC-ACPKM-Master (RFC 8645, section 6.3.6).
type omacMaster struct {
	newBlock func([]byte) (cipher.Block, error)
	key      []byte // master key K
	freq     int
	k, n     int // key length and block size in bytes
	tagSize  int

	sectionBlocks int
	kdf           *masterKDF
	section       int          // index of the loaded section, from 0
	cur           cipher.Block // K^section
	sub           []byte       // K^section_1, n bytes

	x    []byte // chaining value C_{j-1}
	buf  []byte // pending (possibly last) block, len <= n
	done int    // number of blocks already folded into x
}

// NewOMACACPKMMaster returns a hash.Hash computing the OMAC-ACPKM-Master
// message authentication code of RFC 8645, section 6.3.6.
//
// key is the master key (16 to 64 bytes).  The block size must be 64 or 128
// bits; tagSize is between 1 and the block size.  The key material of each
// section is a section key followed by a block-sized subkey, so
// cfg.KeyFrequency must be a multiple of key length plus block size.  An
// empty message is treated as one empty, padded block.  See MasterConfig for
// the parameters.
func NewOMACACPKMMaster(key []byte, tagSize int, cfg MasterConfig) (hash.Hash, error) {
	if err := checkRekeyKeyLen(len(key)); err != nil {
		return nil, err
	}
	newBlock := cfg.newBlock()
	block0, err := checkNewBlock(newBlock(key))
	if err != nil {
		return nil, err
	}
	n := block0.BlockSize()
	wipeBlock(block0)
	if n != 8 && n != 16 {
		return nil, errors.New("kuznec: NewOMACACPKMMaster: block size must be 64 or 128 bits")
	}
	if tagSize < 1 || tagSize > n {
		return nil, MACSizeError(tagSize)
	}
	if err := cfg.check(n, len(key)+n); err != nil {
		return nil, err
	}

	m := &omacMaster{
		newBlock:      newBlock,
		key:           append([]byte(nil), key...),
		freq:          cfg.KeyFrequency,
		k:             len(key),
		n:             n,
		tagSize:       tagSize,
		sectionBlocks: cfg.SectionSize / n,
		x:             make([]byte, n),
		buf:           make([]byte, 0, n),
		sub:           make([]byte, n),
	}
	if err := m.start(); err != nil {
		return nil, err
	}
	return m, nil
}

// start (re)initialises the key derivation and loads section 0.
func (m *omacMaster) start() error {
	block0, err := checkNewBlock(m.newBlock(m.key))
	if err != nil {
		return err
	}
	kdf, err := newMasterKDF(block0, m.newBlock, m.key, m.freq, m.k+m.n)
	if err != nil {
		wipeBlock(block0)
		return err
	}
	m.kdf, m.section, m.cur = kdf, -1, nil
	return m.loadNext()
}

// loadNext derives the key material of the next section.
func (m *omacMaster) loadNext() error {
	mat, err := m.kdf.next()
	if err != nil {
		return err
	}
	defer clear(mat)
	b, err := checkNewBlock(m.newBlock(mat[:m.k]))
	if err != nil {
		return err
	}
	if m.cur != nil {
		wipeBlock(m.cur)
	}
	m.cur = b
	copy(m.sub, mat[m.k:])
	m.section++
	return nil
}

func (m *omacMaster) Size() int      { return m.tagSize }
func (m *omacMaster) BlockSize() int { return m.n }

// Write adds p to the MAC.  It panics if a section key cannot be derived.
func (m *omacMaster) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(m.buf) == m.n {
			// A full pending block followed by more data is not the last.
			for i := 0; i < m.n; i++ {
				m.x[i] ^= m.buf[i]
			}
			m.cur.Encrypt(m.x, m.x)
			m.buf = m.buf[:0]
			m.done++
			// The block that starts now belongs to section done/sectionBlocks.
			if m.done/m.sectionBlocks > m.section {
				if err := m.loadNext(); err != nil {
					panic(err)
				}
			}
		}
		take := m.n - len(m.buf)
		if take > len(p) {
			take = len(p)
		}
		m.buf = append(m.buf, p[:take]...)
		p = p[take:]
	}
	return total, nil
}

// Sum appends the current MAC to b without changing the hash state.
func (m *omacMaster) Sum(b []byte) []byte {
	var last, t, sk [16]byte
	copy(last[:m.n], m.buf)
	if len(m.buf) == m.n {
		copy(sk[:m.n], m.sub) // Generate_Subkey with r = n returns K1
	} else {
		last[len(m.buf)] = 0x80
		copy(sk[:m.n], cmacShift(m.sub, m.n, cmacRb(m.n)))
	}
	for i := 0; i < m.n; i++ {
		t[i] = last[i] ^ m.x[i] ^ sk[i]
	}
	m.cur.Encrypt(t[:m.n], t[:m.n])
	out := append(b, t[:m.tagSize]...)
	clear(last[:])
	clear(sk[:])
	clear(t[:])
	return out
}

// Reset restores the initial state; the key derivation starts over from the
// master key.  It panics if the first section key cannot be derived.
func (m *omacMaster) Reset() {
	m.kdf.close()
	if m.cur != nil {
		wipeBlock(m.cur)
	}
	clear(m.x)
	m.buf = m.buf[:0]
	m.done = 0
	if err := m.start(); err != nil {
		panic(err)
	}
}
