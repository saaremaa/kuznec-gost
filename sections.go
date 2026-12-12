package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// ErrCounterExhausted is the panic value used by the counter-based modes
// (CTR, CTR-ACPKM, CTR-ACPKM-Master) when a message is so long that the
// c-bit counter would wrap around.  Letting the counter wrap would reuse
// keystream blocks, so the stream refuses to continue instead.
var ErrCounterExhausted = errors.New("kuznec: CTR counter exhausted (message too long for this ICN size)")

// FrequencyError is returned by the ACPKM-Master constructors when the master
// key frequency T* is not a positive multiple of both the block size and the
// size of the per-section key material.
type FrequencyError int

func (e FrequencyError) Error() string {
	return "kuznec: invalid master key frequency " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size and of the section key material size)"
}

// MasterConfig holds the parameters of the ACPKM-Master re-keying mechanism
// (RFC 8645, section 6.3).  All sizes are in bytes (the RFC states them in
// bits).
type MasterConfig struct {
	// SectionSize is the section size N: after this many bytes of a message
	// the mode switches to the next section key.  It must be a positive
	// multiple of the block size.
	SectionSize int

	// KeyFrequency is the master key frequency T*: after this many bytes of
	// derived key material the master key itself is transformed with ACPKM.
	// It must be a positive multiple of the block size and of the size of
	// the key material of one section (the key length, or key length plus
	// block size for OMAC-ACPKM-Master).
	KeyFrequency int

	// NewBlock constructs block ciphers from keys.  It is called once per
	// section and must return a fresh cipher each time, because the mode
	// wipes the ciphers it creates when it moves to the next section.  If nil,
	// NewCipher (table-driven Kuznyechik) is used.
	NewBlock func(key []byte) (cipher.Block, error)
}

func (c MasterConfig) newBlock() func([]byte) (cipher.Block, error) {
	if c.NewBlock != nil {
		return c.NewBlock
	}
	return NewCipher
}

// check validates the configuration against the block size n and the size d
// of the key material of one section.
func (c MasterConfig) check(n, d int) error {
	if c.SectionSize <= 0 || c.SectionSize%n != 0 {
		return SectionSizeError(c.SectionSize)
	}
	if c.KeyFrequency <= 0 || c.KeyFrequency%n != 0 || c.KeyFrequency%d != 0 {
		return FrequencyError(c.KeyFrequency)
	}
	return nil
}

// Key length limits of RFC 8645 for the re-keyed modes: 128 <= k <= 512 bits.
const (
	minRekeyKey = 16
	maxRekeyKey = 64
)

func checkRekeyKeyLen(n int) error {
	if n < minRekeyKey || n > maxRekeyKey {
		return errors.New("kuznec: key length must be between 16 and 64 bytes")
	}
	return nil
}

// wiper is implemented by ciphers that can destroy their key schedule.  Modes
// call it only on ciphers they created themselves and no longer need.
type wiper interface{ wipe() }

func wipeBlock(b cipher.Block) {
	if w, ok := b.(wiper); ok {
		w.wipe()
	}
}

// sectionSource produces the block cipher for each successive section of one
// message.
type sectionSource interface {
	// next returns the cipher for the next section.  It wipes the cipher of
	// the previous section if the source owns it.  On error the source is
	// left unchanged.
	next() (cipher.Block, error)
	// close wipes all key material the source still holds.
	close()
}

// sectionCursor tracks the position inside the current section and asks its
// source for a new cipher at every section boundary.  The new section is
// started lazily, only when a block actually has to be processed.
type sectionCursor struct {
	src           sectionSource
	block         cipher.Block
	sectionBlocks int
	used          int
}

// cipher returns the cipher to use for the next block.
func (c *sectionCursor) cipher() (cipher.Block, error) {
	if c.block == nil || c.used == c.sectionBlocks {
		b, err := c.src.next()
		if err != nil {
			return nil, err
		}
		c.block, c.used = b, 0
	}
	c.used++
	return c.block, nil
}

func checkNewBlock(b cipher.Block, err error) (cipher.Block, error) {
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, errors.New("kuznec: block constructor returned nil")
	}
	return b, nil
}

// acpkmChain implements the key chain of ACPKM without a master key:
// K^1 = K and K^{i+1} = ACPKM(K^i).
type acpkmChain struct {
	newBlock func([]byte) (cipher.Block, error)
	key      []byte       // key of cur; owned
	cur      cipher.Block // cipher of the current section
	curOwned bool         // whether cur may be wiped
	started  bool
}

// newACPKMChain returns a chain starting at key.  If first is not nil it must
// be a cipher keyed with key and is used for the first section; firstOwned
// says whether the chain may wipe it.
func newACPKMChain(newBlock func([]byte) (cipher.Block, error), key []byte, first cipher.Block, firstOwned bool) *acpkmChain {
	return &acpkmChain{
		newBlock: newBlock,
		key:      append([]byte(nil), key...),
		cur:      first,
		curOwned: firstOwned,
	}
}

func (c *acpkmChain) next() (cipher.Block, error) {
	if !c.started {
		if c.cur == nil {
			b, err := checkNewBlock(c.newBlock(c.key))
			if err != nil {
				return nil, err
			}
			c.cur, c.curOwned = b, true
		}
		c.started = true
		return c.cur, nil
	}
	nextKey, err := ACPKM(c.cur, c.key)
	if err != nil {
		return nil, err
	}
	b, err := checkNewBlock(c.newBlock(nextKey))
	if err != nil {
		clear(nextKey)
		return nil, err
	}
	if c.curOwned {
		wipeBlock(c.cur)
	}
	clear(c.key)
	c.cur, c.curOwned, c.key = b, true, nextKey
	return b, nil
}

func (c *acpkmChain) close() {
	if c.curOwned && c.cur != nil {
		wipeBlock(c.cur)
	}
	clear(c.key)
	c.cur = nil
}

// masterKDF generates the section key material of ACPKM-Master:
//
//	K[1] | ... | K[l] = CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l})
//
// (RFC 8645, section 6.3.1).  It produces the material lazily, d bytes at a
// time, so a message of any length can be processed with constant memory.
type masterKDF struct {
	stream *ctrACPKM
	zero   []byte
	buf    []byte
	n      int // block size of the underlying cipher
}

// newMasterKDF builds the generator.  block0 must be a cipher keyed with key;
// the generator takes ownership of it.  d is the key material size per
// section.
func newMasterKDF(block0 cipher.Block, newBlock func([]byte) (cipher.Block, error), key []byte, freq, d int) (*masterKDF, error) {
	n := block0.BlockSize()
	if n < 8 || n > 64 {
		return nil, errors.New("kuznec: ACPKM-Master: unsupported block size")
	}
	if d <= 0 || freq <= 0 || freq%n != 0 || freq%d != 0 {
		return nil, FrequencyError(freq)
	}
	icn := make([]byte, n/2)
	for i := range icn {
		icn[i] = 0xFF
	}
	src := newACPKMChain(newBlock, key, block0, true)
	s, err := newCTRACPKMStream(src, n, icn, freq)
	if err != nil {
		src.close()
		return nil, err
	}
	return &masterKDF{
		stream: s,
		zero:   make([]byte, d),
		buf:    make([]byte, d),
		n:      n,
	}, nil
}

// next returns the key material of the next section.  The slice is valid
// until the next call; the caller should clear it once it has been used.
func (m *masterKDF) next() ([]byte, error) {
	if err := m.stream.xor(m.buf, m.zero); err != nil {
		return nil, err
	}
	return m.buf, nil
}

func (m *masterKDF) close() {
	clear(m.buf)
	m.stream.src.close()
}

// masterChain implements sectionSource on top of masterKDF for modes whose
// section key is the first keyLen bytes of the key material.
type masterChain struct {
	kdf      *masterKDF
	newBlock func([]byte) (cipher.Block, error)
	keyLen   int
	cur      cipher.Block
	curOwned bool
	first    cipher.Block // optional shared cipher for section 1 (not owned)
	started  bool
}

func (c *masterChain) next() (cipher.Block, error) {
	mat, err := c.kdf.next()
	if err != nil {
		return nil, err
	}
	defer clear(mat)

	var b cipher.Block
	owned := true
	if !c.started && c.first != nil {
		b, owned = c.first, false
	} else {
		b, err = checkNewBlock(c.newBlock(mat[:c.keyLen]))
		if err != nil {
			return nil, err
		}
	}
	if c.curOwned {
		wipeBlock(c.cur)
	}
	c.cur, c.curOwned, c.started = b, owned, true
	return b, nil
}

func (c *masterChain) close() {
	if c.curOwned && c.cur != nil {
		wipeBlock(c.cur)
	}
	c.cur = nil
	c.kdf.close()
}

// ACPKMMaster derives l*d bytes of section key material from the master key
// with the ACPKM-Master algorithm of RFC 8645, section 6.3.1:
//
//	ACPKM-Master(T*, K, d, l) = CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l})
//
// cfg.KeyFrequency is T*; cfg.NewBlock constructs the cipher (NewCipher if
// nil); cfg.SectionSize is not used.  The result consists of l consecutive
// pieces of d bytes.
func ACPKMMaster(key []byte, d, l int, cfg MasterConfig) ([]byte, error) {
	if d <= 0 || l < 0 {
		return nil, errors.New("kuznec: ACPKMMaster: d must be positive and l non-negative")
	}
	if err := checkRekeyKeyLen(len(key)); err != nil {
		return nil, err
	}
	if l > 0 && d > int(^uint(0)>>1)/l {
		return nil, errors.New("kuznec: ACPKMMaster: requested key material is too large")
	}
	newBlock := cfg.newBlock()
	block0, err := checkNewBlock(newBlock(key))
	if err != nil {
		return nil, err
	}
	kdf, err := newMasterKDF(block0, newBlock, key, cfg.KeyFrequency, d)
	if err != nil {
		wipeBlock(block0)
		return nil, err
	}
	defer kdf.close()

	out := make([]byte, 0, d*l)
	for i := 0; i < l; i++ {
		mat, err := kdf.next()
		if err != nil {
			clear(out)
			return nil, err
		}
		out = append(out, mat...)
	}
	return out, nil
}
