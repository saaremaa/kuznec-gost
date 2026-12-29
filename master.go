package kuznec

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"hash"
)

// Режимы RFC 8645, раздел 6.3, с внутренней сменой ключа ACPKM-Master.
// Исходный ключ K используется только как мастер-ключ для выработки ключей
// секций (см. MasterConfig и ACPKMMaster); каждая секция сообщения (N байт)
// обрабатывается своим ключом. По сравнению с обычным ACPKM это даёт обратную
// стойкость ключей секций, но требует дополнительных вычислений каждые T* байт
// выработанного ключевого материала.
//
// Ключевой поток выработки ключа - CTR со счётчиком в половину блока. Если
// сообщению потребуется больше материала, чем адресует счётчик, режим
// паникует с ErrCounterExhausted, а не повторяет ключевой материал. Для
// 128-битного блока этот предел далеко за пределами практических размеров.

// masterSetup проверяет параметры, общие для режимов ACPKM-Master, ключевым
// материалом секции которых является сам ключ, и возвращает генератор
// выработки ключа и размер блока.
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

// newMasterSource создаёт источник секций для режимов, ключ секции которых
// является всем ключевым материалом.
func newMasterSource(key []byte, cfg MasterConfig) (src sectionSource, n int, err error) {
	kdf, n, err := masterSetup(key, cfg)
	if err != nil {
		return nil, 0, err
	}
	return &masterChain{kdf: kdf, newBlock: cfg.newBlock(), keyLen: len(key)}, n, nil
}

// NewCTRACPKMMaster возвращает cipher.Stream, реализующий режим шифрования
// CTR-ACPKM-Master из RFC 8645, раздел 6.3.2.
//
// key - мастер-ключ (от 16 до 64 байт). icn - начальный счётчик (ICN): для
// 128-битного блока его длина должна быть от 4 до 12 байт. Используйте
// уникальный ICN для каждого сообщения под одним и тем же ключом. Размер
// секции N и частоту мастер-ключа T* см. в MasterConfig.
//
// Поток имеет состояние и паникует с ErrCounterExhausted вместо того, чтобы
// допустить переполнение счётчика.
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

// NewGCMACPKMMaster возвращает cipher.AEAD, реализующий режим
// аутентифицированного шифрования GCM-ACPKM-Master из RFC 8645, раздел 6.3.3.
// Поддерживаются только блочные шифры с 128-битным блоком.
//
// key - мастер-ключ (от 16 до 64 байт). nonceSize - длина ICN в байтах (от 8
// до 12), tagSize - длина тега (от 4 до 16); обычно выбирают 12 и 16. Размер
// секции N и частоту мастер-ключа T* см. в MasterConfig. Как и в любом
// AEAD, nonce никогда не должен повторяться с одним и тем же ключом.
func NewGCMACPKMMaster(key []byte, nonceSize, tagSize int, cfg MasterConfig) (cipher.AEAD, error) {
	kdf, n, err := masterSetup(key, cfg)
	if err != nil {
		return nil, err
	}
	if err := checkGCMParams("NewGCMACPKMMaster", n, cfg.SectionSize, nonceSize, tagSize); err != nil {
		kdf.close()
		return nil, err
	}

	// K^1 - первый ключ секции; он также задаёт ключи для H и E_K(ICB_0).
	// Экземпляр держит для него собственный долгоживущий шифр.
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
	var zero [32]byte
	k1.Encrypt(g.h[:n], zero[:n])
	return g, nil
}

// cbcMaster реализует CBC-ACPKM-Master (RFC 8645, раздел 6.3.4).
type cbcMaster struct {
	workers int // только расшифрование; 0 - последовательный режим
	cursor  sectionCursor
	n       int
	prev    []byte // C_{j-1}
	tmp     []byte
	decrypt bool
}

// NewCBCACPKMMasterEncrypter возвращает cipher.BlockMode, выполняющий
// шифрование в режиме CBC-ACPKM-Master (RFC 8645, раздел 6.3.4). iv должен
// быть ровно один блок и быть непредсказуемым. Входные данные каждого вызова
// CryptBlocks должны быть кратны размеру блока; дополнение - забота
// вызывающего. Параметры см. в MasterConfig.
func NewCBCACPKMMasterEncrypter(key, iv []byte, cfg MasterConfig) (cipher.BlockMode, error) {
	return newCBCMaster(key, iv, cfg, false)
}

// NewCBCACPKMMasterDecrypter - расшифровывающий аналог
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

// CryptBlocks шифрует или расшифровывает целые блоки. Он паникует, если
// len(src) не кратен размеру блока, если dst слишком мал или если ключ секции
// не может быть выработан. dst и src могут быть одним и тем же срезом.
func (c *cbcMaster) CryptBlocks(dst, src []byte) {
	n := c.n
	if len(src)%n != 0 {
		panic("kuznec: CBC-ACPKM-Master: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("kuznec: CBC-ACPKM-Master: output smaller than input")
	}
	if c.decrypt && len(src) >= 2*n {
		c.decryptBulk(dst, src)
		return
	}
	for len(src) > 0 {
		block, err := c.cursor.cipher()
		if err != nil {
			panic(err)
		}
		if c.decrypt {
			copy(c.tmp, src[:n])
			block.Decrypt(dst[:n], src[:n])
			subtle.XORBytes(dst[:n], dst[:n], c.prev)
			copy(c.prev, c.tmp)
		} else {
			subtle.XORBytes(c.tmp, src[:n], c.prev)
			block.Encrypt(dst[:n], c.tmp)
			copy(c.prev, dst[:n])
		}
		dst, src = dst[n:], src[n:]
	}
}

// cfbMaster реализует CFB-ACPKM-Master (RFC 8645, раздел 6.3.5).
type cfbMaster struct {
	workers int // только расшифрование; 0 - последовательный режим
	cursor  sectionCursor
	n       int
	reg     []byte // C_{j-1}
	ks      []byte // E_{K^i}(C_{j-1}) для текущего блока
	ksPos   int
	feed    []byte // собираемый C_j
	decrypt bool
}

// NewCFBACPKMMasterEncrypter возвращает cipher.Stream, выполняющий шифрование
// в режиме CFB-ACPKM-Master (RFC 8645, раздел 6.3.5). iv должен быть ровно
// один блок и быть непредсказуемым. Параметры см. в MasterConfig.
func NewCFBACPKMMasterEncrypter(key, iv []byte, cfg MasterConfig) (cipher.Stream, error) {
	return newCFBMaster(key, iv, cfg, false)
}

// NewCFBACPKMMasterDecrypter - расшифровывающий аналог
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

// XORKeyStream шифрует или расшифровывает src в dst. Он паникует, если
// len(dst) < len(src) или если ключ секции не может быть выработан. dst и
// src могут быть одним и тем же срезом; другие перекрытия не поддерживаются.
func (s *cfbMaster) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CFB-ACPKM-Master: output smaller than input")
	}
	for len(src) > 0 {
		if s.ksPos == s.n {
			if s.decrypt && len(src) >= 2*s.n {
				done := s.decryptBulk(dst, src)
				dst, src = dst[done:], src[done:]
				continue
			}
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

// omacMaster реализует OMAC-ACPKM-Master (RFC 8645, раздел 6.3.6).
type omacMaster struct {
	newBlock func([]byte) (cipher.Block, error)
	key      []byte // мастер-ключ K
	freq     int
	k, n     int // длина ключа и размер блока в байтах
	tagSize  int

	sectionBlocks int
	kdf           *masterKDF
	section       int          // индекс загруженной секции, начиная с 0
	cur           cipher.Block // K^section
	sub           []byte       // K^section_1, n байт

	x    []byte // цепное значение C_{j-1}
	buf  []byte // отложенный (возможно, последний) блок, len <= n
	done int    // число блоков, уже свёрнутых в x
}

// NewOMACACPKMMaster возвращает hash.Hash, вычисляющий код аутентификации
// сообщения (имитовставку) OMAC-ACPKM-Master из RFC 8645, раздел 6.3.6.
//
// key - мастер-ключ (от 16 до 64 байт). Размер блока должен быть 64 или 128
// бит; tagSize - от 1 до размера блока. Ключевой материал каждой секции
// состоит из ключа секции и следующего за ним подиключом размера блока,
// поэтому cfg.KeyFrequency должен быть кратен сумме длины ключа и размера
// блока. Пустое сообщение обрабатывается как один пустой дополненный блок.
// Параметры см. в MasterConfig.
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
	if n != 8 && n != 16 && n != 32 {
		return nil, errors.New("kuznec: NewOMACACPKMMaster: block size must be 64, 128 or 256 bits")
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

// start (пере)инициализирует выработку ключа и загружает секцию 0.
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

// loadNext вырабатывает ключевой материал следующей секции.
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

// Write добавляет p к имитовставке. Он паникует, если ключ секции не может
// быть выработан.
func (m *omacMaster) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(m.buf) == m.n {
			// Полный отложенный блок с последующими данными не является
			// последним.
			subtle.XORBytes(m.x, m.x, m.buf)
			m.cur.Encrypt(m.x, m.x)
			m.buf = m.buf[:0]
			m.done++
			// Блок, который начинается сейчас, относится к секции
			// done/sectionBlocks.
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

// Sum добавляет текущую имитовставку к b, не изменяя состояние хеша.
func (m *omacMaster) Sum(b []byte) []byte {
	var last, t, sk [32]byte
	copy(last[:m.n], m.buf)
	if len(m.buf) == m.n {
		copy(sk[:m.n], m.sub) // Generate_Subkey с r = n возвращает K1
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

// Reset восстанавливает начальное состояние; выработка ключа начинается
// заново с мастер-ключа. Он паникует, если первый ключ секции не может быть
// выработан.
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

// decryptBulk расшифровывает целые блоки: параллельно, если это задано и
// окупается, иначе пачками по секциям.
func (c *cbcMaster) decryptBulk(dst, src []byte) {
	n := c.n
	gr, parts := grainFor(c.cursor.block), 1
	if c.workers != 0 {
		parts = c.cursor.partsFor(c.workers, len(src), n, gr)
	}
	var err error
	if parts > 1 {
		err = chainedSections(&c.cursor, c.prev, dst, src, parts, gr.chunk, cbcDecryptBlocks)
	} else {
		sc := getScratch()
		defer putScratch(sc)
		err = c.cursor.sequential(len(src)/n, func(b cipher.Block, lo, hi int) {
			copy(c.tmp, src[(hi-1)*n:hi*n]) // до расшифрования: dst может быть src
			cbcDecryptInto(sc[:], b, c.prev, dst[lo*n:hi*n], src[lo*n:hi*n])
			copy(c.prev, c.tmp)
		})
	}
	if err != nil {
		panic(err)
	}
}

// decryptBulk расшифровывает целые блоки на границе блока потока и возвращает
// число обработанных байт.
func (s *cfbMaster) decryptBulk(dst, src []byte) int {
	n := s.n
	done := len(src) / n * n
	dst, src = dst[:done], src[:done]
	gr, parts := grainFor(s.cursor.block), 1
	if s.workers != 0 {
		parts = s.cursor.partsFor(s.workers, done, n, gr)
	}
	var err error
	if parts > 1 {
		err = chainedSections(&s.cursor, s.reg, dst, src, parts, gr.chunk, cfbDecryptBlocks)
	} else {
		tmp := s.feed[:n] // feed свободен между блоками
		sc := getScratch()
		defer putScratch(sc)
		err = s.cursor.sequential(done/n, func(b cipher.Block, lo, hi int) {
			copy(tmp, src[(hi-1)*n:hi*n])
			cfbDecryptInto(sc[:], b, s.reg, dst[lo*n:hi*n], src[lo*n:hi*n])
			copy(s.reg, tmp)
		})
	}
	if err != nil {
		panic(err)
	}
	return done
}
