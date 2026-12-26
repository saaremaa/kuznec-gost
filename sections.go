package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// ErrCounterExhausted - значение panic, используемое режимами со счётчиком
// (CTR, CTR-ACPKM, CTR-ACPKM-Master), когда сообщение настолько длинно, что
// c-битный счётчик переполнился бы. Переполнение счётчика привело бы к
// повторному использованию блоков ключевого потока, поэтому поток отказывается
// продолжать работу.
var ErrCounterExhausted = errors.New("kuznec: CTR counter exhausted (message too long for this ICN size)")

// ErrMessageTooLong - значение panic режимов ACPKM-Master (и ошибка
// ACPKMMaster) для сообщения, которому требуется больше ключевого материала
// секций, чем допускает RFC 8645, раздел 6.3.1: общий ключевой материал d*l
// не должен превышать n*2^{n/2-1} бит, что ограничивает длину сообщения
// m_max = N * (n * 2^{n/2-1} / d) бит (d - ключевой материал одной секции:
// k бит или k+n бит для OMAC-ACPKM-Master). Это другое условие, нежели
// ErrCounterExhausted, которое относится к счётчику данных.
var ErrMessageTooLong = errors.New("kuznec: message longer than the maximum m_max of the re-keying mode (RFC 8645)")

// FrequencyError возвращается конструкторами ACPKM-Master, когда частота
// мастер-ключа T* не является положительным кратным как размера блока, так и
// размера ключевого материала одной секции.
type FrequencyError int

func (e FrequencyError) Error() string {
	return "kuznec: invalid master key frequency " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size and of the section key material size)"
}

// MasterConfig хранит параметры механизма перевыработки ключа ACPKM-Master
// (RFC 8645, раздел 6.3). Все размеры в байтах (в RFC они заданы в битах).
type MasterConfig struct {
	// SectionSize - размер секции N: после стольких байт сообщения режим
	// переключается на следующий ключ секции. Должен быть положительным
	// кратным размеру блока.
	SectionSize int

	// KeyFrequency - частота мастер-ключа T*: после стольких байт
	// производного ключевого материала сам мастер-ключ преобразуется с
	// помощью ACPKM. Должен быть положительным кратным размеру блока и
	// размеру ключевого материала одной секции (длине ключа или длине ключа
	// плюс размер блока для OMAC-ACPKM-Master).
	KeyFrequency int

	// NewBlock создаёт блочные шифры из ключей. Он вызывается один раз на
	// секцию и должен каждый раз возвращать новый шифр, потому что режим
	// уничтожает созданные им шифры при переходе к следующей секции. Если
	// nil, используется NewCipher (табличный Kuznyechik).
	NewBlock func(key []byte) (cipher.Block, error)
}

func (c MasterConfig) newBlock() func([]byte) (cipher.Block, error) {
	if c.NewBlock != nil {
		return c.NewBlock
	}
	return NewCipher
}

// check проверяет конфигурацию относительно размера блока n и размера d
// ключевого материала одной секции.
func (c MasterConfig) check(n, d int) error {
	if c.SectionSize <= 0 || c.SectionSize%n != 0 {
		return SectionSizeError(c.SectionSize)
	}
	if c.KeyFrequency <= 0 || c.KeyFrequency%n != 0 || c.KeyFrequency%d != 0 {
		return FrequencyError(c.KeyFrequency)
	}
	return nil
}

// Ограничения длины ключа из RFC 8645 для режимов с перевыработкой ключа:
// 128 <= k <= 512 бит.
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

// wiper реализуется шифрами, способными уничтожить своё расписание ключей.
// Режимы вызывают его только для шифров, которые они создали сами и больше не
// нужны.
type wiper interface{ wipe() }

func wipeBlock(b cipher.Block) {
	if w, ok := b.(wiper); ok {
		w.wipe()
	}
}

// sectionSource создаёт блочный шифр для каждой следующей секции одного
// сообщения.
type sectionSource interface {
	// next возвращает шифр для следующей секции. Он уничтожает шифр
	// предыдущей секции, если источник владеет им. При ошибке источник
	// остаётся без изменений.
	next() (cipher.Block, error)
	// close уничтожает весь ключевой материал, который ещё хранит источник.
	close()
	// hold не даёт уничтожать ключи пройденных секций до release.
	hold()
	release()
}

// sectionCursor отслеживает позицию внутри текущей секции и запрашивает у
// источника новый шифр на каждой границе секции. Новая секция начинается
// лениво, только когда блок действительно нужно обработать.
type sectionCursor struct {
	src           sectionSource
	block         cipher.Block
	sectionBlocks int
	used          int
}

// cipher возвращает шифр для обработки следующего блока.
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

// acpkmChain реализует цепочку ключей ACPKM без мастер-ключа:
// K^1 = K и K^{i+1} = ACPKM(K^i).
type acpkmChain struct {
	retirer
	newBlock func([]byte) (cipher.Block, error)
	key      []byte       // ключ cur; принадлежит структуре
	cur      cipher.Block // шифр текущей секции
	curOwned bool         // можно ли уничтожить cur
	started  bool
	inPlace  bool   // newBlock встроенный: ключ можно менять в том же объекте
	spare    []byte // буфер следующего ключа при смене на месте
}

// newACPKMChain возвращает цепочку, начинающуюся с ключа key. Если first не
// nil, это должен быть шифр с ключом key, который используется для первой
// секции; firstOwned указывает, может ли цепочка уничтожить его.
func newACPKMChain(newBlock func([]byte) (cipher.Block, error), key []byte, first cipher.Block, firstOwned bool) *acpkmChain {
	return &acpkmChain{
		newBlock: newBlock,
		key:      append([]byte(nil), key...),
		cur:      first,
		curOwned: firstOwned,
		inPlace:  isBuiltinConstructor(newBlock),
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
	// Пока ключи удерживаются для горутин, менять объект нельзя.
	if c.inPlace && c.curOwned && !c.held && len(c.key) == KeySize {
		if r, ok := c.cur.(rekeyer); ok {
			if c.spare == nil {
				c.spare = make([]byte, KeySize)
			}
			n := c.cur.BlockSize()
			for i := 0; i < KeySize; i += n {
				c.cur.Encrypt(c.spare[i:i+n], acpkmD[i:i+n])
			}
			r.rekey(c.spare)
			c.key, c.spare = c.spare, c.key
			clear(c.spare)
			return c.cur, nil
		}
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
		c.drop(c.cur)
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

// masterKDF генерирует ключевой материал секций ACPKM-Master:
//
//	K[1] | ... | K[l] = CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l})
//
// (RFC 8645, раздел 6.3.1). Он вырабатывает материал лениво, по d байт за раз,
// поэтому сообщение любой длины можно обработать при постоянном объёме
// памяти.
type masterKDF struct {
	stream *ctrACPKM
	zero   []byte
	buf    []byte
	n      int // размер блока базового шифра
}

// newMasterKDF строит генератор. block0 должен быть шифром с ключом key;
// генератор забирает его в собственность. d - размер ключевого материала на
// секцию.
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
	s.keyStream = true
	return &masterKDF{
		stream: s,
		zero:   make([]byte, d),
		buf:    make([]byte, d),
		n:      n,
	}, nil
}

// next возвращает ключевой материал следующей секции. Срез действителен до
// следующего вызова; вызывающая сторона должна очистить его после
// использования.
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

// masterChain реализует sectionSource поверх masterKDF для режимов, у которых
// ключ секции - первые keyLen байт ключевого материала.
type masterChain struct {
	retirer
	kdf      *masterKDF
	newBlock func([]byte) (cipher.Block, error)
	keyLen   int
	cur      cipher.Block
	curOwned bool
	first    cipher.Block // необязательный общий шифр для секции 1 (не принадлежит структуре)
	started  bool
}

func (c *masterChain) next() (cipher.Block, error) {
	mat, err := c.kdf.next()
	if err != nil {
		return nil, err
	}
	defer clear(mat)

	if c.curOwned && !c.held && c.keyLen == KeySize && isBuiltinConstructor(c.newBlock) {
		if r, ok := c.cur.(rekeyer); ok {
			r.rekey(mat[:c.keyLen])
			return c.cur, nil
		}
	}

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
		c.drop(c.cur)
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

// ACPKMMaster вырабатывает l*d байт ключевого материала секций из
// мастер-ключа с помощью алгоритма ACPKM-Master из RFC 8645, раздел 6.3.1:
//
//	ACPKM-Master(T*, K, d, l) = CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l})
//
// cfg.KeyFrequency - это T*; cfg.NewBlock создаёт шифр (NewCipher, если nil);
// cfg.SectionSize не используется. Результат состоит из l последовательных
// кусков по d байт.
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
