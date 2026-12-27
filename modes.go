package kuznec

import (
	"crypto/cipher"
	"errors"
	"strconv"
)

// SectionSizeError возвращается функциями NewCTRACPKM и NewCTRACPKMWith, когда
// размер секции не является положительным кратным размера блока.
type SectionSizeError int

func (e SectionSizeError) Error() string {
	return "kuznec: invalid section size " + strconv.Itoa(int(e)) +
		" bytes (must be a positive multiple of the block size)"
}

// ICNError возвращается функциями NewCTR и NewCTRACPKM, когда начальный counter
// nonce имеет длину, которую нельзя использовать с данным размером блока.
type ICNError int

func (e ICNError) Error() string {
	return "kuznec: invalid initial counter nonce size " + strconv.Itoa(int(e)) +
		" bytes"
}

// acpkmD - константа D из RFC 8645, раздел 6.2.1: 1024-битная строка
// 80 81 82 ... fe ff.
var acpkmD = func() (d [128]byte) {
	for i := range d {
		d[i] = byte(0x80 + i)
	}
	return
}()

// ACPKM вычисляет преобразование ключа ACPKM, определённое в RFC 8645:
//
//	K' = MSB_k(E_K(D_1) | ... | E_K(D_J)),  J = ceil(k / n).
//
// block должен быть экземпляром шифра с ключом key. Возвращаемый срез имеет
// ту же длину, что и key.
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

// ctrStream реализует режим счётчика по ГОСТ Р 34.13-2015: блок счётчика
// состоит из ICN, за которым следуют нули, и инкрементируются только его
// младшие c бит.
type ctrStream struct {
	block     cipher.Block
	ctr       []byte
	incStart  int
	buf       []byte
	bufPos    int
	exhausted bool // счётчик завернулся; новые блоки создавать нельзя
	workers   int  // см. workersFor; 0 означает последовательный режим
}

// NewCTR возвращает cipher.Stream, реализующий режим счётчика (CTR) по
// ГОСТ Р 34.13-2015 для заданного блочного шифра и начального counter nonce.
//
// icn - это ICN из V_{n-c}; для 128-битного блока его длина должна быть от
// 4 до 12 байт. Инкрементируются младшие c = 8*(n-len(icn)) бит счётчика.
// В отличие от NewCTRACPKM, NewCTR никогда не меняет ключ.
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

// bulk обрабатывает целиком все блоки в начале src за один раз: несколько
// блоков за пакет и несколько горутин для больших входных данных. Возвращает
// количество обработанных байт или 0, если отказывается от обработки (меньше
// двух целых блоков или счётчик завернулся бы, а это должен точно обработать
// код ниже, работающий поблочно).
func (s *ctrStream) bulk(dst, src []byte) int {
	n := len(s.ctr)
	nb := len(src) / n
	if nb < 2 {
		return 0
	}
	var probe [64]byte
	p := probe[:n-s.incStart]
	copy(p, s.ctr[s.incStart:])
	if addCounter(p, uint64(nb)) {
		return 0
	}
	ctrXORParallel(s.block, s.ctr, s.incStart, dst[:nb*n], src[:nb*n], s.workers, false)
	return nb * n
}

// XORKeyStream выполняет XOR src с ключевым потоком CTR и записывает результат
// в dst. Паникует, если len(dst) < len(src). dst и src могут быть одним и тем
// же срезом; другие перекрытия не поддерживаются.
//
// Паникует с ErrCounterExhausted, если сообщение настолько длинное, что
// счётчик завернулся бы: повторное использование значений счётчика привело бы
// к повторному использованию ключевого потока.
func (s *ctrStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CTR: output smaller than input")
	}
	if len(src) == 0 {
		return
	}
	for len(src) > 0 {
		if s.bufPos == len(s.buf) && !s.exhausted {
			if done := s.bulk(dst, src); done > 0 {
				dst, src = dst[done:], src[done:]
				continue
			}
		}
		if s.bufPos == len(s.buf) {
			if s.exhausted {
				panic(ErrCounterExhausted)
			}
			s.block.Encrypt(s.buf, s.ctr)
			s.bufPos = 0
			s.exhausted = incCounter(s.ctr[s.incStart:])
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

// ctrACPKM реализует потоковый шифр CTR-ACPKM из RFC 8645, раздел 6.2.2, и,
// с другим источником секций, CTR-ACPKM-Master (раздел 6.3.2).
type ctrACPKM struct {
	src    sectionSource
	cursor sectionCursor

	ctr      []byte // текущий блок счётчика
	incStart int    // первый байт инкрементируемой части ctr

	buf    []byte // текущий блок ключевого потока
	bufPos int

	exhausted bool
	err       error

	// keyStream отмечает поток, генерирующий ключевой материал секций для
	// режима ACPKM-Master (ACPKM-Master = CTR-ACPKM-Encrypt с ICN 1^{n/2}).
	// RFC 8645 разрешает ему не более d*l <= n*2^{n/2-1} бит, то есть
	// половины пространства счётчика: старший бит счётчика должен оставаться
	// нулевым. Поток останавливается там с ErrMessageTooLong, а не доходит до
	// всех 2^{n/2} блоков.
	keyStream bool

	// rfcMax включает предел длины сообщения стандарта для обычного
	// CTR-ACPKM: m_max = n*2^(c-1) бит, то есть старший бит счётчика остаётся
	// нулевым. NewCTRACPKM включает его по умолчанию. CTR-ACPKM-Master его не
	// использует: там RFC 8645 разрешает n*2^c бит.
	rfcMax bool

	workers int // 0 - последовательный режим
}

// NewCTRACPKM возвращает cipher.Stream, реализующий режим шифрования
// CTR-ACPKM по ГОСТ Р 34.13-2015 (RFC 8645) с блочным шифром Kuznyechik.
//
// key должен иметь длину KeySize байт. icn - начальный counter nonce ICN из
// V_{n-c}; для 128-битного блока его длина должна быть от 4 до 12 байт.
// sectionSize - размер секции N в байтах (в RFC 8645 он задан в битах) и
// должен быть положительным кратным BlockSize.
//
// Размер секции должен совпадать с обеих сторон. Реализация gost-engine
// (OpenSSL 3) для Kuznyechik CTR-ACPKM использует 4096 байт; очень маленькие
// секции полезны только для тестирования и значительно замедляют шифрование.
//
// NewCTRACPKM использует табличный NewCipher. Чтобы использовать безтабличный
// шифр, вызовите NewCTRACPKMWith(NewCipherConstantTime, ...).
//
// Возвращаемый поток имеет состояние: последующие вызовы XORKeyStream
// продолжают то же сообщение. Создавайте новый поток для каждого сообщения и
// используйте уникальный ICN для каждого сообщения, шифруемого одним ключом.
// Поток паникует с ErrCounterExhausted вместо того, чтобы позволить счётчику
// завернуться.
//
// Длина сообщения ограничена пределом стандарта n*2^(c-1) бит; при превышении
// поток паникует с ErrMessageTooLong.
//
// Необязательные параметры opts: WithRFC8645Limit, WithFullCounter.
func NewCTRACPKM(key, icn []byte, sectionSize int, opts ...CTRACPKMOption) (cipher.Stream, error) {
	return NewCTRACPKMWith(NewCipher, key, icn, sectionSize, opts...)
}

// CTRACPKMOption - необязательный параметр NewCTRACPKM и NewCTRACPKMWith.
type CTRACPKMOption func(*ctrACPKMOptions)

type ctrACPKMOptions struct{ fullCounter bool }

// WithRFC8645Limit ограничивает длину сообщения пределом m_max = n*2^(c-1) бит
// (ГОСТ 34.13, раздел 5.7.1; RFC 8645, раздел 6.2.2), где n - размер блока, а
// c - число бит счётчика (c = 8*(n - len(ICN))). Старший бит счётчика остаётся
// нулевым, чтобы входы блочного шифра в данных не совпали со входами
// преобразования ключа ACPKM. Это поведение по умолчанию; опция сохранена для
// совместимости и явного указания.
func WithRFC8645Limit() CTRACPKMOption {
	return func(o *ctrACPKMOptions) { o.fullCounter = false }
}

// WithFullCounter разрешает израсходовать счётчик целиком (n*2^c бит, вдвое
// больше предела стандарта). Это НЕ соответствует ГОСТ и RFC 8645; опция нужна
// только для расшифрования данных, зашифрованных прежними версиями пакета.
func WithFullCounter() CTRACPKMOption {
	return func(o *ctrACPKMOptions) { o.fullCounter = true }
}

// NewCTRACPKMWith аналогична NewCTRACPKM, но использует newBlock для создания
// блочных шифров. Это полезно для тестирования режима с другими шифрами и для
// подключения NewCipherConstantTime. Начальный шифр - newBlock(key); ключи
// секций выводятся с помощью ACPKM и также передаются в newBlock. newBlock
// должна возвращать новый шифр при каждом вызове: поток зачищает шифры, с
// которыми закончил работу.
func NewCTRACPKMWith(newBlock func([]byte) (cipher.Block, error), key, icn []byte, sectionSize int, opts ...CTRACPKMOption) (cipher.Stream, error) {
	if newBlock == nil {
		return nil, errors.New("kuznec: NewCTRACPKMWith: nil block constructor")
	}
	if len(key) == 0 {
		return nil, errors.New("kuznec: NewCTRACPKM: empty key")
	}
	block, err := checkNewBlock(newBlock(key))
	if err != nil {
		return nil, err
	}
	var o ctrACPKMOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	src := newACPKMChain(newBlock, key, block, true)
	s, err := newCTRACPKMStream(src, block.BlockSize(), icn, sectionSize)
	if err != nil {
		src.close()
		return nil, err
	}
	s.rfcMax = !o.fullCounter
	return s, nil
}

// newCTRACPKMStream создаёт поток CTR, шифры секций которого берутся из src.
// Шифр первой секции запрашивается сразу, чтобы ошибки ключа возникали уже
// при создании.
func newCTRACPKMStream(src sectionSource, n int, icn []byte, sectionSize int) (*ctrACPKM, error) {
	if n <= 0 || n > 64 {
		return nil, errors.New("kuznec: NewCTRACPKM: unsupported block size")
	}
	if sectionSize <= 0 || sectionSize%n != 0 {
		return nil, SectionSizeError(sectionSize)
	}
	// c = 8*(n - len(icn)) - количество бит счётчика. RFC 8645
	// требует 32 <= c <= 3n/4.
	if len(icn) < n/4 || len(icn) > n-4 {
		return nil, ICNError(len(icn))
	}

	s := &ctrACPKM{
		src: src,
		cursor: sectionCursor{
			src:           src,
			sectionBlocks: sectionSize / n,
		},
		ctr:      make([]byte, n),
		incStart: len(icn),
		buf:      make([]byte, n),
		bufPos:   n,
	}
	copy(s.ctr, icn)

	// Получаем K^1 сейчас. Курсор выдаст его снова для первого блока,
	// не запрашивая источник повторно.
	first, err := src.next()
	if err != nil {
		return nil, err
	}
	s.cursor.block = first
	return s, nil
}

// XORKeyStream выполняет XOR src с ключевым потоком CTR-ACPKM и записывает
// результат в dst. Паникует, если len(dst) < len(src). dst и src могут быть
// одним и тем же срезом; другие перекрытия не поддерживаются.
//
// Паникует, если ключ секции невозможно вывести (ошибка запоминается, и поток
// отказывается продолжать), а также с ErrCounterExhausted, если счётчик
// завернулся бы.
func (s *ctrACPKM) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("kuznec: CTR-ACPKM: output smaller than input")
	}
	if err := s.xor(dst, src); err != nil {
		panic(err)
	}
}

// xor - это XORKeyStream, возвращающая ошибку вместо паники.
func (s *ctrACPKM) xor(dst, src []byte) error {
	if s.err != nil {
		return s.err
	}
	for len(src) > 0 {
		if s.bufPos == len(s.buf) {
			done, err := s.bulk(dst, src)
			if err != nil {
				s.err = err
				return err
			}
			if done > 0 {
				dst, src = dst[done:], src[done:]
				continue
			}
			if err := s.nextBlock(); err != nil {
				s.err = err
				return err
			}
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
	return nil
}

// bulk обрабатывает целые блоки параллельно. 0 означает, что их мало или они
// не помещаются до предела счётчика: тогда работает последовательный путь,
// который паникует ровно на нужном блоке.
func (s *ctrACPKM) bulk(dst, src []byte) (int, error) {
	n := len(s.ctr)
	nb := len(src) / n
	if s.exhausted || nb < 2 {
		return 0, nil
	}
	// Безтабличному шифру пакеты выгодны и без горутин.
	sliced := nb >= bsMinKuznechik && isBitsliced(s.cursor.block)
	gr := grainFor(s.cursor.block)
	if !sliced && (s.workers == 0 || s.cursor.partsFor(s.workers, nb*n, n, gr) <= 1) {
		return 0, nil
	}
	end := append([]byte(nil), s.ctr[s.incStart:]...)
	if addCounter(end, uint64(nb)) || (s.rfcMax || s.keyStream) && end[0]&0x80 != 0 {
		return 0, nil
	}
	err := ctrSections(&s.cursor, s.ctr, s.incStart, dst[:nb*n], src[:nb*n], s.cursor.partsFor(s.workers, nb*n, n, gr), gr.chunk)
	return nb * n, err
}

func (s *ctrACPKM) nextBlock() error {
	if s.exhausted {
		if s.keyStream || s.rfcMax {
			return ErrMessageTooLong
		}
		return ErrCounterExhausted
	}
	block, err := s.cursor.cipher()
	if err != nil {
		return err
	}
	block.Encrypt(s.buf, s.ctr)
	s.exhausted = incCounter(s.ctr[s.incStart:])
	if (s.keyStream || s.rfcMax) && s.ctr[s.incStart]&0x80 != 0 {
		s.exhausted = true
	}
	return nil
}

// incCounterCT - это incCounter для секретного счётчика. Она всегда обходит
// все байты, тогда как incCounter останавливается на первом байте, который не
// переполняется, и тем самым по времени работы раскрывает факт переноса (один
// раз на 256 инкрементов для младшего байта). Счётчики MGM секретны: это
// шифрование nonce под ключом. Заворачивание счётчика не сообщается, так как
// счётчики MGM заворачиваются по определению.
func incCounterCT(b []byte) {
	carry := uint16(1)
	for i := len(b) - 1; i >= 0; i-- {
		s := uint16(b[i]) + carry
		b[i] = byte(s)
		carry = s >> 8
	}
}

// incCounter инкрементирует целое число в порядке big-endian в b по модулю
// 2^{8*len(b)} и сообщает, завернулось ли оно в ноль. Время её работы зависит
// от b: используйте её только для открытых счётчиков (счётчик CTR, началом
// которого является nonce); для секретных используйте incCounterCT.
func incCounter(b []byte) (wrapped bool) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return false
		}
	}
	return true
}
