package kuznec

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Потоковое шифрование с проверкой целостности. ФОРМАТ НЕ ОПИСАН НИ В ГОСТ, НИ
// В RFC: это собственный формат пакета на основе MGM.
//
//	заголовок: "KZS1" | длина куска (4 байта, big-endian) | соль (32 байта)
//	куски:     MGM(открытый кусок) | имитовставка (16 байт)
//
// Ключ потока выводится из ключа пользователя и случайной соли (KDF в режиме
// счётчика на CMAC). Nonce куска - его номер и признак последнего, поэтому
// перестановка, повтор и обрезка кусков обнаруживаются. Заголовок входит в
// ассоциированные данные каждого куска. Все куски, кроме последнего, имеют
// полную длину; последний всегда короче (возможно, пуст).

const (
	// DefaultStreamChunkSize - длина куска открытого текста по умолчанию.
	DefaultStreamChunkSize = 64 << 10
	// MaxStreamChunkSize - наибольшая допустимая длина куска. Ограничивает
	// память, которую может запросить чужой заголовок.
	MaxStreamChunkSize = 16 << 20

	streamMaxBatch   = 32 << 20 // открытого текста в одном пакете кусков
	streamSaltSize   = 32
	streamHeaderSize = 8 + streamSaltSize
	streamTagSize    = 16
	streamMagic      = "KZS1"
)

var (
	// ErrStreamHeader - это не поток пакета или его параметры недопустимы.
	ErrStreamHeader = errors.New("kuznec: stream: invalid header")
	// ErrStreamAuth - проверка имитовставки не прошла: неверный ключ или
	// данные изменены.
	ErrStreamAuth = errors.New("kuznec: stream: message authentication failed")
	// ErrStreamTruncated - поток обрывается раньше последнего куска.
	ErrStreamTruncated = errors.New("kuznec: stream: truncated")

	errStreamClosed = errors.New("kuznec: stream: write after close")
)

// StreamOptions настраивает потоковое шифрование. Нулевое значение и nil
// означают значения по умолчанию.
type StreamOptions struct {
	// ChunkSize - длина куска открытого текста при зашифровании, 1 ..
	// MaxStreamChunkSize. При расшифровании берётся из заголовка.
	ChunkSize int
	// Workers - число горутин на шифрование кусков: 0 или 1 - без горутин,
	// отрицательное значение - по числу GOMAXPROCS.
	Workers int
	// NewBlock создаёт 128-битный шифр; по умолчанию NewCipher. Для защиты от
	// атак по кэшу укажите NewCipherConstantTime.
	NewBlock func([]byte) (cipher.Block, error)
}

func (o *StreamOptions) normalized() (StreamOptions, error) {
	var v StreamOptions
	if o != nil {
		v = *o
	}
	if v.ChunkSize == 0 {
		v.ChunkSize = DefaultStreamChunkSize
	}
	if v.ChunkSize < 0 || v.ChunkSize > MaxStreamChunkSize {
		return v, errors.New("kuznec: stream: invalid chunk size")
	}
	if v.NewBlock == nil {
		v.NewBlock = NewCipher
	}
	v.Workers = normWorkers(v.Workers)
	return v, nil
}

// streamCoder шифрует или расшифровывает пакеты кусков одного потока.
type streamCoder struct {
	aead    cipher.AEAD
	header  []byte
	chunk   int
	perPack int // кусков в пакете
	workers int
}

// streamBatch - пакет кусков на одной ступени конвейера.
type streamBatch struct {
	in, out []byte
	first   uint64 // номер первого куска
	final   bool
	err     error
}

func newStreamCoder(key, header []byte, o StreamOptions) (*streamCoder, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	master, err := checkNewBlock(o.NewBlock(key))
	if err != nil {
		return nil, err
	}
	defer wipeBlock(master)
	if master.BlockSize() != BlockSize {
		return nil, errors.New("kuznec: stream: only 128-bit block ciphers are supported")
	}
	mac, err := NewCMAC(master, BlockSize)
	if err != nil {
		return nil, err
	}
	var streamKey []byte
	defer func() { clear(streamKey) }()
	for i := byte(1); i <= KeySize/BlockSize; i++ {
		mac.Reset()
		mac.Write([]byte{i})
		mac.Write([]byte("kuznec-stream-v1\x00"))
		mac.Write(header[8:])
		mac.Write([]byte{1, 0}) // длина выхода: 256 бит
		streamKey = mac.Sum(streamKey)
	}
	mac.Reset()
	block, err := checkNewBlock(o.NewBlock(streamKey))
	if err != nil {
		return nil, err
	}
	aead, err := NewMGM(block, streamTagSize)
	if err != nil {
		return nil, err
	}
	chunk := int(binary.BigEndian.Uint32(header[4:8]))
	perPack := 1
	if o.Workers != 0 {
		perPack = max(1, min(workersFor(o.Workers, streamMaxBatch, minChunkSlow), streamMaxBatch/chunk))
	}
	return &streamCoder{
		aead: aead, header: append([]byte(nil), header...),
		chunk: chunk, perPack: perPack, workers: o.Workers,
	}, nil
}

// newStreamSealer выбирает соль и пишет заголовок в w.
func newStreamSealer(w io.Writer, key []byte, opts *StreamOptions) (*streamCoder, error) {
	o, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	header := make([]byte, streamHeaderSize)
	copy(header, streamMagic)
	binary.BigEndian.PutUint32(header[4:], uint32(o.ChunkSize))
	if _, err := rand.Read(header[8:]); err != nil {
		return nil, err
	}
	c, err := newStreamCoder(key, header, o)
	if err != nil {
		return nil, err
	}
	return c, writeAll(w, header)
}

// newStreamOpener читает и проверяет заголовок из r.
func newStreamOpener(r io.Reader, key []byte, opts *StreamOptions) (*streamCoder, error) {
	o, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	header := make([]byte, streamHeaderSize)
	n, err := readChunk(r, header)
	if err != nil {
		return nil, err
	}
	chunk := binary.BigEndian.Uint32(header[4:8])
	if n != len(header) || string(header[:4]) != streamMagic || chunk < 1 || chunk > MaxStreamChunkSize {
		return nil, ErrStreamHeader
	}
	return newStreamCoder(key, header, o)
}

// readChunk заполняет p целиком или до конца потока. Только io.EOF считается
// концом: любая другая ошибка, включая io.ErrUnexpectedEOF от нижнего уровня,
// возвращается, чтобы обрыв источника не выглядел как конец данных.
func readChunk(r io.Reader, p []byte) (n int, err error) {
	for empty := 0; n < len(p); {
		m, err := r.Read(p[n:])
		n += m
		switch {
		case err == io.EOF:
			return n, nil
		case err != nil:
			return n, err
		case m > 0:
			empty = 0
		default:
			if empty++; empty > 100 {
				return n, io.ErrNoProgress
			}
		}
	}
	return n, nil
}

func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return err
}

func streamNonce(index uint64, last bool) []byte {
	nonce := make([]byte, BlockSize)
	binary.BigEndian.PutUint64(nonce[7:], index)
	if last {
		nonce[15] = 1
	}
	return nonce
}

// forChunks вызывает f для кусков пакета, при необходимости параллельно.
func (c *streamCoder) forChunks(count, size int, f func(i int)) {
	parts := 1
	if c.workers != 0 {
		parts = max(1, min(count, workersFor(c.workers, size, minChunkSlow)))
	}
	runParallel(parts, func(p int) {
		lo, hi := partRange(count, parts, p)
		for i := lo; i < hi; i++ {
			f(i)
		}
	})
}

// fillPlain читает пакет открытого текста.
func (c *streamCoder) fillPlain(r io.Reader, b *streamBatch) error {
	b.in = grow(b.in, c.perPack*c.chunk)
	n, err := readChunk(r, b.in)
	b.final = n < len(b.in)
	b.in = b.in[:n]
	return err
}

// seal шифрует пакет. В последнем пакете есть ровно один неполный (возможно,
// пустой) кусок в конце.
func (c *streamCoder) seal(b *streamBatch) error {
	count := len(b.in) / c.chunk
	if b.final {
		count++
	}
	sealed := c.chunk + streamTagSize
	total := len(b.in) + count*streamTagSize
	b.out = grow(b.out, total)
	c.forChunks(count, len(b.in), func(i int) {
		plain := b.in[i*c.chunk : min((i+1)*c.chunk, len(b.in))]
		nonce := streamNonce(b.first+uint64(i), b.final && i == count-1)
		c.aead.Seal(b.out[i*sealed:i*sealed:min((i+1)*sealed, total)], nonce, plain, c.header)
	})
	return nil
}

// fillSealed читает пакет зашифрованных кусков.
func (c *streamCoder) fillSealed(r io.Reader, b *streamBatch) error {
	sealed := c.chunk + streamTagSize
	b.in = grow(b.in, c.perPack*sealed)
	n, err := readChunk(r, b.in)
	b.final = n < len(b.in)
	b.in = b.in[:n]
	if err == nil && b.final && n%sealed < streamTagSize {
		return ErrStreamTruncated
	}
	return err
}

// open проверяет и расшифровывает пакет. При ошибке хотя бы в одном куске
// пакет не выдаётся.
func (c *streamCoder) open(b *streamBatch) error {
	sealed := c.chunk + streamTagSize
	count := (len(b.in) + sealed - 1) / sealed
	total := len(b.in) - count*streamTagSize
	b.out = grow(b.out, total)
	bad := make([]bool, count)
	c.forChunks(count, total, func(i int) {
		data := b.in[i*sealed : min((i+1)*sealed, len(b.in))]
		nonce := streamNonce(b.first+uint64(i), b.final && i == count-1)
		lo := i * c.chunk
		_, err := c.aead.Open(b.out[lo:lo:min(lo+c.chunk, total)], nonce, data, c.header)
		bad[i] = err != nil
	})
	for _, failed := range bad {
		if failed {
			clear(b.out)
			b.out = b.out[:0]
			return ErrStreamAuth
		}
	}
	return nil
}

// grow возвращает срез длиной n, по возможности в прежней памяти.
func grow(p []byte, n int) []byte {
	if cap(p) < n {
		return make([]byte, n)
	}
	return p[:n]
}

// pipelineDepth - число пакетов в обращении: по одному на чтение, обработку и
// запись.
const pipelineDepth = 3

// runPipeline выполняет чтение, обработку и запись в разных горутинах; запись -
// в вызывающей. Порядок пакетов сохраняется. Функция возвращается только после
// остановки своих горутин, то есть дожидается уже начатого Read.
func runPipeline(fill, process, emit func(*streamBatch) error, step int) error {
	free := make(chan *streamBatch, pipelineDepth)
	work := make(chan *streamBatch, pipelineDepth)
	ready := make(chan *streamBatch, pipelineDepth)
	for i := 0; i < pipelineDepth; i++ {
		free <- new(streamBatch)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	// Вместимости каналов хватает на все пакеты, поэтому отправка не блокирует.
	go func() {
		defer wg.Done()
		defer close(work)
		var index uint64
		for {
			var b *streamBatch
			select {
			case <-stop:
				return
			case b = <-free:
			}
			select {
			case <-stop:
				return
			default:
			}
			b.first, index = index, index+uint64(step)
			b.err = guard(fill, b)
			last := b.final || b.err != nil
			work <- b
			if last {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer close(ready)
		for b := range work {
			if b.err == nil {
				b.err = guard(process, b)
			}
			failed := b.err != nil
			ready <- b
			if failed {
				return
			}
		}
	}()
	defer func() {
		close(stop)
		wg.Wait()
	}()
	for b := range ready {
		if b.err != nil {
			return b.err
		}
		final := b.final
		if err := emit(b); err != nil {
			return err
		}
		if final {
			return nil
		}
		free <- b
	}
	return nil
}

// guard превращает панику ступени (например, исчерпание счётчика) в ошибку:
// паника в чужой горутине завершила бы процесс.
func guard(f func(*streamBatch) error, b *streamBatch) (err error) {
	defer func() {
		if p := recover(); p != nil {
			if e, ok := p.(error); ok {
				err = e
			} else {
				err = fmt.Errorf("kuznec: stream: %v", p)
			}
		}
	}()
	return f(b)
}

// countingEmit пишет b.out в w и считает записанные байты.
func countingEmit(w io.Writer, total *int64) func(*streamBatch) error {
	return func(b *streamBatch) error {
		n, err := w.Write(b.out)
		*total += int64(n)
		if err == nil && n != len(b.out) {
			err = io.ErrShortWrite
		}
		return err
	}
}

// EncryptStream зашифровывает src в dst конвейером и возвращает число
// записанных байт. При ошибке поток остаётся без последнего куска и при
// расшифровании будет отвергнут.
func EncryptStream(dst io.Writer, src io.Reader, key []byte, opts *StreamOptions) (int64, error) {
	c, err := newStreamSealer(dst, key, opts)
	if err != nil {
		return 0, err
	}
	total := int64(streamHeaderSize)
	err = runPipeline(func(b *streamBatch) error { return c.fillPlain(src, b) },
		c.seal, countingEmit(dst, &total), c.perPack)
	return total, err
}

// DecryptStream расшифровывает src в dst конвейером и возвращает число
// записанных байт. Наружу попадают только проверенные куски, но ошибка может
// обнаружиться после записи начала данных (обрезка, искажение в середине):
// при любой ошибке результат надо отбросить. DecryptFile делает это сам.
func DecryptStream(dst io.Writer, src io.Reader, key []byte, opts *StreamOptions) (int64, error) {
	c, err := newStreamOpener(src, key, opts)
	if err != nil {
		return 0, err
	}
	var total int64
	err = runPipeline(func(b *streamBatch) error { return c.fillSealed(src, b) },
		c.open, countingEmit(dst, &total), c.perPack)
	return total, err
}

// XORCopy конвейером копирует src в dst, накладывая гамму stream: чтение,
// шифрование и запись идут одновременно. Для CTR и CTR-ACPKM передайте поток
// из *Parallel-конструктора, чтобы шифрование шло в нескольких горутинах.
// Целостность НЕ проверяется: для файлов предпочтительнее EncryptStream.
func XORCopy(dst io.Writer, src io.Reader, stream cipher.Stream) (int64, error) {
	var total int64
	err := runPipeline(
		func(b *streamBatch) error {
			b.in = grow(b.in, 1<<20)
			n, err := readChunk(src, b.in)
			b.final = n < len(b.in)
			b.in = b.in[:n]
			return err
		},
		func(b *streamBatch) error {
			b.out = grow(b.out, len(b.in))
			stream.XORKeyStream(b.out, b.in)
			return nil
		},
		countingEmit(dst, &total), 1)
	return total, err
}

// EncryptWriter шифрует записываемые в него данные. Не безопасен для
// одновременного использования.
type EncryptWriter struct {
	w     io.Writer
	c     *streamCoder
	b     streamBatch
	err   error
	index uint64
}

// NewEncryptWriter пишет заголовок в w и возвращает писатель. Close
// обязателен: он пишет последний кусок (w не закрывает). Если источник данных
// оборвался, вызывайте CloseWithError, а не Close, иначе неполные данные будут
// заверены как целые.
func NewEncryptWriter(w io.Writer, key []byte, opts *StreamOptions) (*EncryptWriter, error) {
	c, err := newStreamSealer(w, key, opts)
	if err != nil {
		return nil, err
	}
	return &EncryptWriter{w: w, c: c, b: streamBatch{in: make([]byte, 0, c.perPack*c.chunk)}}, nil
}

// Write копит данные и шифрует их полными пакетами кусков.
func (e *EncryptWriter) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		if e.err != nil {
			return n, e.err
		}
		k := copy(e.b.in[len(e.b.in):cap(e.b.in)], p)
		e.b.in = e.b.in[:len(e.b.in)+k]
		p, n = p[k:], n+k
		if len(e.b.in) == cap(e.b.in) {
			e.flush(false)
		}
	}
	return n, e.err
}

func (e *EncryptWriter) flush(final bool) {
	e.b.first, e.b.final = e.index, final
	e.c.seal(&e.b)
	e.index += uint64(e.c.perPack)
	e.err = writeAll(e.w, e.b.out)
	e.b.in = e.b.in[:0]
}

// Close дописывает последний кусок. Повторный вызов ничего не пишет.
func (e *EncryptWriter) Close() error {
	if e.err == errStreamClosed {
		return nil
	}
	if e.err != nil {
		return e.err
	}
	e.flush(true)
	clear(e.b.in[:cap(e.b.in)])
	if e.err != nil {
		return e.err
	}
	e.err = errStreamClosed
	return nil
}

// CloseWithError прекращает поток без последнего куска: расшифрование вернёт
// ErrStreamTruncated или ErrStreamAuth. Последующие вызовы вернут cause.
func (e *EncryptWriter) CloseWithError(cause error) {
	if cause == nil {
		cause = ErrStreamTruncated
	}
	clear(e.b.in[:cap(e.b.in)])
	if e.err == nil {
		e.err = cause
	}
}

type decryptReader struct {
	r     io.Reader
	c     *streamCoder
	b     streamBatch
	rest  []byte
	err   error
	index uint64
}

// NewDecryptReader читает заголовок из r и возвращает читатель открытого
// текста. io.EOF он выдаёт только после проверки последнего куска; любая другая
// ошибка означает, что уже прочитанные данные неполны и использовать их нельзя.
func NewDecryptReader(r io.Reader, key []byte, opts *StreamOptions) (io.Reader, error) {
	c, err := newStreamOpener(r, key, opts)
	if err != nil {
		return nil, err
	}
	return &decryptReader{r: r, c: c}, nil
}

func (d *decryptReader) Read(p []byte) (int, error) {
	for len(d.rest) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if len(p) == 0 {
			return 0, nil
		}
		d.b.first = d.index
		d.index += uint64(d.c.perPack)
		d.err = d.c.fillSealed(d.r, &d.b)
		if d.err == nil {
			d.err = d.c.open(&d.b)
		}
		if d.err != nil {
			continue
		}
		d.rest = d.b.out
		if d.b.final {
			d.err = io.EOF
		}
	}
	n := copy(p, d.rest)
	d.rest = d.rest[n:]
	return n, nil
}

// EncryptFile зашифровывает файл src в dst.
func EncryptFile(dst, src string, key []byte, opts *StreamOptions) error {
	return transformFile(dst, src, func(w io.Writer, r io.Reader) error {
		_, err := EncryptStream(w, r, key, opts)
		return err
	})
}

// DecryptFile расшифровывает файл src в dst. Файл dst появляется только после
// успешной проверки всего потока.
func DecryptFile(dst, src string, key []byte, opts *StreamOptions) error {
	return transformFile(dst, src, func(w io.Writer, r io.Reader) error {
		_, err := DecryptStream(w, r, key, opts)
		return err
	})
}

// transformFile пишет результат во временный файл (права 0600) рядом с dst и
// переименовывает его только при успехе.
func transformFile(dst, src string, f func(io.Writer, io.Reader) error) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".kuznec-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = f(tmp, in); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = in.Close(); err != nil { // Windows: dst может совпадать с src
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
