package kuznec

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"hash"
	"math/bits"
	"sync"
)

// Дерево ключей - внешняя смена ключа из RFC 8645, раздел 5.2.3. Корень - это
// исходный ключ K, ключи кадров K^1..K^t лежат на уровне h, t = W1*...*Wh.
// Ключ уровня j выводится из родительского ключа функцией KDF_j от номера узла,
// сквозного в пределах уровня. Промежуточные ключи пути кешируются, поэтому
// соседние кадры не выводятся заново от корня.

const maxTreeHeight = 64

var errTreeParams = errors.New("kuznec: key tree: invalid parameters")

// ErrKeyTreeIndex - номер кадра вне диапазона 1 .. Len.
var ErrKeyTreeIndex = errors.New("kuznec: key tree: frame index out of range")

// TreeKDF - функция вывода уровней: level - номер уровня 1..h, index - номер
// узла на этом уровне, начиная с 1. Она возвращает НОВЫЙ срез длиной 16..64
// байт (дерево копирует его и обнуляет) и не должна сохранять или менять
// parent. RFC оставляет выбор функций протоколу.
type TreeKDF func(level int, parent []byte, index uint64) ([]byte, error)

// KDF256 - это KDF_GOSTR3411_2012_256 из RFC 7836, раздел 4.5:
// HMAC(key, 0x01 | label | 0x00 | seed | 0x01 | 0x00). Чтобы получить именно эту
// функцию, h должна быть «Стрибогом» с выходом 256 бит; в пакете и стандартной
// библиотеке его нет. С другим хешем конструкция та же, но это уже не ГОСТ.
func KDF256(h func() hash.Hash, key, label, seed []byte) ([]byte, error) {
	if h == nil || len(key) == 0 {
		return nil, errTreeParams
	}
	mac := hmac.New(h, key)
	if mac.Size() != 32 {
		return nil, errTreeParams
	}
	mac.Write([]byte{1})
	mac.Write(label)
	mac.Write([]byte{0})
	mac.Write(seed)
	mac.Write([]byte{1, 0}) // длина выхода: 256 бит
	return mac.Sum(nil), nil
}

// NewHMACTreeKDF строит функции уровней на KDF256, как в примере раздела
// 5.2.3: labels[j-1] - метка уровня j, seed - номер узла, 8 байт big-endian.
// Кодирование номера в RFC не задано: если протокол требует другого, напишите
// свою TreeKDF. Меток должно быть не меньше, чем уровней.
func NewHMACTreeKDF(h func() hash.Hash, labels ...[]byte) TreeKDF {
	own := make([][]byte, len(labels))
	for i, l := range labels {
		own[i] = append([]byte(nil), l...)
	}
	return func(level int, parent []byte, index uint64) ([]byte, error) {
		if level < 1 || level > len(own) {
			return nil, errTreeParams
		}
		var seed [8]byte
		binary.BigEndian.PutUint64(seed[:], index)
		return KDF256(h, parent, own[level-1], seed[:])
	}
}

// KeyTree выводит ключи кадров. Методы можно вызывать из разных горутин.
type KeyTree struct {
	mu    sync.Mutex
	kdf   TreeKDF
	root  []byte
	span  []uint64 // span[j] - число кадров под узлом уровня j+1
	size  uint64
	path  [][]byte // кешированный ключ каждого уровня
	index []uint64 // номер узла этого ключа; 0 - ключа нет
}

// NewKeyTree строит дерево высоты len(widths), где widths[j-1] = Wj - число
// потомков у узла на уровне j-1. Произведение всех Wj должно помещаться в
// uint64. Закончив работу, вызовите Close.
func NewKeyTree(root []byte, widths []int, kdf TreeKDF) (*KeyTree, error) {
	h := len(widths)
	if checkRekeyKeyLen(len(root)) != nil || kdf == nil || h < 1 || h > maxTreeHeight {
		return nil, errTreeParams
	}
	t := &KeyTree{
		kdf:   kdf,
		span:  make([]uint64, h),
		path:  make([][]byte, h),
		index: make([]uint64, h),
	}
	span := uint64(1)
	for j := h - 1; j >= 0; j-- {
		t.span[j] = span
		if widths[j] < 1 {
			return nil, errTreeParams
		}
		hi, lo := bits.Mul64(span, uint64(widths[j]))
		if hi != 0 {
			return nil, errTreeParams
		}
		span = lo
	}
	t.size = span
	t.root = append([]byte(nil), root...)
	return t, nil
}

// Len возвращает число ключей кадров W1*...*Wh.
func (t *KeyTree) Len() uint64 { return t.size }

// Key возвращает копию ключа кадра K^i, 1 <= i <= Len. Обнулить её должен
// вызывающий код.
func (t *KeyTree) Key(i uint64) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.root == nil {
		return nil, errors.New("kuznec: key tree: closed")
	}
	if i < 1 || i > t.size {
		return nil, ErrKeyTreeIndex
	}
	parent := t.root
	for j := range t.path {
		node := (i-1)/t.span[j] + 1 // ceil(i / span) без переполнения
		if t.index[j] != node {
			// Ключи ниже выведены из прежнего узла.
			t.drop(j)
			key, err := t.kdf(j+1, parent, node)
			if err != nil {
				return nil, err
			}
			if checkRekeyKeyLen(len(key)) != nil {
				return nil, errTreeParams
			}
			t.path[j], t.index[j] = append([]byte(nil), key...), node
			clear(key)
		}
		parent = t.path[j]
	}
	return append([]byte(nil), parent...), nil
}

// drop обнуляет кешированные ключи уровней from и ниже.
func (t *KeyTree) drop(from int) {
	for j := from; j < len(t.path); j++ {
		clear(t.path[j])
		t.path[j], t.index[j] = nil, 0
	}
}

// Close обнуляет корень и кешированные ключи.
func (t *KeyTree) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.drop(0)
	clear(t.root)
	t.root = nil
}

// ExtKeyTree выводит один ключ кадра K^i без кеша.
func ExtKeyTree(root []byte, widths []int, kdf TreeKDF, i uint64) ([]byte, error) {
	t, err := NewKeyTree(root, widths, kdf)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	return t.Key(i)
}
