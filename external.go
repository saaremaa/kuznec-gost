package kuznec

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"errors"
	"hash"
)

// Внешняя смена ключа из RFC 8645, раздел 5: ключи кадров K^1..K^t выводятся из
// начального ключа K и передаются в любой режим без его изменения. Исходный
// ключ для обработки данных не используется. Вызывающий код отвечает за
// обнуление полученных ключей.

var errExtParams = errors.New("kuznec: external re-keying: invalid parameters")

// maxFrameKeys ограничивает один вызов, чтобы размер ключевого материала не
// переполнил int и не привёл к неограниченному выделению памяти.
const maxFrameKeys = 1 << 20

func checkExt(key []byte, t int) error {
	if checkRekeyKeyLen(len(key)) != nil || t < 1 || t > maxFrameKeys {
		return errExtParams
	}
	return nil
}

func splitKeys(material []byte, k, t int) [][]byte {
	keys := make([][]byte, t)
	for i := range keys {
		keys[i] = append([]byte(nil), material[i*k:(i+1)*k]...)
	}
	return keys
}

// encryptCounters возвращает E_K(Vec_n(from)) | ... | E_K(Vec_n(from+count-1)).
func encryptCounters(block cipher.Block, from, count int) []byte {
	n := block.BlockSize()
	in := make([]byte, n)
	out := make([]byte, count*n)
	for i := 0; i < count; i++ {
		putBigEndian(in, uint64(from+i))
		block.Encrypt(out[i*n:], in)
	}
	return out
}

// ExtParallelC - параллельная конструкция на блочном шифре (RFC 8645, раздел
// 5.2.1): t ключей той же длины, что и key.
func ExtParallelC(newBlock func([]byte) (cipher.Block, error), key []byte, t int) ([][]byte, error) {
	if newBlock == nil {
		return nil, errExtParams
	}
	if err := checkExt(key, t); err != nil {
		return nil, err
	}
	block, err := checkNewBlock(newBlock(key))
	if err != nil {
		return nil, err
	}
	defer wipeBlock(block)
	n := block.BlockSize()
	if n < 8 || n > 64 {
		return nil, errExtParams
	}
	material := encryptCounters(block, 0, (t*len(key)+n-1)/n)
	defer clear(material)
	return splitKeys(material, len(key), t), nil
}

// ExtSerialC - последовательная конструкция на блочном шифре (RFC 8645, раздел
// 5.3.1).
func ExtSerialC(newBlock func([]byte) (cipher.Block, error), key []byte, t int) ([][]byte, error) {
	if newBlock == nil {
		return nil, errExtParams
	}
	if err := checkExt(key, t); err != nil {
		return nil, err
	}
	k := len(key)
	state := append([]byte(nil), key...)
	defer func() { clear(state) }()
	keys := make([][]byte, t)
	for i := range keys {
		block, err := checkNewBlock(newBlock(state))
		if err != nil {
			return nil, err
		}
		n := block.BlockSize()
		if n < 8 || n > 64 {
			return nil, errExtParams
		}
		j := (k + n - 1) / n
		frame := encryptCounters(block, 0, j)
		next := encryptCounters(block, j, j)
		wipeBlock(block)
		keys[i] = append([]byte(nil), frame[:k]...)
		clear(frame)
		clear(state)
		state = next[:k]
	}
	return keys, nil
}

// hkdfExpand - HKDF-Expand из RFC 5869, раздел 2.3.
func hkdfExpand(h func() hash.Hash, prk, info []byte, length int) ([]byte, error) {
	mac := hmac.New(h, prk)
	if length > 255*mac.Size() {
		return nil, errExtParams
	}
	out := make([]byte, 0, length+mac.Size())
	var prev []byte
	for i := 1; len(out) < length; i++ {
		mac.Reset()
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		out = mac.Sum(out)
		prev = out[len(out)-mac.Size():]
	}
	return out[:length], nil
}

// ExtParallelH - параллельная конструкция на хеш-функции (RFC 8645, раздел
// 5.2.2). h - конструктор хеш-функции, label задаётся протоколом. Суммарный
// материал t*len(key) не может превышать 255 выходов хеш-функции.
func ExtParallelH(h func() hash.Hash, key, label []byte, t int) ([][]byte, error) {
	if h == nil {
		return nil, errExtParams
	}
	if err := checkExt(key, t); err != nil {
		return nil, err
	}
	material, err := hkdfExpand(h, key, label, t*len(key))
	if err != nil {
		return nil, err
	}
	defer clear(material)
	return splitKeys(material, len(key), t), nil
}

// ExtSerialH - последовательная конструкция на хеш-функции (RFC 8645, раздел
// 5.3.2). label1 и label2 должны различаться.
func ExtSerialH(h func() hash.Hash, key, label1, label2 []byte, t int) ([][]byte, error) {
	if h == nil || bytes.Equal(label1, label2) {
		return nil, errExtParams
	}
	if err := checkExt(key, t); err != nil {
		return nil, err
	}
	state := append([]byte(nil), key...)
	defer func() { clear(state) }()
	keys := make([][]byte, t)
	for i := range keys {
		frame, err := hkdfExpand(h, state, label1, len(key))
		if err != nil {
			return nil, err
		}
		next, err := hkdfExpand(h, state, label2, len(key))
		if err != nil {
			return nil, err
		}
		keys[i] = frame
		clear(state)
		state = next
	}
	return keys, nil
}
