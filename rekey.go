package kuznec

import (
	"crypto/cipher"
	"reflect"
)

// Смена ключа на месте. На каждой границе секции ACPKM нужен шифр с новым
// ключом; создавать под него новый объект - это выделение памяти на каждую
// секцию. Для встроенных шифров расписание ключей пересчитывается в прежнем
// объекте. Чужие конструкторы вызываются как раньше: что они делают, помимо
// разворачивания ключа, пакету неизвестно.

type rekeyer interface{ rekey(key []byte) }

func (c *kuznechik) rekey(key []byte) {
	c.enc = expandKey(key)
	c.dec[0] = c.enc[0]
	for i := 1; i < numRoundKeys; i++ {
		c.dec[i] = tables.lInv.lookup(c.enc[i])
	}
}

func (c *kuznechikCT) rekey(key []byte) { c.enc = expandKeyCT(key) }

var builtinConstructors = [...]uintptr{
	reflect.ValueOf(NewCipher).Pointer(),
	reflect.ValueOf(NewCipherConstantTime).Pointer(),
	reflect.ValueOf(NewMagma).Pointer(),
	reflect.ValueOf(NewMagmaConstantTime).Pointer(),
}

// isBuiltinConstructor сообщает, что newBlock - конструктор этого пакета.
func isBuiltinConstructor(newBlock func([]byte) (cipher.Block, error)) bool {
	p := reflect.ValueOf(newBlock).Pointer()
	for _, q := range builtinConstructors {
		if p == q {
			return true
		}
	}
	return false
}
