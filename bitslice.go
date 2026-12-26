package kuznec

import (
	"crypto/cipher"
	"encoding/binary"
)

// Битовые срезы для безтабличных шифров: 64 блока обрабатываются сразу, бит j
// каждого слова uint64 относится к блоку j. Схемы S-блоков и линейного
// преобразования порождены tools/genbitslice (bitslice_gen.go). В этом коде
// нет обращений к памяти и ветвлений, зависящих от ключа или данных.
//
// Пакет стоит как 64 блока независимо от заполнения, поэтому короткие остатки
// считаются поблочно.

const (
	bsLanes = 64
	// Число блоков, начиная с которого пакет быстрее поблочного счёта.
	bsMinKuznechik = 10
	bsMinMagma     = 14
)

// transpose64 транспонирует битовую матрицу 64x64: бит j слова i меняется
// местами с битом i слова j. Преобразование обратно самому себе.
func transpose64(a *[64]uint64) {
	m := uint64(0x00000000ffffffff)
	for j := 32; j != 0; j, m = j>>1, m^(m<<(j>>1)) {
		for k := 0; k < 64; k = (k + j + 1) &^ j {
			t := (a[k]>>j ^ a[k+j]) & m
			a[k] ^= t << j
			a[k+j] ^= t
		}
	}
}

// bsState: s[i][b] - бит b байта i всех блоков.
type bsState [16][8]uint64

// load читает не более 64 блоков по 16 байт; недостающие считаются нулевыми.
func (s *bsState) load(src []byte, blocks int) {
	for half := 0; half < 2; half++ {
		var w [64]uint64
		for j := 0; j < blocks; j++ {
			w[j] = binary.BigEndian.Uint64(src[j*BlockSize+8*half:])
		}
		transpose64(&w)
		for i := 0; i < 8; i++ {
			copy(s[8*half+i][:], w[8*(7-i):])
		}
	}
}

func (s *bsState) store(dst []byte, blocks int) {
	for half := 0; half < 2; half++ {
		var w [64]uint64
		for i := 0; i < 8; i++ {
			copy(w[8*(7-i):], s[8*half+i][:])
		}
		transpose64(&w)
		for j := 0; j < blocks; j++ {
			binary.BigEndian.PutUint64(dst[j*BlockSize+8*half:], w[j])
		}
	}
}

// addKey складывает раундовый ключ со всеми блоками.
func (s *bsState) addKey(k block) {
	for i := 0; i < 8; i++ {
		hi, lo := k.hi>>(56-8*i), k.lo>>(56-8*i)
		for b := 0; b < 8; b++ {
			s[i][b] ^= -(hi >> b & 1)
			s[8+i][b] ^= -(lo >> b & 1)
		}
	}
}

func (c *kuznechikCT) encryptBlocks(dst, src []byte) {
	for len(src) >= bsMinKuznechik*BlockSize {
		blocks := min(len(src)/BlockSize, bsLanes)
		var s bsState
		s.load(src, blocks)
		for r := 0; r < numRoundKeys-1; r++ {
			s.addKey(c.enc[r])
			for i := range s {
				bsSBox(&s[i])
			}
			bsL((*[16][8]uint64)(&s))
		}
		s.addKey(c.enc[numRoundKeys-1])
		s.store(dst, blocks)
		dst, src = dst[blocks*BlockSize:], src[blocks*BlockSize:]
	}
	for ; len(src) >= BlockSize; dst, src = dst[BlockSize:], src[BlockSize:] {
		c.encryptBlock(loadBlock(src)).store(dst)
	}
}

func (c *kuznechikCT) decryptBlocks(dst, src []byte) {
	for len(src) >= bsMinKuznechik*BlockSize {
		blocks := min(len(src)/BlockSize, bsLanes)
		var s bsState
		s.load(src, blocks)
		s.addKey(c.enc[numRoundKeys-1])
		for r := numRoundKeys - 2; r >= 0; r-- {
			bsLInv((*[16][8]uint64)(&s))
			for i := range s {
				bsSBoxInv(&s[i])
			}
			s.addKey(c.enc[r])
		}
		s.store(dst, blocks)
		dst, src = dst[blocks*BlockSize:], src[blocks*BlockSize:]
	}
	for ; len(src) >= BlockSize; dst, src = dst[BlockSize:], src[BlockSize:] {
		c.decryptBlock(loadBlock(src)).store(dst)
	}
}

// bsMagmaBlocks шифрует не более 64 блоков «Магмы» с раундовыми ключами keys.
func bsMagmaBlocks(keys *[magmaRounds]uint32, dst, src []byte, blocks int) {
	var w [64]uint64
	for j := 0; j < blocks; j++ {
		w[j] = binary.BigEndian.Uint64(src[j*MagmaBlockSize:])
	}
	transpose64(&w)
	a1, a0 := (*[32]uint64)(w[32:]), (*[32]uint64)(w[:32])
	for r := 0; r < magmaRounds; r++ {
		var t [32]uint64
		// t = a0 + K по модулю 2^32: сумматор со сквозным переносом.
		var carry uint64
		for i := range t {
			k := -uint64(keys[r] >> i & 1)
			x := a0[i] ^ k
			t[i] = x ^ carry
			carry = a0[i]&k | carry&x
		}
		bsMagmaS(&t)
		for i := range t {
			a1[(i+11)&31] ^= t[i] // циклический сдвиг на 11
		}
		a1, a0 = a0, a1
	}
	// В последнем раунде половины не меняются местами: выход - a0 | a1.
	var res [64]uint64
	copy(res[32:], a0[:])
	copy(res[:32], a1[:])
	transpose64(&res)
	for j := 0; j < blocks; j++ {
		binary.BigEndian.PutUint64(dst[j*MagmaBlockSize:], res[j])
	}
}

// isBitsliced сообщает, что поблочный вызов этого шифра намного дороже
// пакетного и режиму стоит копить блоки.
func isBitsliced(b cipher.Block) bool {
	switch c := b.(type) {
	case *kuznechikCT:
		return true
	case *magma:
		return c.ct
	}
	return false
}
