package kuznec

import "math/bits"

// Многоблочные пути табличных шифров. Один блок проходит через длинную цепочку
// зависимых обращений к таблицам, поэтому процессор в основном ждёт; чередование
// двух независимых блоков заполняет эти промежутки. Измерения не показали
// дальнейшего выигрыша от четырёх блоков (нехватка регистров), поэтому ширина
// равна двум.

// lookup2 - это lookup для двух блоков одновременно.
func (t *table) lookup2(x, y block) (rx, ry block) {
	for j := 0; j < 8; j++ {
		sh := 56 - 8*uint(j)
		e := &t[j][byte(x.hi>>sh)]
		f := &t[j][byte(y.hi>>sh)]
		rx.hi ^= e.hi
		rx.lo ^= e.lo
		ry.hi ^= f.hi
		ry.lo ^= f.lo
	}
	for j := 8; j < BlockSize; j++ {
		sh := 56 - 8*uint(j-8)
		e := &t[j][byte(x.lo>>sh)]
		f := &t[j][byte(y.lo>>sh)]
		rx.hi ^= e.hi
		rx.lo ^= e.lo
		ry.hi ^= f.hi
		ry.lo ^= f.lo
	}
	return rx, ry
}

// encrypt2 - это encryptBlock для двух блоков.
func (c *kuznechik) encrypt2(x, y block) (block, block) {
	for i := 0; i < numRoundKeys-1; i++ {
		k := c.enc[i]
		x, y = tables.ls.lookup2(x.xor(k), y.xor(k))
	}
	k := c.enc[numRoundKeys-1]
	return x.xor(k), y.xor(k)
}

// decrypt2 - это decryptBlock для двух блоков.
func (c *kuznechik) decrypt2(x, y block) (block, block) {
	x, y = tables.lInv.lookup2(x, y)
	for i := numRoundKeys - 1; i >= 2; i-- {
		k := c.dec[i]
		x, y = tables.sInvL.lookup2(x.xor(k), y.xor(k))
	}
	x = invS(x.xor(c.dec[1])).xor(c.dec[0])
	y = invS(y.xor(c.dec[1])).xor(c.dec[0])
	return x, y
}

// encryptBlocks шифрует целое число блоков; см. batchCipher.
func (c *kuznechik) encryptBlocks(dst, src []byte) {
	for len(src) >= 2*BlockSize {
		x, y := c.encrypt2(loadBlock(src), loadBlock(src[BlockSize:]))
		x.store(dst)
		y.store(dst[BlockSize:])
		dst, src = dst[2*BlockSize:], src[2*BlockSize:]
	}
	if len(src) >= BlockSize {
		c.encryptBlock(loadBlock(src)).store(dst)
	}
}

// decryptBlocks расшифровывает целое число блоков; см. batchCipher.
func (c *kuznechik) decryptBlocks(dst, src []byte) {
	for len(src) >= 2*BlockSize {
		x, y := c.decrypt2(loadBlock(src), loadBlock(src[BlockSize:]))
		x.store(dst)
		y.store(dst[BlockSize:])
		dst, src = dst[2*BlockSize:], src[2*BlockSize:]
	}
	if len(src) >= BlockSize {
		c.decryptBlock(loadBlock(src)).store(dst)
	}
}

// encryptBlocks шифрует целое число блоков; см. batchCipher. Безтабличный
// вариант не имеет пакетного пути: его стоимость определяется арифметикой, а не
// ожиданием памяти.
func (c *magma) encryptBlocks(dst, src []byte) {
	if c.ct {
		for len(src) >= bsMinMagma*MagmaBlockSize {
			blocks := min(len(src)/MagmaBlockSize, bsLanes)
			bsMagmaBlocks(&c.ks, dst, src, blocks)
			dst, src = dst[blocks*MagmaBlockSize:], src[blocks*MagmaBlockSize:]
		}
		for len(src) >= MagmaBlockSize {
			c.Encrypt(dst, src)
			dst, src = dst[MagmaBlockSize:], src[MagmaBlockSize:]
		}
		return
	}
	magmaBatch(&c.ks, dst, src)
}

// decryptBlocks расшифровывает целое число блоков; см. batchCipher.
func (c *magma) decryptBlocks(dst, src []byte) {
	if c.ct {
		for len(src) >= bsMinMagma*MagmaBlockSize {
			blocks := min(len(src)/MagmaBlockSize, bsLanes)
			bsMagmaBlocks(&c.rk, dst, src, blocks)
			dst, src = dst[blocks*MagmaBlockSize:], src[blocks*MagmaBlockSize:]
		}
		for len(src) >= MagmaBlockSize {
			c.Decrypt(dst, src)
			dst, src = dst[MagmaBlockSize:], src[MagmaBlockSize:]
		}
		return
	}
	magmaBatch(&c.rk, dst, src)
}

// magmaBatch выполняет 32 раунда над целыми блоками с раундовыми ключами kk в
// заданном порядке (K_1..K_32 для шифрования, K_32..K_1 для расшифрования: сеть
// Фейстеля одинакова). Четыре блока чередуются на каждом шаге; Magma работает с
// 32-битными словами, поэтому восемь слов четырёх блоков помещаются в регистры,
// и четыре блока оказались примерно на 50% быстрее двух. Оставшиеся от одного до
// трёх блоков проходят через более узкие циклы.
func magmaBatch(kk *[magmaRounds]uint32, dst, src []byte) {
	g := func(a, k uint32) uint32 { return bits.RotateLeft32(magmaT(a+k), 11) }

	for len(src) >= 4*MagmaBlockSize {
		a1, a0 := be32(src), be32(src[4:])
		b1, b0 := be32(src[8:]), be32(src[12:])
		c1, c0 := be32(src[16:]), be32(src[20:])
		d1, d0 := be32(src[24:]), be32(src[28:])
		for i := 0; i < magmaRounds-1; i++ {
			k := kk[i]
			a1, a0 = a0, g(a0, k)^a1
			b1, b0 = b0, g(b0, k)^b1
			c1, c0 = c0, g(c0, k)^c1
			d1, d0 = d0, g(d0, k)^d1
		}
		k := kk[magmaRounds-1]
		a1 ^= g(a0, k)
		b1 ^= g(b0, k)
		c1 ^= g(c0, k)
		d1 ^= g(d0, k)
		putBE32(dst, a1)
		putBE32(dst[4:], a0)
		putBE32(dst[8:], b1)
		putBE32(dst[12:], b0)
		putBE32(dst[16:], c1)
		putBE32(dst[20:], c0)
		putBE32(dst[24:], d1)
		putBE32(dst[28:], d0)
		dst, src = dst[4*MagmaBlockSize:], src[4*MagmaBlockSize:]
	}
	if len(src) >= 2*MagmaBlockSize {
		a1, a0 := be32(src), be32(src[4:])
		b1, b0 := be32(src[8:]), be32(src[12:])
		for i := 0; i < magmaRounds-1; i++ {
			k := kk[i]
			a1, a0 = a0, g(a0, k)^a1
			b1, b0 = b0, g(b0, k)^b1
		}
		k := kk[magmaRounds-1]
		a1 ^= g(a0, k)
		b1 ^= g(b0, k)
		putBE32(dst, a1)
		putBE32(dst[4:], a0)
		putBE32(dst[8:], b1)
		putBE32(dst[12:], b0)
		dst, src = dst[2*MagmaBlockSize:], src[2*MagmaBlockSize:]
	}
	if len(src) >= MagmaBlockSize {
		a1, a0 := be32(src), be32(src[4:])
		for i := 0; i < magmaRounds-1; i++ {
			a1, a0 = a0, g(a0, kk[i])^a1
		}
		a1 ^= g(a0, kk[magmaRounds-1])
		putBE32(dst, a1)
		putBE32(dst[4:], a0)
	}
}

func be32(b []byte) uint32 {
	_ = b[3]
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func putBE32(b []byte, v uint32) {
	_ = b[3]
	b[0], b[1], b[2], b[3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
}
