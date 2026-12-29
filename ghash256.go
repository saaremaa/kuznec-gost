package kuznec

import (
	"crypto/subtle"
	"encoding/binary"
)

// GHASH над GF(2^256) для GCM-ACPKM с 256-битным блоком (RFC 8645, разделы
// 6.2.3 и 6.3.3): многочлен x^256 + x^10 + x^5 + x^2 + 1, порядок бит - как в
// GCM (левый бит блока - коэффициент при x^0). Ни ГОСТ, ни этот пакет не
// содержат 256-битного блочного шифра: он задаётся вызывающим кодом.

// gcmMul256 устанавливает dst = x*y. Время не зависит от значений.
func gcmMul256(dst, x, y *[32]byte) {
	var v, z [4]uint64
	var a [4]uint64
	for i := range v {
		a[i] = binary.BigEndian.Uint64(x[8*i:])
		v[i] = binary.BigEndian.Uint64(y[8*i:])
	}
	for _, word := range a {
		for bit := 63; bit >= 0; bit-- {
			mask := 0 - (word >> uint(bit) & 1)
			for i := range z {
				z[i] ^= v[i] & mask
			}
			carry := 0 - (v[3] & 1)
			v[3] = v[3]>>1 | v[2]<<63
			v[2] = v[2]>>1 | v[1]<<63
			v[1] = v[1]>>1 | v[0]<<63
			v[0] = v[0]>>1 ^ 0xa420000000000000&carry
		}
	}
	for i := range z {
		binary.BigEndian.PutUint64(dst[8*i:], z[i])
	}
}

// ghash256 вычисляет GHASH(A | 0^v | C | 0^u | Vec_128(|A|) | Vec_128(|C|)).
func ghash256(h, a, c []byte) (y [32]byte) {
	key := (*[32]byte)(h)
	for _, data := range [2][]byte{a, c} {
		for len(data) > 0 {
			n := subtle.XORBytes(y[:], y[:], data) // не больше len(y)
			gcmMul256(&y, &y, key)
			data = data[n:]
		}
	}
	var lens [32]byte
	binary.BigEndian.PutUint64(lens[8:], uint64(len(a))*8)
	binary.BigEndian.PutUint64(lens[24:], uint64(len(c))*8)
	subtle.XORBytes(y[:], y[:], lens[:])
	gcmMul256(&y, &y, key)
	return y
}
