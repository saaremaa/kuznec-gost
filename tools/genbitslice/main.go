// Команда genbitslice порождает bitslice_gen.go: логические схемы S-блоков и
// линейного преобразования для обработки 64 блоков битовыми срезами.
//
//	go run ./tools/genbitslice > bitslice_gen.go
//
// Таблицы здесь открыты и участвуют только в порождении кода: в полученном
// коде нет обращений к памяти и ветвлений, зависящих от данных.
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"math/bits"
	"os"
	"sort"
	"strings"
)

var sBox = [256]byte{
	0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16,
	0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
	0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA,
	0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
	0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21,
	0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
	0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0,
	0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
	0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB,
	0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
	0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12,
	0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
	0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7,
	0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
	0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E,
	0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
	0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9,
	0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
	0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC,
	0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
	0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44,
	0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
	0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F,
	0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
	0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7,
	0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
	0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE,
	0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
	0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B,
	0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
	0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0,
	0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6,
}

var magmaSBox = [8][16]byte{
	{12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1},
	{6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15},
	{11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0},
	{12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11},
	{7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12},
	{5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0},
	{8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7},
	{1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2},
}

var lCoeff = [16]byte{148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1}

var out bytes.Buffer

func p(format string, a ...any) { fmt.Fprintf(&out, format+"\n", a...) }

// emitter выдаёт присваивания временным переменным и не повторяет выражения.
type emitter struct {
	seen map[string]string
	n    int
}

func (e *emitter) def(expr string) string {
	if v, ok := e.seen[expr]; ok {
		return v
	}
	v := fmt.Sprintf("t%d", e.n)
	e.n++
	e.seen[expr] = v
	p("%s := %s", v, expr)
	return v
}

// minterms возвращает 16 минтермов четырёх переменных.
func (e *emitter) minterms(x [4]string) (m [16]string) {
	var lo, hi [4]string
	for i := 0; i < 4; i++ {
		a, b := x[0], x[1]
		c, d := x[2], x[3]
		if i&1 == 0 {
			a, c = "^"+a, "^"+c
		}
		if i&2 == 0 {
			b, d = "^"+b, "^"+d
		}
		lo[i] = e.def(a + " & " + b)
		hi[i] = e.def(c + " & " + d)
	}
	for i := range m {
		m[i] = e.def(lo[i&3] + " & " + hi[i>>2])
	}
	return m
}

// sbox8 строит 8-битную подстановку: out = OR_h (mh[h] & f_h(младшая тетрада)).
func sbox8(name string, s *[256]byte) {
	p("// %s заменяет каждый из 64 байтов, заданных плоскостями x.", name)
	p("func %s(x *[8]uint64) {", name)
	p("x0, x1, x2, x3, x4, x5, x6, x7 := x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]")
	e := &emitter{seen: map[string]string{}}
	ml := e.minterms([4]string{"x0", "x1", "x2", "x3"})
	mh := e.minterms([4]string{"x4", "x5", "x6", "x7"})
	// Суммы подмножеств каждой четвёрки минтермов; строятся по требованию,
	// чтобы в коде не было неиспользуемых переменных.
	var group func(g, set int) string
	group = func(g, set int) string {
		low := bits.TrailingZeros(uint(set))
		if rest := set &^ (1 << low); rest != 0 {
			return e.def(group(g, rest) + " | " + ml[4*g+low])
		}
		return ml[4*g+low]
	}
	for bit := 0; bit < 8; bit++ {
		var sum []string
		for h := 0; h < 16; h++ {
			var parts []string
			for g := 0; g < 4; g++ {
				set := 0
				for k := 0; k < 4; k++ {
					set |= int(s[h<<4|(4*g+k)]>>bit&1) << k
				}
				if set != 0 {
					parts = append(parts, group(g, set))
				}
			}
			if len(parts) > 0 {
				f := e.def(strings.Join(parts, " | "))
				sum = append(sum, e.def(mh[h]+" & "+f))
			}
		}
		p("x[%d] = %s", bit, strings.Join(sum, " | "))
	}
	p("}\n")
}

func gfMul(x, y byte) byte {
	var z byte
	for ; y != 0; y >>= 1 {
		if y&1 != 0 {
			z ^= x
		}
		hi := x & 0x80
		x <<= 1
		if hi != 0 {
			x ^= 0xC3
		}
	}
	return z
}

func l(a [16]byte, inverse bool) [16]byte {
	for step := 0; step < 16; step++ {
		var s byte
		if inverse {
			first := a[0]
			copy(a[:], a[1:])
			a[15] = first
			for i, c := range lCoeff {
				s ^= gfMul(a[i], c)
			}
			a[15] = s
		} else {
			for i, c := range lCoeff {
				s ^= gfMul(a[i], c)
			}
			copy(a[1:], a[:15])
			a[0] = s
		}
	}
	return a
}

type set128 [2]uint64

// linear строит схему из XOR для матрицы 128x128 жадным выделением самых
// частых пар (алгоритм Паара). Переменная i*8+b - бит b байта i.
func linear(name string, inverse bool) {
	users := make([]set128, 128) // в каких выходах участвует переменная
	for in := 0; in < 128; in++ {
		var a [16]byte
		a[in/8] = 1 << (in % 8)
		r := l(a, inverse)
		for o := 0; o < 128; o++ {
			if r[o/8]>>(o%8)&1 != 0 {
				users[in][o/64] |= 1 << (o % 64)
			}
		}
	}
	names := make([]string, 128)
	for i := range names {
		names[i] = fmt.Sprintf("s[%d][%d]", i/8, i%8)
	}
	p("// %s применяет линейное преобразование к 64 блокам.", name)
	p("func %s(s *[16][8]uint64) {", name)
	// best[i] - лучший партнёр j > i; пересчитывается только при изменениях.
	count := func(i, j int) int {
		return bits.OnesCount64(users[i][0]&users[j][0]) + bits.OnesCount64(users[i][1]&users[j][1])
	}
	type pair struct{ n, j int }
	var best []pair
	scan := func(i int) pair {
		b := pair{}
		for j := i + 1; j < len(users); j++ {
			if n := count(i, j); n > b.n {
				b = pair{n, j}
			}
		}
		return b
	}
	for i := range users {
		best = append(best, scan(i))
	}
	for {
		bi := 0
		for i := range best {
			if best[i].n > best[bi].n {
				bi = i
			}
		}
		if best[bi].n < 2 {
			break
		}
		bj := best[bi].j
		common := set128{users[bi][0] & users[bj][0], users[bi][1] & users[bj][1]}
		v := fmt.Sprintf("t%d", len(users)-128)
		p("%s := %s ^ %s", v, names[bi], names[bj])
		for _, k := range []int{bi, bj} {
			users[k][0] &^= common[0]
			users[k][1] &^= common[1]
		}
		users = append(users, common)
		names = append(names, v)
		best = append(best, pair{})
		last := len(users) - 1
		for i := 0; i < last; i++ {
			if i == bi || i == bj || best[i].j == bi || best[i].j == bj {
				best[i] = scan(i)
			} else if n := count(i, last); n > best[i].n {
				best[i] = pair{n, last}
			}
		}
	}
	terms := make([][]string, 128)
	for i, u := range users {
		for o := 0; o < 128; o++ {
			if u[o/64]>>(o%64)&1 != 0 {
				terms[o] = append(terms[o], names[i])
			}
		}
	}
	for o := range terms {
		sort.Strings(terms[o])
		p("o%d := %s", o, strings.Join(terms[o], " ^ "))
	}
	for o := range terms {
		p("s[%d][%d] = o%d", o/8, o%8, o)
	}
	p("}\n")
}

// magmaS строит восемь 4-битных подстановок по алгебраической нормальной форме.
func magmaS() {
	p("// bsMagmaS применяет S-блоки «Магмы» к 64 словам, заданным плоскостями x.")
	p("func bsMagmaS(x *[32]uint64) {")
	e := &emitter{seen: map[string]string{}}
	for box := 0; box < 8; box++ {
		var mono func(m int) string
		mono = func(m int) string {
			low := bits.TrailingZeros(uint(m))
			v := fmt.Sprintf("x[%d]", 4*box+low)
			if rest := m &^ (1 << low); rest != 0 {
				return e.def(mono(rest) + " & " + v)
			}
			return e.def(v)
		}
		var outs [4]string
		for o := 0; o < 4; o++ {
			var a [16]byte
			for x := range a {
				a[x] = magmaSBox[box][x] >> o & 1
			}
			for b := 1; b < 16; b <<= 1 {
				for m := range a {
					if m&b != 0 {
						a[m] ^= a[m^b]
					}
				}
			}
			var terms []string
			for m := 1; m < 16; m++ {
				if a[m] != 0 {
					terms = append(terms, mono(m))
				}
			}
			expr := strings.Join(terms, " ^ ")
			if a[0] != 0 {
				expr = "^(" + expr + ")"
			}
			outs[o] = e.def(expr)
		}
		for o, v := range outs {
			p("x[%d] = %s", 4*box+o, v)
		}
	}
	p("}")
}

func main() {
	var inv [256]byte
	for i, v := range sBox {
		inv[v] = byte(i)
	}
	p("// Code generated by tools/genbitslice; DO NOT EDIT.\n")
	p("package kuznec\n")
	sbox8("bsSBox", &sBox)
	sbox8("bsSBoxInv", &inv)
	linear("bsL", false)
	linear("bsLInv", true)
	magmaS()
	code, err := format.Source(out.Bytes())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(code)
}
