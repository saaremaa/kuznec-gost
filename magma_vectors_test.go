package kuznec

import (
	"bytes"
	"crypto/cipher"
	"testing"
)

// Официальные тестовые векторы для Magma в режимах этого пакета.
//
//   - ГОСТ Р 34.13-2015, приложение A.2 ("Блочный шифр с длиной блока n = 64
//     бит"): ECB, CTR, OFB, CBC, CFB и MAC. Стандарт фиксирует s = n для
//     CTR, OFB и CFB, регистры m = 2n для OFB и CFB и m = 3n для CBC, а
//     длину MAC s = 32.
//   - RFC 9058, приложение A.2: MGM с Magma, примеры 1 и 2.
//
// Каждый вектор прогоняется через все реализации: табличный и безтабличный
// шифр, общий поблочный путь (шифр, скрытый за plainBlock) и, где режим
// предоставляет такую возможность, параллельный конструктор с принудительно
// включёнными параллельными путями.

var (
	g3413Key = mustHex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")

	// P1..P4 из A.2.
	g3413Plain = mustHex("92def06b3c130a59" + "db54c704f8189d20" + "4a98fb2e67a8024c" + "8912409b17b57e41")

	// Таблица A.7.
	g3413ECB = mustHex("2b073f0494f372a0" + "de70e715d3556e48" + "11d8d9e9eacfbc1e" + "7c68260996c67efb")

	// A.2.2, таблица A.8: IV = 12345678.
	g3413CTRIV = mustHex("12345678")
	g3413CTR   = mustHex("4e98110c97b7b93c" + "3e250d93d6e85d69" + "136d868807b2dbef" + "568eb680ab52a12d")

	// A.2.3, таблица A.9: m = 2n.
	g3413OFBIV = mustHex("1234567890abcdef234567890abcdef1")
	g3413OFB   = mustHex("db37e0e266903c83" + "0d46644c1f9a089c" + "a0f83062430e327e" + "c824efb8bd4fdb05")

	// A.2.4, таблица A.10: m = 3n.
	g3413CBCIV = mustHex("1234567890abcdef234567890abcdef134567890abcdef12")
	g3413CBC   = mustHex("96d1b05eea683919" + "aff76129abb937b9" + "5058b4a1c4bc0019" + "20b78b1a7cd7e667")

	// A.2.5, таблица A.11: m = 2n.
	g3413CFBIV = mustHex("1234567890abcdef234567890abcdef1")
	g3413CFB   = mustHex("db37e0e266903c83" + "0d46644c1f9a089c" + "24bdd2035315d38b" + "bcc0321421075505")

	// A.2.6, таблица A.12: s = 32.
	g3413MAC = mustHex("154e7210")
)

// magmaImpl - один способ запуска Magma.
type magmaImpl struct {
	name  string
	block func(t *testing.T) cipher.Block
}

func magmaImpls() []magmaImpl {
	mk := func(f func([]byte) (cipher.Block, error)) func(*testing.T) cipher.Block {
		return func(t *testing.T) cipher.Block {
			t.Helper()
			b, err := f(g3413Key)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	return []magmaImpl{
		{"table", mk(NewMagma)},
		{"constant-time", mk(NewMagmaConstantTime)},
		{"generic-path", func(t *testing.T) cipher.Block {
			t.Helper()
			b, err := NewMagma(g3413Key)
			if err != nil {
				t.Fatal(err)
			}
			return plainBlock{b} // скрывает пакетную реализацию
		}},
	}
}

func TestMagmaGOST34132015Modes(t *testing.T) {
	forceParallel(t)

	for _, impl := range magmaImpls() {
		t.Run(impl.name, func(t *testing.T) {
			blk := impl.block(t)
			n := blk.BlockSize()
			if n != MagmaBlockSize {
				t.Fatalf("block size %d", n)
			}

			// A.2.1 ECB, последовательный и параллельные конструкторы.
			for _, w := range []int{1, 3, -1} {
				enc, _ := NewECBEncrypterParallel(blk, w)
				dec, _ := NewECBDecrypterParallel(blk, w)
				got := make([]byte, len(g3413Plain))
				enc.CryptBlocks(got, g3413Plain)
				if !bytes.Equal(got, g3413ECB) {
					t.Errorf("ECB workers=%d: %x, want %x", w, got, g3413ECB)
				}
				dec.CryptBlocks(got, g3413ECB)
				if !bytes.Equal(got, g3413Plain) {
					t.Errorf("ECB decrypt workers=%d: %x", w, got)
				}
			}

			// A.2.2 CTR; тот же поток выполняет и расшифрование.
			for _, w := range []int{1, 3, -1} {
				for _, dir := range []string{"encrypt", "decrypt"} {
					s, err := NewCTRParallel(blk, g3413CTRIV, w)
					if err != nil {
						t.Fatal(err)
					}
					in, want := g3413Plain, g3413CTR
					if dir == "decrypt" {
						in, want = g3413CTR, g3413Plain
					}
					got := make([]byte, len(in))
					s.XORKeyStream(got, in)
					if !bytes.Equal(got, want) {
						t.Errorf("CTR %s workers=%d: %x, want %x", dir, w, got, want)
					}
				}
			}

			// A.2.3 OFB.
			for _, dir := range []string{"encrypt", "decrypt"} {
				s, err := NewOFB(blk, g3413OFBIV)
				if err != nil {
					t.Fatal(err)
				}
				in, want := g3413Plain, g3413OFB
				if dir == "decrypt" {
					in, want = g3413OFB, g3413Plain
				}
				got := make([]byte, len(in))
				s.XORKeyStream(got, in)
				if !bytes.Equal(got, want) {
					t.Errorf("OFB %s: %x, want %x", dir, got, want)
				}
			}

			// A.2.4 CBC (m = 3n), включая параллельный расшифровщик.
			cbcEnc, err := NewCBCEncrypter(blk, g3413CBCIV)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(g3413Plain))
			cbcEnc.CryptBlocks(got, g3413Plain)
			if !bytes.Equal(got, g3413CBC) {
				t.Errorf("CBC encrypt: %x, want %x", got, g3413CBC)
			}
			for _, w := range []int{1, 2, -1} {
				cbcDec, err := NewCBCDecrypterParallel(blk, g3413CBCIV, w)
				if err != nil {
					t.Fatal(err)
				}
				cbcDec.CryptBlocks(got, g3413CBC)
				if !bytes.Equal(got, g3413Plain) {
					t.Errorf("CBC decrypt workers=%d: %x, want %x", w, got, g3413Plain)
				}
			}

			// A.2.5 CFB (m = 2n).
			cfbEnc, err := NewCFBEncrypter(blk, g3413CFBIV)
			if err != nil {
				t.Fatal(err)
			}
			cfbEnc.XORKeyStream(got, g3413Plain)
			if !bytes.Equal(got, g3413CFB) {
				t.Errorf("CFB encrypt: %x, want %x", got, g3413CFB)
			}
			cfbDec, err := NewCFBDecrypter(blk, g3413CFBIV)
			if err != nil {
				t.Fatal(err)
			}
			cfbDec.XORKeyStream(got, g3413CFB)
			if !bytes.Equal(got, g3413Plain) {
				t.Errorf("CFB decrypt: %x, want %x", got, g3413Plain)
			}

			// A.2.6 MAC с s = 32, поданный целиком и побайтово.
			for _, chunk := range []int{len(g3413Plain), 1, 5} {
				mac, err := NewMAC(blk, 4)
				if err != nil {
					t.Fatal(err)
				}
				for p := g3413Plain; len(p) > 0; {
					c := chunk
					if c > len(p) {
						c = len(p)
					}
					mac.Write(p[:c])
					p = p[c:]
				}
				if sum := mac.Sum(nil); !bytes.Equal(sum, g3413MAC) {
					t.Errorf("MAC (chunks of %d): %x, want %x", chunk, sum, g3413MAC)
				}
			}
		})
	}
}

// RFC 9058, приложение A.2. Строки записаны так же, как напечатано в RFC (по
// 16 байт в строке), чтобы их можно было построчно сравнить с текстом.
type mgmVector struct {
	name                  string
	key, icn, aad, pt, ct []byte
	tag                   []byte
}

var rfc9058Magma = []mgmVector{
	{
		name: "example 1",
		key: mustHex("ffeeddccbbaa99887766554433221100" +
			"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
		icn: mustHex("12def06b3c130a59"),
		aad: mustHex("01010101010101010202020202020202" +
			"03030303030303030404040404040404" +
			"0505050505050505ea"),
		pt: mustHex("ffeeddccbbaa99881122334455667700" +
			"8899aabbcceeff0a0011223344556677" +
			"99aabbcceeff0a001122334455667788" +
			"aabbcceeff0a00112233445566778899" +
			"aabbcc"),
		ct: mustHex("c795066c5f9ea03b85113342459185ae" +
			"1f2e00d6bf2b785d940470b8bb9c8e7d" +
			"9a5dd3731f7ddc70ec27cb0ace6fa576" +
			"70f65c646abb75d547aa37c3bcb5c34e" +
			"03bb9c"),
		tag: mustHex("a7928069aa10fd10"),
	},
	{
		name: "example 2",
		key: mustHex("99aabbccddeeff00112233445566" + "77fe" +
			"dcba98765432100123456789abcdef88"),
		icn: mustHex("0077665544332211"),
		aad: nil,
		pt:  mustHex("22334455667700ff"),
		ct:  mustHex("6a95e1426b259d4e"),
		tag: mustHex("334ee270450bec9e"),
	},
}

func TestMagmaMGMRFC9058(t *testing.T) {
	forceParallel(t)

	for _, v := range rfc9058Magma {
		for _, impl := range magmaImpls() {
			t.Run(v.name+"/"+impl.name, func(t *testing.T) {
				blk, err := newBlockForKey(impl, v.key)
				if err != nil {
					t.Fatal(err)
				}
				want := append(append([]byte(nil), v.ct...), v.tag...)

				for _, w := range []int{1, 2, -1} {
					a, err := NewMGMParallel(blk, MagmaBlockSize, w)
					if err != nil {
						t.Fatal(err)
					}
					got := a.Seal(nil, v.icn, v.pt, v.aad)
					if !bytes.Equal(got, want) {
						t.Fatalf("Seal workers=%d:\n got %x\nwant %x", w, got, want)
					}
					pt, err := a.Open(nil, v.icn, want, v.aad)
					if err != nil {
						t.Fatalf("Open workers=%d: %v", w, err)
					}
					if !bytes.Equal(pt, v.pt) {
						t.Fatalf("Open workers=%d: %x, want %x", w, pt, v.pt)
					}
					bad := append([]byte(nil), want...)
					bad[len(bad)-1] ^= 1
					if _, err := a.Open(nil, v.icn, bad, v.aad); err == nil {
						t.Fatalf("workers=%d: forged tag accepted", w)
					}
				}
			})
		}
	}
}

// newBlockForKey создаёт реализацию impl для произвольного ключа.
func newBlockForKey(impl magmaImpl, key []byte) (cipher.Block, error) {
	switch impl.name {
	case "constant-time":
		return NewMagmaConstantTime(key)
	case "generic-path":
		b, err := NewMagma(key)
		if err != nil {
			return nil, err
		}
		return plainBlock{b}, nil
	}
	return NewMagma(key)
}
