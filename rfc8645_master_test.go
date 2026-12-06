package kuznec

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"strings"
	"testing"
)

// Тестовые векторы RFC 8645, приложение A.2.2 (внутренняя смена ключа с
// мастер-ключом). В RFC используется AES; размеры в RFC указаны в битах, здесь
// в байтах.

func rfcHex(s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}

const (
	rfcMasterKey = `88 99 AA BB CC DD EE FF 00 11 22 33 44 55 66 77
		FE DC BA 98 76 54 32 10 01 23 45 67 89 AB CD EF`
	rfcMasterIV = `12 34 56 78 90 AB CE F0 A1 B2 C3 D4 E5 F0 01 12`
	rfcMasterP  = `11 22 33 44 55 66 77 00 FF EE DD CC BB AA 99 88
		00 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A
		11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00
		22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11
		33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22
		44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22 33
		55 66 77 88 99 AA BB CC EE FF 0A 00 11 22 33 44`
)

func rfcCfg(n, t int) MasterConfig {
	return MasterConfig{SectionSize: n, KeyFrequency: t, NewBlock: aes.NewCipher}
}

func TestRFC8645MasterKeys(t *testing.T) {
	key := rfcHex(rfcMasterKey)
	want := rfcHex(`9F 10 BB F1 3A 79 FB BD 4A 4C A8 64 C4 90 74 64
		39 FE 50 6D 4B 86 9B 21 03 A3 B6 A4 79 28 3C 60
		77 91 17 50 E0 D1 77 E5 9A 13 78 2B F1 89 08 D0
		AB 6B 59 EE 92 49 05 B3 AB C7 A4 E3 69 65 76 C3
		E8 76 2B 30 8B 08 EB CE 3E 93 9A C2 C0 3E 76 D4
		60 9A AB D9 15 33 13 D3 CF D3 94 E7 75 DF 3A 94
		F2 EE 91 45 6B DC 3D E4 91 2C 87 C3 29 CF 31 A9
		2F 20 2E 5A C4 9A 2A 65 31 33 D6 74 8C 4F F9 12`)
	got, err := ACPKMMaster(key, 32, 4, rfcCfg(32, 64))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("K^1..K^4: %x, %v", got, err)
	}

	// OMAC: d = k+n = 48, T* = 96.
	wantO := rfcHex(`9F 10 BB F1 3A 79 FB BD 4A 4C A8 64 C4 90 74 64
		39 FE 50 6D 4B 86 9B 21 03 A3 B6 A4 79 28 3C 60
		77 91 17 50 E0 D1 77 E5 9A 13 78 2B F1 89 08 D0
		AB 6B 59 EE 92 49 05 B3 AB C7 A4 E3 69 65 76 C3
		9D CC 66 42 0D FF 45 5B 21 F3 93 F0 D4 D6 6E 67
		BB 1B 06 0B 87 66 6D 08 7A 9D A7 49 55 C3 5B 48
		F2 EE 91 45 6B DC 3D E4 91 2C 87 C3 29 CF 31 A9
		2F 20 2E 5A C4 9A 2A 65 31 33 D6 74 8C 4F F9 12
		78 21 C7 C7 6C BD 79 63 56 AC F8 8E 69 6A 00 07`)
	got, err = ACPKMMaster(key, 48, 3, rfcCfg(32, 96))
	if err != nil || !bytes.Equal(got, wantO) {
		t.Fatalf("OMAC key material: %x, %v", got, err)
	}

	// GCM: k = 192, T* = 384 бит.
	wantG := rfcHex(`93 BA AF FB 35 FB E7 39 C1 7C 6A C2 2E EC F1 8F
		7B 89 F0 BF 8B 18 07 05 96 48 68 9F 36 A7 65 CC
		CD 5D AC E2 0D 47 D9 18 D7 86 D0 41 A8 3B AB 99
		F5 F8 B1 06 D2 71 78 B1 B0 08 C9 99 0B 72 E2 87
		5A 2D 3C BE F1 6E 67 3C`)
	got, err = ACPKMMaster(make([]byte, 24), 24, 3, rfcCfg(32, 48))
	if err != nil || !bytes.Equal(got, wantG) {
		t.Fatalf("GCM key material: %x, %v", got, err)
	}
}

func TestRFC8645CTRACPKMMaster(t *testing.T) {
	s, err := NewCTRACPKMMaster(rfcHex(rfcMasterKey), rfcHex(rfcMasterIV)[:8], rfcCfg(32, 64))
	if err != nil {
		t.Fatal(err)
	}
	p := rfcHex(rfcMasterP)
	got := make([]byte, len(p))
	s.XORKeyStream(got, p)
	want := rfcHex(`9D 80 85 C6 F2 36 12 3F 71 51 D5 2B 24 33 D4 D4
		F6 B7 87 89 1C 41 78 9A AB 45 9B D3 1E DB 76 AB
		5B 25 6C C2 50 E1 05 1C 84 24 C6 34 DC 0B 29 71
		01 06 22 FA 07 AA 76 3E 1B D3 F3 54 4F 58 4A C6
		9B 4D 38 DA 9F 33 CB 56 65 A2 ED 8F CB 66 84 CA
		82 B6 08 F9 D3 1B 00 7F 6A 82 EB 87 B1 E7 B9 DC
		D7 4D 9E 8F 0F 9D FF 59 9B C9 35 A7 16 DA 73 66`)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x\nwant %x", got, want)
	}
}

func TestRFC8645CBCACPKMMaster(t *testing.T) {
	p := rfcHex(rfcMasterP)
	want := rfcHex(`59 CB 5B CA C2 69 2C 60 0D 46 03 A0 C7 40 C9 7C
		80 B6 02 74 54 8B F7 C9 78 1F A1 05 8B F6 8B 42
		8C 24 FB CF 68 15 B1 AF 65 FE 47 75 95 B4 97 59
		19 65 A5 00 58 0D 50 23 72 1B E9 90 E1 83 30 E9
		56 D8 34 F4 6F 0F 4D E6 20 53 A9 5C B5 F6 3C 14
		66 68 2B 8B DD 6E B2 7E DE C7 51 D6 2F 45 A5 45
		7F 4D 87 F9 CA E9 56 09 79 C4 FA FE 34 0B 45 34`)
	enc, err := NewCBCACPKMMasterEncrypter(rfcHex(rfcMasterKey), rfcHex(rfcMasterIV), rfcCfg(32, 64))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(p))
	enc.CryptBlocks(got, p)
	if !bytes.Equal(got, want) {
		t.Fatalf("encrypt: got %x\nwant %x", got, want)
	}
	dec, _ := NewCBCACPKMMasterDecrypter(rfcHex(rfcMasterKey), rfcHex(rfcMasterIV), rfcCfg(32, 64))
	back := make([]byte, len(want))
	dec.CryptBlocks(back, want)
	if !bytes.Equal(back, p) {
		t.Fatalf("decrypt: got %x", back)
	}
}

func TestRFC8645CFBACPKMMaster(t *testing.T) {
	p := rfcHex(rfcMasterP)[:104] // пример RFC заканчивается неполным блоком
	want := rfcHex(`0D 1B AE 1D AD 3B E6 91 56 3C CF 53 D8 BF 09 8B
		6B B3 E7 71 16 3C A0 7C 9D 8D AC 3C 5C A8 09 24
		84 67 6C 9F 96 F8 7D 9B 06 61 AB 39 53 86 A9 88
		C2 99 76 08 E6 D3 CF 0C 10 F9 73 8D 07 40 C8 A3
		CD 06 D9 16 B5 D9 57 B9 8D 0D 51 BB F2 49 77 AB
		45 71 E6 F0 0E 81 0F F8 DD E4 33 BF 0A F4 20 90
		C2 3A E1 BF CC B4 37 B3`)
	enc, err := NewCFBACPKMMasterEncrypter(rfcHex(rfcMasterKey), rfcHex(rfcMasterIV), rfcCfg(32, 64))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(p))
	enc.XORKeyStream(got, p)
	if !bytes.Equal(got, want) {
		t.Fatalf("encrypt: got %x\nwant %x", got, want)
	}
	dec, _ := NewCFBACPKMMasterDecrypter(rfcHex(rfcMasterKey), rfcHex(rfcMasterIV), rfcCfg(32, 64))
	back := make([]byte, len(want))
	dec.XORKeyStream(back, want)
	if !bytes.Equal(back, p) {
		t.Fatalf("decrypt: got %x", back)
	}
}

func TestRFC8645OMACACPKMMaster(t *testing.T) {
	m := rfcHex(rfcMasterP)[:80]
	h, err := NewOMACACPKMMaster(rfcHex(rfcMasterKey), 16, rfcCfg(32, 96))
	if err != nil {
		t.Fatal(err)
	}
	h.Write(m)
	want := rfcHex(`B3 AD B8 92 18 32 05 4C 09 21 E7 B8 08 CF A0 B8`)
	if got := h.Sum(nil); !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestRFC8645GCMACPKMMaster(t *testing.T) {
	aead, err := NewGCMACPKMMaster(make([]byte, 24), 12, 16, rfcCfg(32, 48))
	if err != nil {
		t.Fatal(err)
	}
	want := rfcHex(`43 FA 71 81 64 B1 E3 D7 1E 7B 65 39 A7 02 1D 52
		69 9B 9E 1B 43 24 B7 52 95 74 E7 90 F2 BE 60 E8
		11 62 C9 90 2A 2B 77 7F D9 6A D6 1A 99 E0 C6 DE
		4B 91 D4 29 E3 1A 8C 11 AF F0 BC 47 F6 80 AF 14
		40 1C C1 18 14 63 8E 76 24 83 37 75 16 34 70 08
		CC 3A BA 11 8C E7 85 FD 77 78 94 D4 B5 20 69 F8`)
	nonce, ad, pt := make([]byte, 12), []byte{0x11, 0x22, 0x33}, make([]byte, 80)
	got := aead.Seal(nil, nonce, pt, ad)
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal: got %x\nwant %x", got, want)
	}
	back, err := aead.Open(nil, nonce, want, ad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("Open: %x, %v", back, err)
	}
}
