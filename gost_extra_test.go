package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func kuz(t *testing.T) cipher.Block {
	t.Helper()
	b, err := NewCipher(unhex(t, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ГОСТ 34.13-2018 (изм. N 1), пример А.2.8: CTR-ACPKM, N = 256 бит.
func TestGOSTCTRACPKMVector(t *testing.T) {
	plain := unhex(t, "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a"+
		"112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011"+
		"33445566778899aabbcceeff0a001122445566778899aabbcceeff0a00112233"+
		"5566778899aabbcceeff0a0011223344")
	want := unhex(t, "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4"+
		"4bceeb8f646f4c55001706275e85e800587c4df568d094393e4834afd0805046"+
		"cf30f57686aeece11cfc6c316b8a896edffd07ec813636460c4f3b743423163e"+
		"6409a9c282fac8d469d221e7fbd6de5d")
	s, err := NewCTRACPKM(unhex(t, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"), unhex(t, "1234567890abcef0"), 32)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(plain))
	s.XORKeyStream(got, plain)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

// s = n должно совпадать с быстрыми режимами.
func TestSegmentFullBlockMatchesFastModes(t *testing.T) {
	block := kuz(t)
	iv := unhex(t, "1234567890abcef0a1b2c3d4e5f0011223344556677889901213141516171819")
	src := make([]byte, 101)
	for i := range src {
		src[i] = byte(i)
	}
	must := func(s cipher.Stream, err error) cipher.Stream {
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pairs := map[string][2]cipher.Stream{
		"ctr": {must(NewCTR(block, iv[:8])), must(NewCTRSegment(block, iv[:8], 16))},
		"ofb": {must(NewOFB(block, iv)), must(NewOFBSegment(block, iv, 16))},
		"enc": {must(NewCFBEncrypter(block, iv)), must(NewCFBSegmentEncrypter(block, iv, 16))},
		"dec": {must(NewCFBDecrypter(block, iv)), must(NewCFBSegmentDecrypter(block, iv, 16))},
	}
	for name, p := range pairs {
		a, b := make([]byte, len(src)), make([]byte, len(src))
		p[0].XORKeyStream(a, src)
		p[1].XORKeyStream(b, src)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: mismatch", name)
		}
	}
}

// Эталон для s < n и произвольного m строится прямо по формулам стандарта.
func TestSegmentAgainstDefinition(t *testing.T) {
	block := kuz(t)
	n := block.BlockSize()
	src := make([]byte, 77)
	for i := range src {
		src[i] = byte(i * 7)
	}
	for _, s := range []int{1, 3, 8, 15, 16} {
		for _, m := range []int{16, 19, 32, 41} {
			reg := bytes.Repeat([]byte{0x5a}, m)
			want := make([]byte, len(src))
			y := make([]byte, n)
			for off := 0; off < len(src); off += s {
				end := min(off+s, len(src))
				block.Encrypt(y, reg[:n])
				for i := off; i < end; i++ {
					want[i] = src[i] ^ y[i-off]
				}
				if end-off == s {
					reg = append(reg[s:], want[off:end]...)
				}
			}
			iv := bytes.Repeat([]byte{0x5a}, m)
			enc, err := NewCFBSegmentEncrypter(block, iv, s)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := NewCFBSegmentDecrypter(block, iv, s)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(src))
			for off := 0; off < len(src); off += 5 { // поток кусками, на месте
				end := min(off+5, len(src))
				copy(got[off:end], src[off:end])
				enc.XORKeyStream(got[off:end], got[off:end])
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encrypt s=%d m=%d", s, m)
			}
			dec.XORKeyStream(got, got)
			if !bytes.Equal(got, src) {
				t.Fatalf("decrypt s=%d m=%d", s, m)
			}
		}
		// CTR: гамма - первые s байт E_K(IV || 0 + i).
		iv := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		ctr := append(append([]byte(nil), iv...), make([]byte, 8)...)
		y := make([]byte, n)
		want := make([]byte, len(src))
		for i := range src {
			if i%s == 0 {
				block.Encrypt(y, ctr)
				ctr[n-1]++
			}
			want[i] = src[i] ^ y[i%s]
		}
		st, err := NewCTRSegment(block, iv, s)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(src))
		st.XORKeyStream(got, src)
		if !bytes.Equal(got, want) {
			t.Fatalf("ctr s=%d", s)
		}
	}
}

// CFB с m, не кратным n, доступен и через обычный конструктор.
func TestCFBArbitraryRegister(t *testing.T) {
	block, iv := kuz(t), make([]byte, 19)
	enc, err := NewCFBEncrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewCFBDecrypter(block, iv)
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("произвольная длина регистра, m >= n")
	buf := append([]byte(nil), src...)
	enc.XORKeyStream(buf, buf)
	dec.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, src) {
		t.Fatal("round trip failed")
	}
}

func TestSegmentErrors(t *testing.T) {
	block := kuz(t)
	var seg SegmentSizeError
	for _, s := range []int{0, 17} {
		if _, err := NewOFBSegment(block, make([]byte, 16), s); !errors.As(err, &seg) {
			t.Errorf("s=%d: %v", s, err)
		}
	}
	if _, err := NewCTRSegment(block, make([]byte, 7), 8); err == nil {
		t.Error("short ICN accepted")
	}
	if _, err := NewOFBSegment(block, make([]byte, 19), 8); err == nil {
		t.Error("OFB register not a multiple of n accepted")
	}
	if _, err := NewCFBSegmentEncrypter(block, make([]byte, 15), 8); err == nil {
		t.Error("short IV accepted")
	}
}

// Nonce со старшим битом из сети - ошибка, а не паника.
func TestMGMOpenHighBitNonce(t *testing.T) {
	a, err := NewMGM(kuz(t), 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	nonce[0] = 0x80
	if _, err := a.Open(nil, nonce, make([]byte, 32), nil); err != ErrMGMOpen {
		t.Fatalf("got %v", err)
	}
}

const extKey = "000102030405060708090a0b0c0d0e0f0f0e0d0c0b0a09080706050403020100"

func checkKeys(t *testing.T, got [][]byte, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range want {
		if hex.EncodeToString(got[i]) != w {
			t.Errorf("K^%d = %x", i+1, got[i])
		}
	}
}

// RFC 8645, приложение A.1.1 (AES-256). Пример в RFC посчитан со счётчиком от
// Vec_n(1), а формула раздела 5.2.1 начинает с Vec_n(0). Пакет следует формуле,
// поэтому материал примера совпадает с нашим со сдвигом на один блок.
func TestExtParallelCVector(t *testing.T) {
	keys, err := ExtParallelC(aes.NewCipher, unhex(t, extKey), 129)
	if err != nil {
		t.Fatal(err)
	}
	m := bytes.Join(keys, nil)[aes.BlockSize:]
	shifted := [][]byte{m[0:32], m[32:64], m[64:96]}
	checkKeys(t, shifted, nil,
		"51168ab6c8a83865548531a5d2bac386647d5cd51c3d6298bc09b1d864ecd9b1",
		"6fedf5d377574875352b5f4db65be015b8029232d8d38d73fedcddc6c83678bd",
		"b6402485a424bd35b4264313762670b65bf3303d3b20eb14d13bb79174e3dbec")
	checkKeys(t, [][]byte{m[125*32 : 126*32], m[126*32 : 127*32]}, nil,
		"2f3f151b538823cd7d03fc3dfdb3575e23e41c4e46ff6b3334122784ef5d8223",
		"8e5131fb0b64bbd0bcd4c57b1c66effd974375106caf5d5e41e017f4056305ed")
}

// Значения получены независимой реализацией на Python (cryptography, hmac):
// это перекрёстная проверка, а не официальные векторы.
func TestExtOtherConstructions(t *testing.T) {
	key := unhex(t, extKey)
	keys, err := ExtSerialC(aes.NewCipher, key, 3)
	checkKeys(t, keys, err,
		"66b8bde5906cecdffa8ab2fd9284ebf051168ab6c8a83865548531a5d2bac386",
		"c419511e11afb78645a914e7136efd2229986b798aa559babe0fecc88e3cea34",
		"a1d6da543c8c16b675aee4c40682ce77336da3b6ef8c68feafc6b3223706bced")
	keys, err = ExtParallelH(sha256.New, key, []byte("SHA2label"), 3)
	checkKeys(t, keys, err,
		"c1a14ca03029be439f353c791a514857267acd5ae87de7d1b2e2c7afa429bd35",
		"0368bb74412a98edc47b94ccdf9cf49ea9b8a95f0edc3c1e3bd2594dd17582d4",
		"2fd368d3a78f91e63b68dc2b411dac800ac3141d80263e61c90d24452abdb1ae")
	keys, err = ExtSerialH(sha256.New, key, []byte("label1"), []byte("label2"), 3)
	checkKeys(t, keys, err,
		"49604179c096f7ab24e5e8a80bb0f8b3f8a9332e7bf17d7b16186f54a77f229d",
		"b5ade710ff8446ab1913a66733f44ecd150e74e68e22c268536f7c72adf85db8",
		"ed41a835f9c2d0339a03b1c02f1e2bff37fc083ad59acf1769cf59d736cd4aae")
	if _, err := ExtSerialH(sha256.New, key, nil, nil, 1); err == nil {
		t.Error("equal labels accepted")
	}
	if _, err := ExtParallelH(sha256.New, key, nil, 256); err == nil {
		t.Error("HKDF length limit ignored")
	}
}
