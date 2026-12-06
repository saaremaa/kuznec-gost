package kuznec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"math/rand"
	"strings"
	"testing"
)

func TestCMACRFC4493(t *testing.T) {
	block, err := aes.NewCipher(mustHex("2b7e151628aed2a6abf7158809cf4f3c"))
	if err != nil {
		t.Fatal(err)
	}

	h, err := NewMAC(block, 16)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*cmac)
	expectHex(t, "K1", c.k1, "fbeed618357133667c85e08f7236a8de")
	expectHex(t, "K2", c.k2, "f7ddac306ae266ccf90bc11ee46d513b")

	cases := []struct {
		name string
		msg  string
		tag  string
	}{
		{"empty", "", "bb1d6929e95937287fa37d129b756746"},
		{"one block", "6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"40 bytes", "6bc1bee22e409f96e93d7e117393172a" +
			"ae2d8a571e03ac9c9eb76fac45af8e51" +
			"30c81c46a35ce411", "dfa66747de9ae63030ca32611497c827"},
		{"64 bytes", "6bc1bee22e409f96e93d7e117393172a" +
			"ae2d8a571e03ac9c9eb76fac45af8e51" +
			"30c81c46a35ce411e5fbc1191a0a52ef" +
			"f69f2445df4f9b17ad2b417be66c3710", "51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, tc := range cases {
		h.Reset()
		if _, err := h.Write(mustHex(tc.msg)); err != nil {
			t.Fatal(err)
		}
		expectHex(t, tc.name, h.Sum(nil), tc.tag)
	}
}

func TestCMACGOSTVector(t *testing.T) {
	h, err := NewMAC(newCipher(t, gostKey), 8)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*cmac)
	expectHex(t, "K1", c.k1, "297d82bc4d39e3ca0de0573298151dc7")
	expectHex(t, "K2", c.k2, "52fb05789a73c7941bc0ae65302a3b8e")

	if _, err := h.Write(gostPlain); err != nil {
		t.Fatal(err)
	}
	expectHex(t, "MAC", h.Sum(nil), "336f4d296059fbe3")
}

func TestCMACStreamingAndSum(t *testing.T) {
	block := newCipher(t, gostKey)
	data := randBytes(rand.New(rand.NewSource(11)), 200)

	one, err := MACSum(block, data, 16)
	if err != nil {
		t.Fatal(err)
	}

	h, err := NewMAC(block, 16)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(data); off += 7 {
		end := off + 7
		if end > len(data) {
			end = len(data)
		}
		if _, err := h.Write(data[off:end]); err != nil {
			t.Fatal(err)
		}
	}
	got := h.Sum(nil)
	if !bytes.Equal(got, one) {
		t.Fatalf("streamed MAC = %x, want %x", got, one)
	}

	// Sum не должен изменять состояние.
	if again := h.Sum(nil); !bytes.Equal(again, got) {
		t.Fatalf("second Sum = %x, want %x", again, got)
	}

	// Запись дополнительных данных после Sum продолжает тот же MAC.
	if _, err := h.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	continued := h.Sum(nil)
	direct, err := MACSum(block, append(append([]byte(nil), data...), []byte("tail")...), 16)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(continued, direct) {
		t.Fatalf("continued MAC = %x, want %x", continued, direct)
	}

	// Reset начинает заново.
	h.Reset()
	if _, err := h.Write(data); err != nil {
		t.Fatal(err)
	}
	if reset := h.Sum(nil); !bytes.Equal(reset, one) {
		t.Fatalf("MAC after Reset = %x, want %x", reset, one)
	}
}

func TestCMACTruncationAnd64BitBlock(t *testing.T) {
	block := newCipher(t, gostKey)
	full, err := MACSum(block, gostPlain, 16)
	if err != nil {
		t.Fatal(err)
	}
	for size := 1; size <= 16; size++ {
		got, err := MACSum(block, gostPlain, size)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, full[:size]) {
			t.Errorf("tag size %d: %x, want %x", size, got, full[:size])
		}
	}

	desBlock, err := des.NewCipher([]byte("12345678"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := MACSum(desBlock, []byte("some message"), 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 8 {
		t.Fatalf("DES MAC length = %d", len(a))
	}
	h, err := NewMAC(desBlock, 8)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*cmac)
	if len(c.k1) != 8 || len(c.k2) != 8 {
		t.Fatalf("DES subkey lengths = %d, %d", len(c.k1), len(c.k2))
	}
}

func TestCMACErrors(t *testing.T) {
	block := newCipher(t, gostKey)
	if _, err := NewMAC(nil, 8); err == nil {
		t.Error("NewMAC(nil) succeeded")
	}
	for _, size := range []int{0, 17, -1} {
		if _, err := NewMAC(block, size); err == nil {
			t.Errorf("NewMAC(size=%d) succeeded", size)
		}
	}
	if _, err := NewMAC(fakeBlock{7}, 4); err == nil {
		t.Error("NewMAC(block size 7) succeeded")
	}
	if _, err := MACSum(nil, nil, 8); err == nil {
		t.Error("MACSum(nil) succeeded")
	}
	if got := (MACSizeError(3)).Error(); !strings.Contains(got, "3") {
		t.Errorf("MACSizeError.Error() = %q", got)
	}

	h, err := NewCMAC(block, 8)
	if err != nil {
		t.Fatal(err)
	}
	if h.Size() != 8 || h.BlockSize() != BlockSize {
		t.Errorf("Size = %d, BlockSize = %d", h.Size(), h.BlockSize())
	}
}

func TestCMACReference(t *testing.T) {
	r := rand.New(rand.NewSource(13))
	for _, n := range []int{8, 16} {
		var block cipher.Block
		var err error
		if n == 8 {
			block, err = des.NewCipher(randBytes(r, 8))
		} else {
			block, err = aes.NewCipher(randBytes(r, 16))
		}
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			msg := randBytes(r, r.Intn(5*n+1))
			got, err := MACSum(block, msg, n)
			if err != nil {
				t.Fatal(err)
			}
			want := refCMAC(block, msg)
			if !bytes.Equal(got, want) {
				t.Fatalf("MAC n=%d msg=%x: %x, want %x", n, msg, got, want)
			}
		}
	}
}

func refCMAC(block cipher.Block, data []byte) []byte {
	n := block.BlockSize()
	rb := byte(0x87)
	if n == 8 {
		rb = 0x1B
	}
	shift := func(in []byte) []byte {
		out := make([]byte, n)
		var carry byte
		for i := n - 1; i >= 0; i-- {
			next := in[i] >> 7
			out[i] = in[i]<<1 | carry
			carry = next
		}
		if in[0]&0x80 != 0 {
			out[n-1] ^= rb
		}
		return out
	}

	l := make([]byte, n)
	block.Encrypt(l, make([]byte, n))
	k1 := shift(l)
	k2 := shift(k1)

	rem := len(data) % n
	tail := len(data) - rem
	if rem == 0 && len(data) > 0 {
		tail -= n
	}
	x := make([]byte, n)
	for i := 0; i < tail; i += n {
		for j := 0; j < n; j++ {
			x[j] ^= data[i+j]
		}
		block.Encrypt(x, x)
	}

	last := make([]byte, n)
	part := data[tail:]
	copy(last, part)
	if len(part) == n {
		for j := 0; j < n; j++ {
			last[j] ^= k1[j]
		}
	} else {
		last[len(part)] = 0x80
		for j := 0; j < n; j++ {
			last[j] ^= k2[j]
		}
	}
	for j := 0; j < n; j++ {
		x[j] ^= last[j]
	}
	block.Encrypt(x, x)
	return x
}

func BenchmarkMAC1K(b *testing.B) {
	block := newCipher(b, gostKey)
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		h, _ := NewMAC(block, 16)
		_, _ = h.Write(buf)
		_ = h.Sum(nil)
	}
}
