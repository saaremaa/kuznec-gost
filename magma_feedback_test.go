package kuznec

import (
	"bytes"
	"crypto/cipher"
	"fmt"
	"math/rand"
	"testing"
)

// magmaFeedbackImpl - способ запуска «Магмы» в тестах CFB и OFB.
type magmaFeedbackImpl struct {
	name string
	new  func([]byte) (cipher.Block, error)
}

func magmaFeedbackImpls() []magmaFeedbackImpl {
	return []magmaFeedbackImpl{
		{"table", NewMagma},
		{"constant-time", NewMagmaConstantTime},
		{"generic", func(key []byte) (cipher.Block, error) {
			b, err := NewMagma(key)
			if err != nil {
				return nil, err
			}
			return plainBlock{b}, nil
		}},
	}
}

// TestMagmaFeedbackModesReference сверяет CFB и OFB «Магмы» с независимой
// реализацией по тексту ГОСТ Р 34.13-2015 (refCFB и refOFB), а не только с
// официальными векторами. Проверяются случайные ключи, IV длиной 1...3 блока и
// сообщения, включая неполный последний блок.
func TestMagmaFeedbackModesReference(t *testing.T) {
	for _, impl := range magmaFeedbackImpls() {
		impl := impl
		t.Run(impl.name, func(t *testing.T) {
			r := rand.New(rand.NewSource(0x5EED))
			for iter := 0; iter < 40; iter++ {
				key := randBytes(r, MagmaKeySize)
				blk, err := impl.new(key)
				if err != nil {
					t.Fatal(err)
				}
				n := blk.BlockSize()
				iv := randBytes(r, n*(1+r.Intn(3)))
				msg := randBytes(r, r.Intn(6*n+3))

				enc, err := NewCFBEncrypter(blk, iv)
				if err != nil {
					t.Fatalf("iter %d: %v", iter, err)
				}
				ct := make([]byte, len(msg))
				enc.XORKeyStream(ct, msg)
				if want := refCFB(blk, iv, msg, false); !bytes.Equal(ct, want) {
					t.Fatalf("CFB iter %d (iv %d, msg %d): %x, want %x",
						iter, len(iv), len(msg), ct, want)
				}

				dec, err := NewCFBDecrypter(blk, iv)
				if err != nil {
					t.Fatalf("iter %d: %v", iter, err)
				}
				back := make([]byte, len(ct))
				dec.XORKeyStream(back, ct)
				if !bytes.Equal(back, msg) {
					t.Fatalf("CFB decrypt iter %d: %x, want %x", iter, back, msg)
				}

				ofb, err := NewOFB(blk, iv)
				if err != nil {
					t.Fatalf("iter %d: %v", iter, err)
				}
				got := make([]byte, len(msg))
				ofb.XORKeyStream(got, msg)
				if want := refOFB(blk, iv, msg); !bytes.Equal(got, want) {
					t.Fatalf("OFB iter %d (iv %d, msg %d): %x, want %x",
						iter, len(iv), len(msg), got, want)
				}
			}
		})
	}
}

// TestMagmaFeedbackVectors проверяет CFB и OFB «Магмы» по векторам, полученным
// сторонней реализацией gostcrypto (см. testdata/gen_magma_feedback_vectors.py).
func TestMagmaFeedbackVectors(t *testing.T) {
	for i, v := range magmaFeedbackVectors {
		v := v
		for _, impl := range magmaFeedbackImpls() {
			impl := impl
			t.Run(fmt.Sprintf("%s/%s/%d", v.mode, impl.name, i), func(t *testing.T) {
				blk, err := impl.new(v.key)
				if err != nil {
					t.Fatal(err)
				}

				got := make([]byte, len(v.in))
				var s cipher.Stream
				switch v.mode {
				case "cfb":
					s, err = NewCFBEncrypter(blk, v.iv)
				case "ofb":
					s, err = NewOFB(blk, v.iv)
				default:
					t.Fatalf("unknown mode %q", v.mode)
				}
				if err != nil {
					t.Fatal(err)
				}
				s.XORKeyStream(got, v.in)
				if !bytes.Equal(got, v.out) {
					t.Fatalf("encrypt: %x, want %x", got, v.out)
				}

				var d cipher.Stream
				switch v.mode {
				case "cfb":
					d, err = NewCFBDecrypter(blk, v.iv)
				case "ofb":
					d, err = NewOFB(blk, v.iv)
				default:
					t.Fatalf("unknown mode %q", v.mode)
				}
				if err != nil {
					t.Fatal(err)
				}
				back := make([]byte, len(v.out))
				d.XORKeyStream(back, v.out)
				if !bytes.Equal(back, v.in) {
					t.Fatalf("decrypt: %x, want %x", back, v.in)
				}
			})
		}
	}
}

// TestMagmaFeedbackSplitAndInPlace проверяет CFB и OFB «Магмы» при дроблении
// входа на куски и при работе на месте.
func TestMagmaFeedbackSplitAndInPlace(t *testing.T) {
	blk, err := NewMagma(g3413Key)
	if err != nil {
		t.Fatal(err)
	}
	n := blk.BlockSize()
	iv := g3413CFBIV // m = 2n, как в официальном векторе
	msg := randBytes(rand.New(rand.NewSource(7)), 5*n+7)

	for _, mode := range []string{"cfb", "ofb"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			newStream := func(decrypt bool) cipher.Stream {
				t.Helper()
				var s cipher.Stream
				var err error
				switch {
				case mode == "cfb" && decrypt:
					s, err = NewCFBDecrypter(blk, iv)
				case mode == "cfb":
					s, err = NewCFBEncrypter(blk, iv)
				default:
					s, err = NewOFB(blk, iv)
				}
				if err != nil {
					t.Fatal(err)
				}
				return s
			}

			whole := make([]byte, len(msg))
			newStream(false).XORKeyStream(whole, msg)

			split := make([]byte, len(msg))
			s := newStream(false)
			for off := 0; off < len(msg); {
				end := off + 3
				if end > len(msg) {
					end = len(msg)
				}
				s.XORKeyStream(split[off:end], msg[off:end])
				off = end
			}
			if !bytes.Equal(split, whole) {
				t.Fatalf("split: %x, want %x", split, whole)
			}

			inPlace := append([]byte(nil), msg...)
			newStream(false).XORKeyStream(inPlace, inPlace)
			if !bytes.Equal(inPlace, whole) {
				t.Fatalf("in-place: %x, want %x", inPlace, whole)
			}

			back := make([]byte, len(whole))
			newStream(true).XORKeyStream(back, whole)
			if !bytes.Equal(back, msg) {
				t.Fatalf("decrypt: %x, want %x", back, msg)
			}
		})
	}
}
