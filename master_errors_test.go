package kuznec

import (
	"crypto/cipher"
	"errors"
	"strings"
	"testing"
)

// masterConstructor - конструктор ACPKM-Master с заведомо корректной базовой
// конфигурацией. Тесты ниже меняют ровно один параметр.
type masterConstructor struct {
	name string
	cfg  MasterConfig
	new  func(key []byte, cfg MasterConfig) error
}

func masterConstructors() []masterConstructor {
	return []masterConstructor{
		{
			name: "CTR-ACPKM-Master",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCTRACPKMMaster(key, make([]byte, 8), cfg)
				return err
			},
		},
		{
			name: "GCM-ACPKM-Master",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewGCMACPKMMaster(key, 12, 16, cfg)
				return err
			},
		},
		{
			name: "CBC-ACPKM-Master encrypter",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCBCACPKMMasterEncrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name: "CBC-ACPKM-Master decrypter",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCBCACPKMMasterDecrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name: "CFB-ACPKM-Master encrypter",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCFBACPKMMasterEncrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name: "CFB-ACPKM-Master decrypter",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCFBACPKMMasterDecrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name: "OMAC-ACPKM-Master",
			cfg:  MasterConfig{SectionSize: 32, KeyFrequency: 48},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewOMACACPKMMaster(key, 16, cfg)
				return err
			},
		},
	}
}

func TestMasterConstructorParameterErrors(t *testing.T) {
	key := make([]byte, 32)
	for _, ctor := range masterConstructors() {
		ctor := ctor
		t.Run(ctor.name, func(t *testing.T) {
			t.Run("key length", func(t *testing.T) {
				for _, kl := range []int{0, 15, 65} {
					if err := ctor.new(make([]byte, kl), ctor.cfg); err == nil {
						t.Errorf("key length %d accepted", kl)
					}
				}
			})

			t.Run("section size", func(t *testing.T) {
				var secErr SectionSizeError
				for _, ss := range []int{0, -16, 17} {
					cfg := ctor.cfg
					cfg.SectionSize = ss
					if err := ctor.new(key, cfg); !errors.As(err, &secErr) {
						t.Errorf("section size %d: err = %v", ss, err)
					}
				}
			})

			t.Run("key frequency", func(t *testing.T) {
				var freqErr FrequencyError
				for _, f := range []int{0, -32, 16} {
					cfg := ctor.cfg
					cfg.KeyFrequency = f
					if err := ctor.new(key, cfg); !errors.As(err, &freqErr) {
						t.Errorf("frequency %d: err = %v", f, err)
					}
				}
			})

			t.Run("unsupported block size", func(t *testing.T) {
				for _, n := range []int{4, 65} {
					n := n
					cfg := ctor.cfg
					cfg.NewBlock = func([]byte) (cipher.Block, error) { return fakeBlock{n}, nil }
					if err := ctor.new(key, cfg); err == nil {
						t.Errorf("block size %d accepted", n)
					}
				}
			})
		})
	}
}

func TestMasterConstructorNewBlockErrors(t *testing.T) {
	key := make([]byte, 32)
	boom := errors.New("boom")
	for _, ctor := range masterConstructors() {
		ctor := ctor
		t.Run(ctor.name+"/first call", func(t *testing.T) {
			cfg := ctor.cfg
			cfg.NewBlock = func([]byte) (cipher.Block, error) { return nil, boom }
			if err := ctor.new(key, cfg); !errors.Is(err, boom) {
				t.Errorf("err = %v, want %v", err, boom)
			}
		})
		t.Run(ctor.name+"/nil block", func(t *testing.T) {
			cfg := ctor.cfg
			cfg.NewBlock = func([]byte) (cipher.Block, error) { return nil, nil }
			if err := ctor.new(key, cfg); err == nil {
				t.Error("nil block accepted")
			}
		})
	}
}

func TestGCMACPKMMasterParameterErrors(t *testing.T) {
	key := make([]byte, 32)
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 32}

	var icnErr ICNError
	for _, ns := range []int{7, 13} {
		if _, err := NewGCMACPKMMaster(key, ns, 16, cfg); !errors.As(err, &icnErr) {
			t.Errorf("nonce size %d: err = %v", ns, err)
		}
	}

	var tagErr TagSizeError
	for _, ts := range []int{3, 17} {
		if _, err := NewGCMACPKMMaster(key, 12, ts, cfg); !errors.As(err, &tagErr) {
			t.Errorf("tag size %d: err = %v", ts, err)
		}
	}

	cfg.NewBlock = NewMagma
	if _, err := NewGCMACPKMMaster(key, 12, 16, cfg); err == nil ||
		!strings.Contains(err.Error(), "128-bit") {
		t.Errorf("64-bit block: err = %v", err)
	}
}

func TestCBCAndCFBMasterIVErrors(t *testing.T) {
	key := make([]byte, 32)
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 32}
	for _, iv := range [][]byte{nil, make([]byte, 15), make([]byte, 32)} {
		var ivErr IVSizeError
		if _, err := NewCBCACPKMMasterEncrypter(key, iv, cfg); !errors.As(err, &ivErr) {
			t.Errorf("CBC encrypter, IV %d bytes: err = %v", len(iv), err)
		}
		if _, err := NewCBCACPKMMasterDecrypter(key, iv, cfg); !errors.As(err, &ivErr) {
			t.Errorf("CBC decrypter, IV %d bytes: err = %v", len(iv), err)
		}
		if _, err := NewCFBACPKMMasterEncrypter(key, iv, cfg); !errors.As(err, &ivErr) {
			t.Errorf("CFB encrypter, IV %d bytes: err = %v", len(iv), err)
		}
		if _, err := NewCFBACPKMMasterDecrypter(key, iv, cfg); !errors.As(err, &ivErr) {
			t.Errorf("CFB decrypter, IV %d bytes: err = %v", len(iv), err)
		}
	}
}

func TestOMACACPKMMasterParameterErrors(t *testing.T) {
	key := make([]byte, 32)
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 48}

	var macErr MACSizeError
	for _, ts := range []int{0, 17} {
		if _, err := NewOMACACPKMMaster(key, ts, cfg); !errors.As(err, &macErr) {
			t.Errorf("tag size %d: err = %v", ts, err)
		}
	}

	// «Магма» даёт блок 8 байт: допустимы теги 1..8.
	magmaCfg := MasterConfig{SectionSize: 16, KeyFrequency: 40, NewBlock: NewMagma}
	for _, ts := range []int{0, 9} {
		if _, err := NewOMACACPKMMaster(key, ts, magmaCfg); !errors.As(err, &macErr) {
			t.Errorf("Magma tag size %d: err = %v", ts, err)
		}
	}

	for _, n := range []int{4, 32, 65} {
		n := n
		cfg := cfg
		cfg.NewBlock = func([]byte) (cipher.Block, error) { return fakeBlock{n}, nil }
		if _, err := NewOMACACPKMMaster(key, 16, cfg); err == nil ||
			!strings.Contains(err.Error(), "block size") {
			t.Errorf("block size %d: err = %v", n, err)
		}
	}
}

// newBlockFailingAfter возвращает конструктор, который успешно создаёт шифры
// для первых after вызовов, а затем отказывает с boom.
func newBlockFailingAfter(after int, boom error) (func([]byte) (cipher.Block, error), *int) {
	calls := 0
	return func(key []byte) (cipher.Block, error) {
		calls++
		if calls > after {
			return nil, boom
		}
		return NewCipher(key)
	}, &calls
}

func TestMasterConstructorSectionKeyFailure(t *testing.T) {
	key := make([]byte, 32)
	boom := errors.New("boom")
	cases := []struct {
		name  string
		after int
		cfg   MasterConfig
		new   func([]byte, MasterConfig) error
	}{
		{
			name:  "GCM-ACPKM-Master",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewGCMACPKMMaster(key, 12, 16, cfg)
				return err
			},
		},
		{
			name:  "CBC-ACPKM-Master encrypter",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCBCACPKMMasterEncrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name:  "CBC-ACPKM-Master decrypter",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCBCACPKMMasterDecrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name:  "CFB-ACPKM-Master encrypter",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCFBACPKMMasterEncrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name:  "CFB-ACPKM-Master decrypter",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 32},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewCFBACPKMMasterDecrypter(key, make([]byte, 16), cfg)
				return err
			},
		},
		{
			name:  "OMAC-ACPKM-Master at start",
			after: 1,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 48},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewOMACACPKMMaster(key, 16, cfg)
				return err
			},
		},
		{
			name:  "OMAC-ACPKM-Master at first section",
			after: 2,
			cfg:   MasterConfig{SectionSize: 32, KeyFrequency: 48},
			new: func(key []byte, cfg MasterConfig) error {
				_, err := NewOMACACPKMMaster(key, 16, cfg)
				return err
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f, calls := newBlockFailingAfter(tc.after, boom)
			cfg := tc.cfg
			cfg.NewBlock = f
			if err := tc.new(key, cfg); !errors.Is(err, boom) {
				t.Errorf("err = %v, want %v", err, boom)
			}
			if want := tc.after + 1; *calls != want {
				t.Errorf("NewBlock called %d times, want %d", *calls, want)
			}
		})
	}
}

func TestOMACACPKMMasterResetPanic(t *testing.T) {
	key := make([]byte, 32)
	boom := errors.New("boom")
	f, calls := newBlockFailingAfter(3, boom)
	cfg := MasterConfig{SectionSize: 32, KeyFrequency: 48, NewBlock: f}
	h, err := NewOMACACPKMMaster(key, 16, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 3 {
		t.Fatalf("constructor called NewBlock %d times, want 3", *calls)
	}
	mustPanicValue(t, "Reset after NewBlock failure", boom, func() { h.Reset() })
}

func TestACPKMMasterErrors(t *testing.T) {
	key := make([]byte, 32)
	good := MasterConfig{KeyFrequency: 32}

	for _, kl := range []int{0, 15, 65} {
		if _, err := ACPKMMaster(make([]byte, kl), 32, 1, good); err == nil {
			t.Errorf("key length %d accepted", kl)
		}
	}

	maxInt := int(^uint(0) >> 1)
	if _, err := ACPKMMaster(key, maxInt/2+1, 2, good); err == nil ||
		!strings.Contains(err.Error(), "too large") {
		t.Errorf("overflowing key material: err = %v", err)
	}

	boom := errors.New("boom")
	cfg := MasterConfig{KeyFrequency: 32,
		NewBlock: func([]byte) (cipher.Block, error) { return nil, boom }}
	if _, err := ACPKMMaster(key, 32, 1, cfg); !errors.Is(err, boom) {
		t.Errorf("first NewBlock error: err = %v", err)
	}

	f, calls := newBlockFailingAfter(1, boom)
	cfg = MasterConfig{KeyFrequency: 32, NewBlock: f}
	if _, err := ACPKMMaster(key, 32, 2, cfg); !errors.Is(err, boom) {
		t.Errorf("section NewBlock error: err = %v", err)
	}
	if *calls != 2 {
		t.Errorf("NewBlock called %d times, want 2", *calls)
	}

	if _, err := ACPKMMaster(key, 0, 1, good); err == nil {
		t.Error("d = 0 accepted")
	}
	if _, err := ACPKMMaster(key, 32, -1, good); err == nil {
		t.Error("negative l accepted")
	}
}

func TestMasterInternalErrorBranches(t *testing.T) {
	key := make([]byte, 32)
	boom := errors.New("boom")

	t.Run("newMasterKDF unsupported block size", func(t *testing.T) {
		for _, n := range []int{4, 65} {
			if _, err := newMasterKDF(fakeBlock{n}, NewCipher, key, 32, 32); err == nil ||
				!strings.Contains(err.Error(), "unsupported block size") {
				t.Errorf("block size %d: err = %v", n, err)
			}
		}
	})

	t.Run("newMasterKDF invalid frequency", func(t *testing.T) {
		var freqErr FrequencyError
		if _, err := newMasterKDF(fakeBlock{16}, NewCipher, key, 16, 32); !errors.As(err, &freqErr) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("acpkmChain first block", func(t *testing.T) {
		chain := newACPKMChain(func([]byte) (cipher.Block, error) { return nil, boom }, key, nil, false)
		if _, err := chain.next(); !errors.Is(err, boom) {
			t.Errorf("first block error: err = %v", err)
		}

		calls := 0
		chain = newACPKMChain(func(k []byte) (cipher.Block, error) {
			calls++
			return NewCipher(k)
		}, key, nil, false)
		b, err := chain.next()
		if err != nil || b == nil || calls != 1 {
			t.Errorf("first block: block = %v, calls = %d, err = %v", b, calls, err)
		}
		chain.close()
	})

	t.Run("newCTRACPKMStream source error", func(t *testing.T) {
		if _, err := newCTRACPKMStream(errSectionSource{boom}, 16, make([]byte, 8), 32); !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("masterSetup newMasterKDF error", func(t *testing.T) {
		cfg := MasterConfig{SectionSize: 32, KeyFrequency: 32,
			NewBlock: func([]byte) (cipher.Block, error) {
				return &changingBlock{sizes: []int{16, 4}}, nil
			}}
		if _, err := NewCTRACPKMMaster(key, make([]byte, 8), cfg); err == nil ||
			!strings.Contains(err.Error(), "unsupported block size") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("OMAC start newMasterKDF error", func(t *testing.T) {
		calls := 0
		cfg := MasterConfig{SectionSize: 32, KeyFrequency: 48,
			NewBlock: func([]byte) (cipher.Block, error) {
				calls++
				if calls == 1 {
					return fakeBlock{16}, nil
				}
				return fakeBlock{4}, nil
			}}
		if _, err := NewOMACACPKMMaster(key, 16, cfg); err == nil ||
			!strings.Contains(err.Error(), "unsupported block size") {
			t.Errorf("err = %v", err)
		}
	})
}

// errSectionSource - источник секций, который всегда отказывает.
type errSectionSource struct{ err error }

func (s errSectionSource) next() (cipher.Block, error) { return nil, s.err }
func (s errSectionSource) close()                      {}
func (s errSectionSource) hold()                       {}
func (s errSectionSource) release()                    {}

// changingBlock возвращает разные размеры блока при последовательных вызовах
// BlockSize. Нужен для проверки защиты от непостоянного конструктора.
type changingBlock struct {
	sizes []int
	i     int
}

func (b *changingBlock) BlockSize() int {
	n := b.sizes[b.i]
	if b.i < len(b.sizes)-1 {
		b.i++
	}
	return n
}

func (b *changingBlock) Encrypt(dst, src []byte) {}
func (b *changingBlock) Decrypt(dst, src []byte) {}

func mustPanicValue(t *testing.T, name string, want any, f func()) {
	t.Helper()
	defer func() {
		if got := recover(); got != want {
			t.Errorf("%s: panic = %v, want %v", name, got, want)
		}
	}()
	f()
}
