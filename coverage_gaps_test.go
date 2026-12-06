package kuznec

import (
	"bytes"
	"math/rand"
	"strings"
	"sync/atomic"
	"testing"
)

// Тесты, добавленные после отчёта о покрытии, чтобы закрыть пробелы в
// пакетном и параллельном коде.

// CBC IV из многих блоков не помещается в общий буфер окна, поэтому
// cbcDecryptBlocks выделяет память сам.
func TestCBCDecryptLongIV(t *testing.T) {
	forceParallel(t)
	rng := rand.New(rand.NewSource(8))
	for name, b := range batchTestCiphers(t) {
		if strings.HasSuffix(name, "-ct") {
			continue // медленно, а логика буфера та же
		}
		n := b.BlockSize()
		k := 2*len(scratch{})/n + 3 // больше, чем вмещает общий буфер
		iv := parRand(rng, k*n)
		for _, nb := range []int{0, 1, 5, 33, 70} {
			src := parRand(rng, nb*n)
			want := refParCBCDecrypt(b, iv, src)
			for _, w := range []int{1, 3} {
				m, err := NewCBCDecrypterParallel(b, iv, w)
				if err != nil {
					t.Fatal(err)
				}
				got := append([]byte(nil), src...)
				m.CryptBlocks(got, got)
				if !bytes.Equal(got, want) {
					t.Fatalf("%s k=%d blocks=%d workers=%d: output differs", name, k, nb, w)
				}
			}
		}
	}
}

// Несколько частей могут паниковать одновременно: первое значение
// поднимается заново, ничего не падает, и все части всё равно дожидаются.
func TestRunParallelManyPanics(t *testing.T) {
	var ran atomic.Int32
	defer func() {
		if r := recover(); r == nil {
			t.Error("no panic")
		}
		if got := ran.Load(); got != 6 {
			t.Errorf("%d of 6 parts ran to the panic", got)
		}
	}()
	runParallel(6, func(p int) {
		ran.Add(1)
		panic(p)
	})
}

func TestFrequencyErrorMessage(t *testing.T) {
	// 100 не кратно ни размеру блока, ни размеру ключа.
	_, err := NewCBCACPKMMasterEncrypter(make([]byte, 32), make([]byte, 16),
		MasterConfig{SectionSize: 64, KeyFrequency: 100})
	fe, ok := err.(FrequencyError)
	if !ok {
		t.Fatalf("error %v (%T), want FrequencyError", err, err)
	}
	if msg := fe.Error(); !strings.Contains(msg, "100") || !strings.Contains(msg, "frequency") {
		t.Errorf("message %q does not name the value", msg)
	}
}
