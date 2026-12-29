package kuznec

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
)

// RFC 7836, приложение B: пример 9 подаёт в KDF метку и seed, пример 1 приводит
// ровно те байты, которые при этом попадают в HMAC. «Стрибога» здесь нет,
// поэтому сверяется формирование входа.
func TestKDF256Framing(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	got, err := KDF256(sha256.New, key, unhex(t, "26bdb878"), unhex(t, "af21434145656378"))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(unhex(t, "0126bdb87800af214341456563780100"))
	if !bytes.Equal(got, mac.Sum(nil)) {
		t.Fatal("HMAC input differs from RFC 7836")
	}
	if _, err := KDF256(sha512.New, key, nil, nil); err == nil {
		t.Error("512-bit hash accepted")
	}
}

func refKDF(key []byte, label string, index uint64) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte{1})
	mac.Write([]byte(label))
	mac.Write([]byte{0})
	var seed [8]byte
	binary.BigEndian.PutUint64(seed[:], index)
	mac.Write(seed[:])
	mac.Write([]byte{1, 0})
	return mac.Sum(nil)
}

var treeLabels = [][]byte{[]byte("level1"), []byte("level2"), []byte("level3")}

// Пример раздела 5.2.3: K^i = KDF(KDF(KDF(K, "level1", ceil(i/(W2*W3))),
// "level2", ceil(i/W3)), "level3", i).
func TestKeyTreeMatchesDefinition(t *testing.T) {
	root := testData(32)
	w := []int{3, 4, 5}
	kdf := NewHMACTreeKDF(sha256.New, treeLabels...)
	calls := 0
	counting := func(level int, parent []byte, index uint64) ([]byte, error) {
		calls++
		return kdf(level, parent, index)
	}
	tree, err := NewKeyTree(root, w, counting)
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	if tree.Len() != 60 {
		t.Fatal(tree.Len())
	}
	ceil := func(a, b uint64) uint64 { return (a + b - 1) / b }
	want := func(i uint64) []byte {
		return refKDF(refKDF(refKDF(root, "level1", ceil(i, 20)), "level2", ceil(i, 5)), "level3", i)
	}
	seen := map[string]bool{}
	for i := uint64(1); i <= tree.Len(); i++ {
		k, err := tree.Key(i)
		if err != nil || !bytes.Equal(k, want(i)) {
			t.Fatal(i, err)
		}
		seen[string(k)] = true
		clear(k) // копия: кеш не должен пострадать
	}
	// По порядку каждый узел выводится ровно один раз.
	if calls != 3+12+60 || len(seen) != 60 {
		t.Fatal("calls", calls, "distinct", len(seen))
	}
	for _, i := range []uint64{60, 1, 21, 20, 6, 6, 45} {
		k, err := tree.Key(i)
		if err != nil || !bytes.Equal(k, want(i)) {
			t.Fatal("random access", i, err)
		}
		one, err := ExtKeyTree(root, w, kdf, i)
		if err != nil || !bytes.Equal(one, k) {
			t.Fatal("ExtKeyTree", i, err)
		}
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := uint64(g + 1); i <= 60; i += 7 {
				if k, err := tree.Key(i); err != nil || !bytes.Equal(k, want(i)) {
					t.Error("concurrent", i, err)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestKeyTreeErrors(t *testing.T) {
	root := testData(32)
	kdf := NewHMACTreeKDF(sha256.New, treeLabels...)
	for _, w := range [][]int{nil, {0}, {2, -1}, {1 << 32, 1 << 32, 2}, make([]int, 65)} {
		if _, err := NewKeyTree(root, w, kdf); err == nil {
			t.Error("accepted widths", len(w))
		}
	}
	if _, err := NewKeyTree(root[:8], []int{2}, kdf); err == nil {
		t.Error("short root accepted")
	}
	if _, err := NewKeyTree(root, []int{2}, nil); err == nil {
		t.Error("nil KDF accepted")
	}
	// Огромное дерево: номера узлов не переполняются.
	big, err := NewKeyTree(root, []int{1 << 31, 1 << 31, 3}, kdf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := big.Key(big.Len()); err != nil {
		t.Fatal(err)
	}
	for _, i := range []uint64{0, big.Len() + 1} {
		if _, err := big.Key(i); err != ErrKeyTreeIndex {
			t.Error(i, err)
		}
	}
	big.Close()
	if _, err := big.Key(1); err == nil {
		t.Error("key after Close")
	}
	// Ошибка KDF не оставляет в кеше ключей от другой ветви.
	boom, fail := errors.New("boom"), false
	tree, err := NewKeyTree(root, []int{2, 2}, func(l int, p []byte, i uint64) ([]byte, error) {
		if fail && l == 2 {
			return nil, boom
		}
		return kdf(l, p, i)
	})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := tree.Key(1)
	fail = true
	if _, err := tree.Key(3); err != boom {
		t.Fatal(err)
	}
	fail = false
	again, err := tree.Key(1)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatal("after failure", err)
	}
	// Уровней больше, чем меток, и ключ недопустимой длины.
	for _, bad := range []TreeKDF{
		NewHMACTreeKDF(sha256.New, treeLabels[0]),
		func(int, []byte, uint64) ([]byte, error) { return make([]byte, 3), nil },
	} {
		if _, err := ExtKeyTree(root, []int{2, 2}, bad, 1); err == nil {
			t.Error("bad KDF accepted")
		}
	}
}
