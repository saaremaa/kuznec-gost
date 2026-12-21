package kuznec

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Сверка Magma с gost-engine, эталонной реализацией алгоритмов ГОСТ для OpenSSL.
// Для неё нужна утилита командной строки openssl с установленными gost engine и
// provider, поэтому тест пропускается, если не задана переменная окружения
// KUZNEC_GOST_ENGINE:
//
//	KUZNEC_GOST_ENGINE=1 go test -run GostEngine -v
//
// В Debian и Ubuntu: apt install openssl libengine-gost-openssl (и gcc с
// libssl-dev для подтеста MGM, который собирает testdata/mgm_engine_helper.c).
// KUZNEC_OSSL_MODULES переопределяет каталог с gostprov.so.
//
// gost-engine поддерживает Magma в ECB, CBC, CTR, CTR-ACPKM, OMAC (magma-mac) и
// MGM. В нём нет Magma OFB или CFB; они покрыты официальными векторами,
// сверкой с refCFB/refOFB и векторами gostcrypto (magma_feedback_test.go и
// magma_feedback_vectors_test.go). Тесты используют случайные ключи и
// сообщения с фиксированным начальным значением (seed), включая длины, не
// кратные размеру блока.

type gostEngine struct {
	t       *testing.T
	modules string
}

// gostUnavailable сообщает, что сверку с gost-engine выполнить нельзя. При
// KUZNEC_GOST_ENGINE=1 тест пропускается, при KUZNEC_GOST_ENGINE=require
// (так запускает tools/ci.sh full) это ошибка: иначе CI остаётся зелёным, ничего
// не сверив.
func gostUnavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("KUZNEC_GOST_ENGINE") == "require" {
		t.Fatalf("сверка с gost-engine потребована (KUZNEC_GOST_ENGINE=require), но недоступна: "+format, args...)
	}
	t.Skipf(format, args...)
}

func newGostEngine(t *testing.T) *gostEngine {
	t.Helper()
	if os.Getenv("KUZNEC_GOST_ENGINE") == "" {
		t.Skip("set KUZNEC_GOST_ENGINE=1 to compare with gost-engine (needs openssl with the gost engine)")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		gostUnavailable(t, "openssl not found")
	}
	modules := os.Getenv("KUZNEC_OSSL_MODULES")
	if modules == "" {
		for _, d := range []string{
			"/usr/lib/x86_64-linux-gnu/ossl-modules",
			"/usr/lib/aarch64-linux-gnu/ossl-modules",
			"/usr/lib64/ossl-modules",
			"/usr/lib/ossl-modules",
		} {
			if _, err := os.Stat(filepath.Join(d, "gostprov.so")); err == nil {
				modules = d
				break
			}
		}
	}
	if modules == "" {
		gostUnavailable(t, "gostprov.so not found: install gost-engine 3.x with the provider "+
			"(Debian, Ubuntu: libengine-gost-openssl; check with: find / -name gostprov.so) "+
			"or set KUZNEC_OSSL_MODULES")
	}
	g := &gostEngine{t: t, modules: modules}
	// Убедиться, что engine действительно работает: стандартный вектор ECB.
	got := g.enc("magma-ecb", g3413Key, nil, g3413Plain, false, "-nopad")
	if !bytes.Equal(got, g3413ECB) {
		gostUnavailable(t, "the gost engine does not reproduce the standard Magma ECB vector: %x", got)
	}
	return g
}

func (g *gostEngine) providerArgs() []string {
	return []string{"-provider-path", g.modules, "-provider", "gostprov", "-provider", "default"}
}

func (g *gostEngine) run(stdin []byte, args ...string) []byte {
	g.t.Helper()
	cmd := exec.Command("openssl", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Env = append(os.Environ(), "OPENSSL_MODULES="+g.modules)
	if err := cmd.Run(); err != nil {
		g.t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.Bytes()
}

// enc запускает "openssl enc" для шифра engine (ECB) или provider.
func (g *gostEngine) enc(name string, key, iv, data []byte, decrypt bool, extra ...string) []byte {
	g.t.Helper()
	args := []string{"enc"}
	if name == "magma-ecb" {
		args = append(args, "-engine", "gost")
	} else {
		args = append(args, g.providerArgs()...)
	}
	args = append(args, "-"+name, "-K", hex.EncodeToString(key))
	if iv != nil {
		args = append(args, "-iv", hex.EncodeToString(iv))
	}
	args = append(args, extra...)
	if decrypt {
		args = append(args, "-d")
	}
	return g.run(data, args...)
}

func gostRand(seed int64) *rand.Rand { return rand.New(rand.NewSource(seed)) }

func (g *gostEngine) key(rng *rand.Rand) []byte {
	k := make([]byte, MagmaKeySize)
	rng.Read(k)
	return k
}

func TestMagmaGostEngineECBCBC(t *testing.T) {
	g := newGostEngine(t)
	rng := gostRand(1)
	for i := 0; i < 100; i++ {
		key := g.key(rng)
		iv := make([]byte, 8)
		rng.Read(iv)
		data := make([]byte, 8*(1+rng.Intn(40)))
		rng.Read(data)

		blk, _ := NewMagma(key)
		ct, _ := NewMagmaConstantTime(key)
		for _, b := range []cipher.Block{blk, ct} {
			if b == ct && i%10 != 0 { // безтабличный шифр медленный
				continue
			}
			// ECB
			want := g.enc("magma-ecb", key, nil, data, false, "-nopad")
			got := make([]byte, len(data))
			e, _ := NewECBEncrypter(b)
			e.CryptBlocks(got, data)
			if !bytes.Equal(got, want) {
				t.Fatalf("ECB encrypt (case %d): got %x, engine %x", i, got, want)
			}
			back := g.enc("magma-ecb", key, nil, want, true, "-nopad")
			if !bytes.Equal(back, data) {
				t.Fatalf("engine ECB does not decrypt its own output (case %d)", i)
			}

			// CBC
			want = g.enc("magma-cbc", key, iv, data, false, "-nopad")
			c, _ := NewCBCEncrypter(b, iv)
			c.CryptBlocks(got, data)
			if !bytes.Equal(got, want) {
				t.Fatalf("CBC encrypt (case %d): got %x, engine %x", i, got, want)
			}
			d, _ := NewCBCDecrypterParallel(b, iv, 0)
			d.CryptBlocks(got, want)
			if !bytes.Equal(got, data) {
				t.Fatalf("CBC decrypt (case %d): got %x, want %x", i, got, data)
			}
		}
	}
}

func TestMagmaGostEngineCTR(t *testing.T) {
	g := newGostEngine(t)
	forceParallel(t)
	rng := gostRand(2)
	for i := 0; i < 100; i++ {
		key := g.key(rng)
		icn := make([]byte, 4) // gost-engine использует 32-битный nonce и 32-битный счётчик
		rng.Read(icn)
		data := make([]byte, 1+rng.Intn(1500))
		rng.Read(data)

		want := g.enc("magma-ctr", key, icn, data, false)
		if len(want) != len(data) {
			t.Fatalf("engine returned %d bytes for %d", len(want), len(data))
		}
		blk, _ := NewMagma(key)
		for _, w := range []int{1, 3, -1} {
			s, err := NewCTRParallel(blk, icn, w)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(data))
			s.XORKeyStream(got, data)
			if !bytes.Equal(got, want) {
				t.Fatalf("CTR workers=%d len=%d (case %d): differs from the engine", w, len(data), i)
			}
		}
	}
}

// TestMagmaGostEngineCTRACPKM выясняет, какой размер секции использует engine
// для Magma, и проверяет режим относительно него. Размер секции - параметр
// режима, а не часть интерфейса engine, поэтому он определяется на первом
// сообщении, а затем требуется, чтобы он подходил для всех остальных.
func TestMagmaGostEngineCTRACPKM(t *testing.T) {
	g := newGostEngine(t)
	rng := gostRand(3)
	candidates := []int{8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192}
	section := 0
	for i := 0; i < 20; i++ {
		key := g.key(rng)
		icn := make([]byte, 4)
		rng.Read(icn)
		data := make([]byte, 20000+rng.Intn(20000))
		rng.Read(data)
		want := g.enc("magma-ctr-acpkm", key, icn, data, false)

		try := func(n int) bool {
			s, err := NewCTRACPKMWith(NewMagma, key, icn, n)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(data))
			s.XORKeyStream(got, data)
			return bytes.Equal(got, want)
		}
		if section == 0 {
			for _, n := range candidates {
				if try(n) {
					section = n
					break
				}
			}
			if section == 0 {
				t.Fatalf("no candidate section size reproduces the engine's CTR-ACPKM for Magma")
			}
			t.Logf("gost-engine uses a %d-byte section for Magma CTR-ACPKM", section)
			continue
		}
		if !try(section) {
			t.Fatalf("case %d: CTR-ACPKM (N=%d) differs from the engine", i, section)
		}
	}
}

func TestMagmaGostEngineMAC(t *testing.T) {
	g := newGostEngine(t)
	rng := gostRand(4)
	for i := 0; i < 150; i++ {
		key := g.key(rng)
		data := make([]byte, i) // 0..149 байт: пустой, частичный и полный последний блоки
		rng.Read(data)

		args := append([]string{"mac"}, g.providerArgs()...)
		args = append(args, "-macopt", "hexkey:"+hex.EncodeToString(key), "magma-mac")
		out := strings.TrimSpace(string(g.run(data, args...)))
		want, err := hex.DecodeString(out)
		if err != nil {
			t.Fatalf("engine MAC output %q: %v", out, err)
		}
		if len(want) != MagmaBlockSize {
			t.Fatalf("engine MAC is %d bytes", len(want))
		}

		blk, _ := NewMagma(key)
		for _, size := range []int{8, 4} {
			h, err := NewMAC(blk, size)
			if err != nil {
				t.Fatal(err)
			}
			h.Write(data)
			if got := h.Sum(nil); !bytes.Equal(got, want[:size]) {
				t.Fatalf("MAC s=%d len=%d: got %x, engine %x", size*8, len(data), got, want[:size])
			}
		}
	}
}

func TestMagmaGostEngineMGM(t *testing.T) {
	g := newGostEngine(t)
	if _, err := exec.LookPath("gcc"); err != nil {
		gostUnavailable(t, "gcc not found; needed to build testdata/mgm_engine_helper.c")
	}
	helper := filepath.Join(t.TempDir(), "mgm_engine_helper")
	build := exec.Command("gcc", "-O2", "-o", helper, filepath.Join("testdata", "mgm_engine_helper.c"), "-lcrypto")
	if out, err := build.CombinedOutput(); err != nil {
		gostUnavailable(t, "cannot build the MGM helper (libssl-dev missing?): %v\n%s", err, out)
	}
	run := func(args ...string) []byte {
		cmd := exec.Command(helper, args...)
		cmd.Env = append(os.Environ(), "OPENSSL_MODULES="+g.modules)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("mgm helper %v: %v", args, err)
		}
		b, err := hex.DecodeString(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatalf("helper output %q: %v", out, err)
		}
		return b
	}
	arg := func(b []byte) string {
		if len(b) == 0 {
			return "-"
		}
		return hex.EncodeToString(b)
	}

	rng := gostRand(5)
	forceParallel(t)
	for i := 0; i < 150; i++ {
		key := g.key(rng)
		nonce := make([]byte, 8)
		rng.Read(nonce)
		nonce[0] &= 0x7f // у nonce MGM старший бит равен нулю
		aad := make([]byte, rng.Intn(80))
		pt := make([]byte, rng.Intn(200))
		if len(aad)+len(pt) == 0 {
			pt = make([]byte, 1)
		}
		rng.Read(aad)
		rng.Read(pt)

		want := run("magma-mgm", hex.EncodeToString(key), hex.EncodeToString(nonce), arg(aad), arg(pt))
		blk, _ := NewMagma(key)
		for _, w := range []int{1, 3, -1} {
			a, err := NewMGMParallel(blk, MagmaBlockSize, w)
			if err != nil {
				t.Fatal(err)
			}
			got := a.Seal(nil, nonce, pt, aad)
			if !bytes.Equal(got, want) {
				t.Fatalf("MGM workers=%d aad=%d pt=%d (case %d):\n got %x\nwant %x", w, len(aad), len(pt), i, got, want)
			}
			back, err := a.Open(nil, nonce, want, aad)
			if err != nil || !bytes.Equal(back, pt) {
				t.Fatalf("MGM Open of the engine's output failed (case %d): %v", i, err)
			}
		}
	}
}
