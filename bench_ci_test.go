package kuznec_test

// Набор для проверки регрессий в CI (tools/benchcheck.sh): короткий, без
// горутин и только через публичный API, чтобы тот же файл собирался и на
// базовой ревизии.

import (
	"crypto/cipher"
	"testing"

	kuznec "github.com/saaremaa/kuznec-gost"
)

func ciMust[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func BenchmarkCI(b *testing.B) {
	key := make([]byte, kuznec.KeySize)
	iv, icn, nonce := key[:16], key[:8], key[:12]
	table := ciMust(kuznec.NewCipher(key))
	sliced := ciMust(kuznec.NewCipherConstantTime(key))
	magma := ciMust(kuznec.NewMagma(key))
	magmaCT := ciMust(kuznec.NewMagmaConstantTime(key))
	master := kuznec.MasterConfig{SectionSize: 4096, KeyFrequency: 4096}

	run := func(name string, size int, f func(p []byte)) {
		b.Run(name, func(b *testing.B) {
			p := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f(p)
			}
		})
	}
	stream := func(s cipher.Stream) func([]byte) {
		return func(p []byte) { s.XORKeyStream(p, p) }
	}
	block := func(c cipher.Block) func([]byte) {
		return func(p []byte) { c.Encrypt(p, p) }
	}

	run("block/kuznechik", 16, block(table))
	run("block/kuznechik-ct", 16, block(sliced))
	run("block/magma", 8, block(magma))
	run("block/magma-ct", 8, block(magmaCT))
	run("keysetup/kuznechik", 32, func(p []byte) { ciMust(kuznec.NewCipher(p)) })
	run("keysetup/kuznechik-ct", 32, func(p []byte) { ciMust(kuznec.NewCipherConstantTime(p)) })

	ecb := ciMust(kuznec.NewECBEncrypter(table))
	run("ecb/4K", 4<<10, func(p []byte) { ecb.CryptBlocks(p, p) })
	ecbCT := ciMust(kuznec.NewECBEncrypter(sliced))
	run("ecb-ct/4K", 4<<10, func(p []byte) { ecbCT.CryptBlocks(p, p) })
	cbc := ciMust(kuznec.NewCBCDecrypter(table, iv))
	run("cbc-dec/4K", 4<<10, func(p []byte) { cbc.CryptBlocks(p, p) })
	run("ctr/4K", 4<<10, stream(ciMust(kuznec.NewCTR(table, icn))))
	run("cfb-dec/4K", 4<<10, stream(ciMust(kuznec.NewCFBDecrypter(table, iv))))

	// Режимы со сменой ключа: поток создаётся на каждое сообщение, чтобы
	// считались и аллокации на секцию.
	run("ctr-acpkm-32/1K", 1<<10, func(p []byte) {
		ciMust(kuznec.NewCTRACPKM(key, icn, 32)).XORKeyStream(p, p)
	})
	run("ctr-acpkm-4096/16K", 16<<10, func(p []byte) {
		ciMust(kuznec.NewCTRACPKM(key, icn, 4096)).XORKeyStream(p, p)
	})
	run("ctr-master/16K", 16<<10, func(p []byte) {
		ciMust(kuznec.NewCTRACPKMMaster(key, icn, master)).XORKeyStream(p, p)
	})

	mgm := ciMust(kuznec.NewMGM(table, 16))
	out := make([]byte, 0, 32<<10)
	run("mgm-seal/4K", 4<<10, func(p []byte) { mgm.Seal(out, iv, p, nil) })
	sealed := mgm.Seal(nil, iv, make([]byte, 4<<10), nil)
	run("mgm-open/4K", 4<<10, func([]byte) { ciMust(mgm.Open(out, iv, sealed, nil)) })
	gcm := ciMust(kuznec.NewGCMACPKM(key, 32))
	run("gcm-acpkm-32/1K", 1<<10, func(p []byte) { gcm.Seal(out, nonce, p, nil) })

	mac := ciMust(kuznec.NewCMAC(table, 16))
	run("mac/1K", 1<<10, func(p []byte) {
		mac.Reset()
		mac.Write(p)
		mac.Sum(out)
	})
}
