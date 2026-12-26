package main

import (
	"crypto/cipher"

	kuznec "github.com/saaremaa/kuznec-gost"
)

// Дополнительные проверки: параллельные пути (горутины), Open, ACPKM,
// режимы Master и GCM-ACPKM. Секретны ключ, сообщение и дополнительные
// данные; открыты nonce, IV и параметры режима.

var (
	extraKey [32]byte
	extraIV  [32]byte
	extraMsg [1100]byte // много секций ACPKM и полные пакеты битовых срезов
	extraAAD [37]byte
	bigMsg   [32 << 10]byte // 32 КиБ: с этого размера горутины включаются у всех режимов
	bigOut   [32 << 10]byte
)

// extraOps - операции, которые разбирает runExtra.
var extraOps = map[string]bool{
	"ecb-par": true, "cbc-dec-par": true, "ctr-par": true,
	"mgm-par": true, "mgm-open": true, "mgm-par-open": true,
	"acpkm": true, "ctr-acpkm": true,
	"gcm-acpkm-seal": true, "gcm-acpkm-open": true,
	"ctr-master": true, "cbc-master-enc": true, "cbc-master-dec": true,
	"cfb-master-enc": true, "cfb-master-dec": true, "omac-master": true,
	"gcm-master-seal": true,
}

func runExtra(op string, newBlock func([]byte) (cipherBlock, error)) {
	for i := range extraKey {
		extraKey[i] = byte(0x6b*i + 1)
	}
	for i := range extraIV {
		extraIV[i] = byte(i + 1)
	}
	for i := range extraMsg {
		extraMsg[i] = byte(0x1d*i + 9)
	}
	for i := range extraAAD {
		extraAAD[i] = byte(0x2f*i + 5)
	}
	for i := range bigMsg {
		bigMsg[i] = byte(0x35*i + 3)
	}

	ctor := func(k []byte) (cipher.Block, error) {
		b, err := newBlock(k)
		if err != nil {
			return nil, err
		}
		return b.(cipher.Block), nil
	}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}

	markSecret(extraKey[:])
	blk, err := ctor(extraKey[:])
	must(err)
	n := blk.BlockSize()
	markSecret(extraMsg[:])
	markSecret(extraAAD[:])
	markSecret(bigMsg[:])

	nonce := extraIV[:n]
	nonce[0] &= 0x7f // у nonce MGM старший бит равен нулю
	msg := extraMsg[:]
	whole := msg[:len(msg)/n*n]
	out := bigOut[:len(msg)]

	// Одно значение KeyFrequency годится для всех режимов Master: оно кратно
	// 8, 16, 32 (ключ), 40 и 48 (ключ и блок для OMAC).
	cfg := kuznec.MasterConfig{SectionSize: 64, KeyFrequency: 3840, NewBlock: ctor}

	switch op {
	// Параллельные пути: две горутины по 16 КиБ.
	case "ecb-par":
		m, err := kuznec.NewECBEncrypterParallel(blk, 4)
		must(err)
		m.CryptBlocks(bigOut[:], bigMsg[:])
		markPublic(bigOut[:])
	case "cbc-dec-par":
		m, err := kuznec.NewCBCDecrypterParallel(blk, extraIV[:n], 4)
		must(err)
		m.CryptBlocks(bigOut[:], bigMsg[:])
		markPublic(bigOut[:])
	case "ctr-par":
		s, err := kuznec.NewCTRParallel(blk, extraIV[:n/2], 4)
		must(err)
		s.XORKeyStream(bigOut[:], bigMsg[:])
		markPublic(bigOut[:])
	case "mgm-par":
		a, err := kuznec.NewMGMParallel(blk, n, 4)
		must(err)
		markPublic(a.Seal(nil, nonce, bigMsg[:], extraAAD[:]))
	case "mgm-par-open":
		a, err := kuznec.NewMGMParallel(blk, n, 4)
		must(err)
		sealed := a.Seal(nil, nonce, bigMsg[:], extraAAD[:])
		plain, err := a.Open(nil, nonce, sealed, extraAAD[:])
		must(err)
		markPublic(plain)
	case "mgm-open":
		a, err := kuznec.NewMGM(blk, n)
		must(err)
		sealed := a.Seal(nil, nonce, msg, extraAAD[:])
		plain, err := a.Open(nil, nonce, sealed, extraAAD[:])
		must(err)
		markPublic(plain)

	// ACPKM.
	case "acpkm":
		k, err := kuznec.ACPKM(blk, extraKey[:])
		must(err)
		_ = k
	case "ctr-acpkm":
		s, err := kuznec.NewCTRACPKMWith(ctor, extraKey[:], extraIV[:n/2], 64)
		must(err)
		s.XORKeyStream(out, msg)
		markPublic(out)
	case "gcm-acpkm-seal", "gcm-acpkm-open":
		a, err := kuznec.NewGCMACPKMWith(ctor, extraKey[:], 64, 12, 16)
		must(err)
		sealed := a.Seal(nil, extraIV[:12], msg, extraAAD[:])
		if op == "gcm-acpkm-seal" {
			markPublic(sealed)
			break
		}
		plain, err := a.Open(nil, extraIV[:12], sealed, extraAAD[:])
		must(err)
		markPublic(plain)

	// ACPKM-Master.
	case "ctr-master":
		s, err := kuznec.NewCTRACPKMMaster(extraKey[:], extraIV[:n/2], cfg)
		must(err)
		s.XORKeyStream(out, msg)
		markPublic(out)
	case "cbc-master-enc", "cbc-master-dec":
		var m cipher.BlockMode
		if op == "cbc-master-enc" {
			m, err = kuznec.NewCBCACPKMMasterEncrypter(extraKey[:], extraIV[:n], cfg)
		} else {
			m, err = kuznec.NewCBCACPKMMasterDecrypter(extraKey[:], extraIV[:n], cfg)
		}
		must(err)
		m.CryptBlocks(out[:len(whole)], whole)
		markPublic(out)
	case "cfb-master-enc", "cfb-master-dec":
		var s cipher.Stream
		if op == "cfb-master-enc" {
			s, err = kuznec.NewCFBACPKMMasterEncrypter(extraKey[:], extraIV[:n], cfg)
		} else {
			s, err = kuznec.NewCFBACPKMMasterDecrypter(extraKey[:], extraIV[:n], cfg)
		}
		must(err)
		s.XORKeyStream(out, msg)
		markPublic(out)
	case "omac-master":
		h, err := kuznec.NewOMACACPKMMaster(extraKey[:], n, cfg)
		must(err)
		h.Write(msg)
		markPublic(h.Sum(nil))
	case "gcm-master-seal":
		a, err := kuznec.NewGCMACPKMMaster(extraKey[:], 12, 16, cfg)
		must(err)
		markPublic(a.Seal(nil, extraIV[:12], msg, extraAAD[:]))
	}
}
