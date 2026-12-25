// Command ctcheck выполняет одну операцию шифра над секретными данными под
// Valgrind Memcheck, в духе ctgrind (Adam Langley, 2010).
//
// Секретные байты (ключ или блок) объявляются «неопределёнными» клиентским
// запросом. Memcheck отслеживает неопределённость по каждой инструкции и
// сообщает об условном переходе или пересылке, зависящих от неё, и об
// обращении к памяти, адрес которого от неё зависит. Это ровно два способа
// утечки по времени: зависящий от данных поток управления и зависящие от данных
// обращения к таблицам (кэш). Код, постоянный по времени в этом смысле, не даёт
// отчётов при любом секрете, а не только на опробованных входах.
//
// Использование: valgrind --error-exitcode=99 ctcheck <cipher> <operation>
//
//	cipher:    kuznechik, kuznechik-ct, magma, magma-ct
//	operation: encrypt   секретный блок, открытый ключ
//	           decrypt   секретный блок, открытый ключ
//	           keysetup  секретный ключ (только расписание ключей)
//	           keyed     секретный ключ и секретный блок: расписание ключей,
//	                     Encrypt и Decrypt с полученными раундовыми ключами
//	           unpad     UnpadISO7816 на секретном последнем блоке (шифр не важен)
//	           ecb, cbc-enc, cbc-dec, cfb-enc, cfb-dec, ofb, ctr, mac, mgm
//	                     режим поверх шифра с секретным ключом и секретным
//	                     сообщением (и секретными доп. данными для mgm)
//	           ecb-par, cbc-dec-par, ctr-par, mgm-par, mgm-par-open
//	                     параллельные пути (горутины) на 32 КиБ секретных данных
//	           mgm-open  Seal и Open; исход проверки тега рассекречен
//	           acpkm, ctr-acpkm                     преобразование ключа ACPKM, CTR-ACPKM
//	           gcm-acpkm-seal, gcm-acpkm-open       GCM-ACPKM (только 128-битный блок)
//	           ctr-master, cbc-master-enc, cbc-master-dec, cfb-master-enc,
//	           cfb-master-dec, omac-master, gcm-master-seal   режимы ACPKM-Master
//
// Запускать через run.sh: он выставляет окружение, нужное среде выполнения Go
// под Valgrind, и разбирает результат.
package main

import (
	"crypto/cipher"
	"fmt"
	"os"

	kuznec "github.com/saaremaa/kuznec-gost"
)

// Секреты лежат в массивах уровня пакета, чтобы их адреса не менялись (рост
// стека их не сдвигает, сборщик мусора всё равно выключен).
var (
	secretKey   [32]byte
	secretBlock [16]byte
	outBlock    [16]byte
	padBlock    [16]byte
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ctcheck <cipher> <operation>")
		os.Exit(2)
	}
	name, op := os.Args[1], os.Args[2]

	ctors := map[string]func([]byte) (cipherBlock, error){
		"kuznechik":    func(k []byte) (cipherBlock, error) { return kuznec.NewCipher(k) },
		"kuznechik-ct": func(k []byte) (cipherBlock, error) { return kuznec.NewCipherConstantTime(k) },
		"magma":        func(k []byte) (cipherBlock, error) { return kuznec.NewMagma(k) },
		"magma-ct":     func(k []byte) (cipherBlock, error) { return kuznec.NewMagmaConstantTime(k) },
	}
	newBlock, ok := ctors[name]
	if !ok && op != "unpad" {
		fmt.Fprintln(os.Stderr, "unknown cipher", name)
		os.Exit(2)
	}

	for i := range secretKey {
		secretKey[i] = byte(0x11*i + 7)
	}
	for i := range secretBlock {
		secretBlock[i] = byte(0x35*i + 3)
	}

	switch op {
	case "unpad":
		padBlock[10] = 0x80
		markSecret(padBlock[:])
		res, err := kuznec.UnpadISO7816(padBlock[:], 16)
		// Итог открытый: вызывающий код всё равно его узнаёт.
		_ = err
		_ = res

	case "encrypt", "decrypt":
		c, err := newBlock(secretKey[:])
		if err != nil {
			panic(err)
		}
		n := c.BlockSize()
		markSecret(secretBlock[:n])
		if op == "encrypt" {
			c.Encrypt(outBlock[:n], secretBlock[:n])
		} else {
			c.Decrypt(outBlock[:n], secretBlock[:n])
		}
		markPublic(outBlock[:n])

	case "keysetup":
		markSecret(secretKey[:])
		c, err := newBlock(secretKey[:])
		if err != nil {
			panic(err)
		}
		_ = c

	case "keyed":
		markSecret(secretKey[:])
		c, err := newBlock(secretKey[:])
		if err != nil {
			panic(err)
		}
		n := c.BlockSize()
		markSecret(secretBlock[:n])
		c.Encrypt(outBlock[:n], secretBlock[:n])
		markPublic(outBlock[:n])
		markSecret(secretBlock[:n])
		c.Decrypt(outBlock[:n], secretBlock[:n])
		markPublic(outBlock[:n])

	case "ecb", "cbc-enc", "cbc-dec", "cfb-enc", "cfb-dec", "ofb", "ctr", "mac", "mgm":
		runMode(name, op, newBlock)

	default:
		if !extraOps[op] {
			fmt.Fprintln(os.Stderr, "unknown operation", op)
			os.Exit(2)
		}
		runExtra(op, newBlock)
	}
	fmt.Println("done", name, op)
}

type cipherBlock interface {
	BlockSize() int
	Encrypt(dst, src []byte)
	Decrypt(dst, src []byte)
}

// Секретные буферы сообщения для проверки режимов: несколько блоков, чтобы
// затронуть сцепление и неполный последний блок.
var (
	modeKey  [32]byte
	modeMsg  [1080]byte // 67 блоков «Кузнечика»: проходит пакетный путь (64 + остаток)
	modeAAD  [21]byte
	modeOut  [1120]byte
	modeIV   [32]byte
	modeNote [16]byte
)

func runMode(name, op string, newBlock func([]byte) (cipherBlock, error)) {
	for i := range modeKey {
		modeKey[i] = byte(0x6b*i + 1)
	}
	for i := range modeMsg {
		modeMsg[i] = byte(0x1d*i + 9)
	}
	for i := range modeAAD {
		modeAAD[i] = byte(0x2f*i + 5)
	}
	for i := range modeIV {
		modeIV[i] = byte(i + 1)
	}

	// Ключ, сообщение и дополнительные данные секретные.
	markSecret(modeKey[:])
	blk, err := newBlock(modeKey[:])
	if err != nil {
		panic(err)
	}
	b, ok := blk.(cipher.Block)
	if !ok {
		panic("not a cipher.Block")
	}
	n := b.BlockSize()
	markSecret(modeMsg[:])
	markSecret(modeAAD[:])
	msg := modeMsg[:]
	whole := msg[:len(msg)/n*n]
	out := modeOut[:len(msg)]

	switch op {
	case "ecb":
		m, _ := kuznec.NewECBEncrypter(b)
		m.CryptBlocks(out[:len(whole)], whole)
	case "cbc-enc":
		m, _ := kuznec.NewCBCEncrypter(b, modeIV[:n])
		m.CryptBlocks(out[:len(whole)], whole)
	case "cbc-dec":
		m, _ := kuznec.NewCBCDecrypter(b, modeIV[:n])
		m.CryptBlocks(out[:len(whole)], whole)
	case "cfb-enc":
		s, _ := kuznec.NewCFBEncrypter(b, modeIV[:n])
		s.XORKeyStream(out, msg)
	case "cfb-dec":
		s, _ := kuznec.NewCFBDecrypter(b, modeIV[:n])
		s.XORKeyStream(out, msg)
	case "ofb":
		s, _ := kuznec.NewOFB(b, modeIV[:n])
		s.XORKeyStream(out, msg)
	case "ctr":
		s, _ := kuznec.NewCTR(b, modeIV[:n/2])
		s.XORKeyStream(out, msg)
	case "mac":
		h, _ := kuznec.NewMAC(b, n)
		h.Write(msg)
		sum := h.Sum(nil)
		markPublic(sum)
		return
	case "mgm":
		a, _ := kuznec.NewMGM(b, n)
		nonce := modeIV[:n]
		nonce[0] &= 0x7f
		sealed := a.Seal(nil, nonce, msg, modeAAD[:])
		markPublic(sealed)
		return
	}
	markPublic(out)
}
