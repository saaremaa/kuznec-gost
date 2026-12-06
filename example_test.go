package kuznec_test

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/saaremaa/kuznec-gost"
)

// Ключ и блок из RFC 7801, раздел 5.
const (
	exKey   = "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"
	exPlain = "1122334455667700ffeeddccbbaa9988"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

// Шифрование и расшифрование одного блока (тестовый пример из RFC 7801).
func ExampleNewCipher() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	ct := make([]byte, kuznec.BlockSize)
	block.Encrypt(ct, mustHex(exPlain))
	fmt.Printf("%x\n", ct)

	pt := make([]byte, kuznec.BlockSize)
	block.Decrypt(pt, ct)
	fmt.Printf("%x\n", pt)

	// Output:
	// 7f679d90bebc24305a468d42b9d4edcd
	// 1122334455667700ffeeddccbbaa9988
}

// Ключ должен быть ровно 32 байта.
func ExampleKeySizeError() {
	_, err := kuznec.NewCipher([]byte("short"))
	fmt.Println(err)

	if kse, ok := err.(kuznec.KeySizeError); ok {
		fmt.Println("длина ключа:", int(kse))
	}

	// Output:
	// kuznec: invalid key size 5 (must be 32 bytes)
	// длина ключа: 5
}

// Аутентифицированное шифрование (GCM) с дополнительными данными.
// В реальном коде nonce должен быть уникальным для каждого сообщения
// при одном ключе, например случайным из crypto/rand.
func Example_gcm() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		log.Fatal(err)
	}

	nonce := make([]byte, aead.NonceSize()) // здесь нули, только для примера
	header := []byte("заголовок")

	sealed := aead.Seal(nil, nonce, []byte("секретное сообщение"), header)

	plain, err := aead.Open(nil, nonce, sealed, header)
	fmt.Printf("%s, err=%v\n", plain, err)

	// Подмена шифртекста обнаруживается.
	sealed[0] ^= 1
	_, err = aead.Open(nil, nonce, sealed, header)
	fmt.Println("после подмены:", err)

	// Output:
	// секретное сообщение, err=<nil>
	// после подмены: cipher: message authentication failed
}

// Потоковое шифрование в режиме CTR. Без имитозащиты: целостность
// данных нужно проверять отдельно, если она важна.
func Example_ctr() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	iv := make([]byte, block.BlockSize()) // уникальный IV для каждого сообщения
	msg := []byte("любая длина, не обязательно кратная блоку")

	enc := make([]byte, len(msg))
	cipher.NewCTR(block, iv).XORKeyStream(enc, msg)

	dec := make([]byte, len(enc))
	cipher.NewCTR(block, iv).XORKeyStream(dec, enc)

	fmt.Println(bytes.Equal(dec, msg))

	// Output: true
}

// Параллельные режимы дают тот же результат, что и последовательные;
// отличается только скорость на больших сообщениях.
func ExampleNewCTRParallel() {
	key, _ := hex.DecodeString(exKey)
	block, err := kuznec.NewCipher(key)
	if err != nil {
		log.Fatal(err)
	}
	icn := make([]byte, 8)
	msg := bytes.Repeat([]byte("секретное сообщение "), 100000) // около 2,5 МБ

	seq, _ := kuznec.NewCTR(block, icn)
	want := make([]byte, len(msg))
	seq.XORKeyStream(want, msg)

	// 0 - по одной горутине на CPU.
	par, _ := kuznec.NewCTRParallel(block, icn, 0)
	got := make([]byte, len(msg))
	par.XORKeyStream(got, msg)

	fmt.Println(bytes.Equal(got, want))

	// Output:
	// true
}

// «Магма» (ГОСТ Р 34.12-2015, раздел 5): блок 64 бита, ключ 256 бит.
// Вектор взят из приложения А.2 стандарта.
func ExampleNewMagma() {
	key := mustHex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	block, err := kuznec.NewMagma(key)
	if err != nil {
		log.Fatal(err)
	}

	ct := make([]byte, kuznec.MagmaBlockSize)
	block.Encrypt(ct, mustHex("fedcba9876543210"))
	fmt.Printf("%x\n", ct)

	pt := make([]byte, kuznec.MagmaBlockSize)
	block.Decrypt(pt, ct)
	fmt.Printf("%x\n", pt)

	// Output:
	// 4ee901e5c2d8ca3d
	// fedcba9876543210
}

// Реализация без таблиц: обращения к памяти не зависят от ключа и данных.
// Она медленнее обычной, но устойчива к атакам по кэшу и времени.
func ExampleNewCipherConstantTime() {
	block, err := kuznec.NewCipherConstantTime(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	ct := make([]byte, kuznec.BlockSize)
	block.Encrypt(ct, mustHex(exPlain))
	fmt.Printf("%x\n", ct)

	// Output:
	// 7f679d90bebc24305a468d42b9d4edcd
}

// Режим CTR-ACPKM из ГОСТ Р 34.13-2015 (RFC 8645): ключ периодически
// обновляется через ACPKM. sectionSize задаётся в байтах и должен быть
// кратен размеру блока.
func ExampleNewCTRACPKM() {
	key := mustHex(exKey)
	icn := mustHex("0102030405060708")
	msg := []byte("данные произвольной длины")

	stream, err := kuznec.NewCTRACPKM(key, icn, 32)
	if err != nil {
		log.Fatal(err)
	}
	ct := make([]byte, len(msg))
	stream.XORKeyStream(ct, msg)

	stream, err = kuznec.NewCTRACPKM(key, icn, 32)
	if err != nil {
		log.Fatal(err)
	}
	pt := make([]byte, len(ct))
	stream.XORKeyStream(pt, ct)

	fmt.Println(bytes.Equal(pt, msg))

	// Output: true
}

// Режим MGM из ГОСТ Р 34.13-2015 (RFC 9058): аутентифицированное
// шифрование. Nonce должен быть уникальным для каждого сообщения.
func ExampleNewMGM() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}
	aead, err := kuznec.NewMGM(block, 16)
	if err != nil {
		log.Fatal(err)
	}

	nonce := mustHex("1122334455667700ffeeddccbbaa9988")
	header := []byte("заголовок")
	msg := []byte("секретное сообщение")

	sealed := aead.Seal(nil, nonce, msg, header)
	plain, err := aead.Open(nil, nonce, sealed, header)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%s, tag=%d\n", plain, aead.Overhead())

	// Output:
	// секретное сообщение, tag=16
}

// Режим GCM-ACPKM из ГОСТ Р 34.13-2015 (RFC 8645): GCM с обновлением
// ключа через ACPKM. Nonce должен быть уникальным для каждого сообщения.
func ExampleNewGCMACPKM() {
	aead, err := kuznec.NewGCMACPKM(mustHex(exKey), 32)
	if err != nil {
		log.Fatal(err)
	}

	nonce := make([]byte, aead.NonceSize()) // здесь нули, только для примера
	header := []byte("заголовок")
	msg := []byte("секретное сообщение")

	sealed := aead.Seal(nil, nonce, msg, header)
	plain, err := aead.Open(nil, nonce, sealed, header)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%s, nonce=%d, tag=%d\n", plain, aead.NonceSize(), aead.Overhead())

	// Output:
	// секретное сообщение, nonce=12, tag=16
}

// Имитовставка ГОСТ Р 34.13-2015 (OMAC1/CMAC). Тестовый пример из
// приложения A: первые 8 байт имитовставки.
func ExampleNewMAC() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	h, err := kuznec.NewMAC(block, 8)
	if err != nil {
		log.Fatal(err)
	}
	msg := mustHex("1122334455667700ffeeddccbbaa9988" +
		"00112233445566778899aabbcceeff0a" +
		"112233445566778899aabbcceeff0a00" +
		"2233445566778899aabbcceeff0a0011")
	if _, err := h.Write(msg); err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%x\n", h.Sum(nil))

	// Output:
	// 336f4d296059fbe3
}

// Режим CBC ГОСТ Р 34.13-2015 с дополнением по процедуре 2.
// IV может быть длиннее одного блока: он задаёт регистр сдвига.
func ExampleNewCBCEncrypter() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	iv := make([]byte, block.BlockSize()) // уникальный для каждого сообщения
	msg := []byte("данные произвольной длины")
	padded := kuznec.PadISO7816(msg, block.BlockSize())

	enc, err := kuznec.NewCBCEncrypter(block, iv)
	if err != nil {
		log.Fatal(err)
	}
	ct := make([]byte, len(padded))
	enc.CryptBlocks(ct, padded)

	dec, err := kuznec.NewCBCDecrypter(block, iv)
	if err != nil {
		log.Fatal(err)
	}
	pt := make([]byte, len(ct))
	dec.CryptBlocks(pt, ct)

	pt, err = kuznec.UnpadISO7816(pt, block.BlockSize())
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(bytes.Equal(pt, msg))

	// Output: true
}

// Режим OFB ГОСТ Р 34.13-2015. IV может занимать несколько блоков.
func ExampleNewOFB() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	iv := make([]byte, 2*block.BlockSize())
	msg := []byte("любая длина")

	stream, err := kuznec.NewOFB(block, iv)
	if err != nil {
		log.Fatal(err)
	}
	ct := make([]byte, len(msg))
	stream.XORKeyStream(ct, msg)

	stream, err = kuznec.NewOFB(block, iv)
	if err != nil {
		log.Fatal(err)
	}
	pt := make([]byte, len(ct))
	stream.XORKeyStream(pt, ct)

	fmt.Println(bytes.Equal(pt, msg))

	// Output: true
}

// Режим CTR из ГОСТ Р 34.13-2015 с 64-битным счётчиком.
func ExampleNewCTR() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}
	icn := mustHex("0102030405060708")
	msg := []byte("любая длина")

	stream, err := kuznec.NewCTR(block, icn)
	if err != nil {
		log.Fatal(err)
	}
	ct := make([]byte, len(msg))
	stream.XORKeyStream(ct, msg)

	stream, err = kuznec.NewCTR(block, icn)
	if err != nil {
		log.Fatal(err)
	}
	pt := make([]byte, len(ct))
	stream.XORKeyStream(pt, ct)

	fmt.Println(bytes.Equal(pt, msg))

	// Output: true
}

// Режим CBC: длина данных должна быть кратна размеру блока,
// дополнение делает вызывающий код.
func Example_cbc() {
	block, err := kuznec.NewCipher(mustHex(exKey))
	if err != nil {
		log.Fatal(err)
	}

	iv := make([]byte, kuznec.BlockSize)
	msg := bytes.Repeat([]byte("0123456789abcdef"), 3) // 48 байт = 3 блока

	enc := make([]byte, len(msg))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, msg)

	dec := make([]byte, len(enc))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(dec, enc)

	fmt.Println(bytes.Equal(dec, msg))

	// Output: true
}
