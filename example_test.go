package kuznec_test

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"log"

	"git.klgd.su/krb/kuznec-gost"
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

// Режим CBC: длина данных должна быть кратна размеру блока,
// дополнение (padding) делает вызывающий код.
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
