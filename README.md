# kuznec

Реализация обоих блочных шифров ГОСТ Р 34.12-2015 - «Кузнечика» (блок 128
бит, RFC 7801) и «Магмы» (блок 64 бита) - и режимов ГОСТ Р 34.13-2015 на Go.
Ключ 256 бит. Только стандартная библиотека, без `unsafe` и cgo. Требуется
Go 1.21 или новее.

Шифр отдаётся как `cipher.Block`, поэтому работает с любыми режимами из
`crypto/cipher` (GCM, CTR, CBC и т.д.). Дополнительно реализованы:

- режимы ГОСТ Р 34.13-2015: ECB, CBC, CFB, OFB, CTR, MAC и процедуры
  дополнения;
- CTR-ACPKM и MGM (ГОСТ 34.13-2018 с изменением N 1; в России также
  Р 1323565.1.017-2018 и Р 1323565.1.026-2019);
- из RFC 8645, вне ГОСТ 34.13: GCM-ACPKM, режимы с мастер-ключом (CTR-, GCM-,
  CBC-, CFB-, OMAC-ACPKM-Master) и внешняя смена ключа.

У каждого шифра два варианта:

- табличный, быстрый: `NewCipher` («Кузнечик»), `NewMagma` («Магма»);
- безтабличный, с независимым от данных шаблоном доступа к памяти:
  `NewCipherConstantTime` (он же `NewCipherTableFree`),
  `NewMagmaConstantTime`.

## Правовой статус

Этот пакет - **учебно-исследовательская реализация** блочных шифров
«Кузнечик» и «Магма» (ГОСТ Р 34.12-2015, RFC 7801) и режимов
ГОСТ Р 34.13-2015 на языке Go. Он создан для изучения устройства шифра, сверки с тестовыми
векторами из RFC и работы с интерфейсом `crypto/cipher`. Не является
товаром, продуктом или услугой.

- **Лицензируемая деятельность** - разработка, производство, **распространение**
  шифровальных (криптографических) средств, а также работы и услуги в области
  шифрования - лицензируется ФСБ России по постановлению Правительства РФ от
  16.04.2012 № 313. Лицензия нужна тому, кто **передаёт** шифровальное средство
  третьим лицам или оказывает услуги шифрования, а не тому, кто пишет код для
  себя.
- **Для собственных нужд** - исключение прямо названо в самом Положении № 313:
  техническое обслуживание криптосредств для обеспечения **собственных нужд**
  юридического лица или ИП лицензированию не подлежит. Личная, некоммерческая
  реализация и использование кода на своей машине под это исключение подпадают.
- **Сертификации у пакета нет.** Он не проходил оценку соответствия во ФСТЭК
  России или ФСБ России и **не предназначен** для защиты информации в
  государственных информационных системах, системах персональных данных (в
  смысле требований к сертифицированным СЗИ) и на объектах КИИ. Применять его
  там нельзя; для этого нужны сертифицированные средства.
- **Никаких гарантий.** У табличного варианта `NewCipher` индексы таблиц
  зависят от секретных данных, и он не защищён от атак по времени и кэшу.
  Для случаев, где это важно, есть безтабличный `NewCipherConstantTime`, но
  и он не заменяет сертифицированное средство.

Если коротко: писать и держать этот код у себя - законно; продавать,
передавать третьим лицам или встраивать в продукт для рынка без лицензии
ФСБ - нельзя; использовать как средство защиты в системах, где закон требует
сертифицированных СЗИ, - нельзя.

## Подключение как библиотеки

Модуль называется `github.com/saaremaa/kuznec-gost`, пакет - `kuznec`.
Внешних зависимостей нет, нужен Go 1.21 или новее.

**Из GitHub:**

```sh
go get github.com/saaremaa/kuznec-gost@latest
```

Команда добавит модуль в `go.mod` вашего проекта. Фиксировать версию лучше
тегом или коммитом: `go get github.com/saaremaa/kuznec-gost@<тег или хеш>`.

**Из локальной копии** (например, из клона или распакованного архива), без
сети:

```sh
# в go.mod вашего проекта
go mod edit -require=github.com/saaremaa/kuznec-gost@v0.0.0
go mod edit -replace=github.com/saaremaa/kuznec-gost=../kuznec-gost
go mod tidy
```

Путь после `=` - каталог с `go.mod` пакета, относительный или абсолютный.

**Импорт.** Имя пакета `kuznec`, отличается от последнего элемента пути,
поэтому псевдоним необязателен, но делает код яснее:

```go
import kuznec "github.com/saaremaa/kuznec-gost"
```

**Минимальная программа** (шифрование и проверка целостности в одном вызове):

```go
package main

import (
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"log"

	kuznec "github.com/saaremaa/kuznec-gost"
)

func main() {
	key := make([]byte, kuznec.KeySize)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	block, err := kuznec.NewCipher(key)
	if err != nil {
		log.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		log.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		log.Fatal(err)
	}
	sealed := aead.Seal(nil, nonce, []byte("привет"), nil)
	plain, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", plain)
}
```

Типичный порядок работы с пакетом:

1. Получите ключ из надёжного источника (`crypto/rand` или KDF от пароля) и
   создайте шифр: `NewCipher(key)` или `NewCipherConstantTime(key)`.
2. Либо передайте шифр в `crypto/cipher` (`NewGCM`, `NewCTR`, `NewCBCEncrypter`
   и т. д.), либо используйте режимы ГОСТ из этого пакета (`NewMGM`,
   `NewCTRACPKM`, `NewGCMACPKM`, режимы `*ACPKMMaster` и другие, см. ниже).
3. Для каждого сообщения берите новый одноразовый `nonce`/IV; поток
   `cipher.Stream` и режимы с состоянием создавайте заново на каждое
   сообщение.
4. Ошибки конструкторов (длина ключа, ICN, размер секции) возвращаются как
   `error`; ошибки аутентификации - `ErrMGMOpen`, `ErrGCMACPKMOpen`.
   Нарушение контракта при работе (неверная длина nonce, слишком короткий
   буфер, исчерпание счётчика) - паника, как в стандартной библиотеке.

Шифр после создания неизменяем и безопасен для одновременного использования
из нескольких горутин; потоки, `BlockMode` и `hash.Hash` - нет.

## Использование

```go
import (
	"crypto/cipher"
	"crypto/rand"

	kuznec "github.com/saaremaa/kuznec-gost"
)

key := make([]byte, kuznec.KeySize) // 32 байта
if _, err := rand.Read(key); err != nil {
	log.Fatal(err)
}

block, err := kuznec.NewCipher(key)
if err != nil {
	log.Fatal(err)
}

aead, err := cipher.NewGCM(block)
if err != nil {
	log.Fatal(err)
}

nonce := make([]byte, aead.NonceSize())
if _, err := rand.Read(nonce); err != nil {
	log.Fatal(err)
}

sealed := aead.Seal(nil, nonce, []byte("данные"), nil)
plain, err := aead.Open(nil, nonce, sealed, nil)
```

Один блок напрямую:

```go
dst := make([]byte, kuznec.BlockSize)
block.Encrypt(dst, src) // src и dst не короче 16 байт
block.Decrypt(dst, src)
```

`dst` и `src` могут быть одним и тем же слайсом.

### «Магма»

```go
block, err := kuznec.NewMagma(key) // len(key) == kuznec.MagmaKeySize (32)
if err != nil {
	log.Fatal(err)
}
// block.BlockSize() == kuznec.MagmaBlockSize (8)
```

«Магма» (ГОСТ Р 34.12-2015, раздел 5) тоже отдаётся как `cipher.Block` и
подходит ко всем режимам пакета, которые принимают 64-битный блок: ECB, CBC,
CFB, OFB, CTR, MAC и MGM; режимы ACPKM подключаются через конструкторы
`*With`, например `NewCTRACPKMWith(kuznec.NewMagma, key, icn, 32)`. Режимы
`crypto/cipher`, требующие 128-битного блока (GCM), с «Магмой» не работают.

`NewMagmaConstantTime` - вариант без таблиц: S-блоки вычисляются как булевы
многочлены, а не по таблицам. Одиночный блок он обрабатывает со скоростью около
28 МБ/с: все восемь S-блоков раунда считаются сразу в одном `uint32`.

### Параллельные режимы

В ECB, CTR, расшифровании CBC и MGM блоки не зависят друг от друга, поэтому
большие сообщения можно считать на нескольких ядрах. Для этого есть отдельные
конструкторы; результат побитово совпадает с последовательным, отличается
только скорость:

```go
block, _ := kuznec.NewCipher(key)

stream, _ := kuznec.NewCTRParallel(block, icn, 0)        // -1 - по числу CPU
aead, _ := kuznec.NewMGMParallel(block, 16, 4)           // не более 4 горутин
dec, _ := kuznec.NewCBCDecrypterParallel(block, iv, 2)
ecb, _ := kuznec.NewECBEncrypterParallel(block, 0)
```

Последний аргумент - наибольшее число горутин на один вызов: `1` - без
горутин (как и `0`), отрицательное число - по одной на CPU
(`runtime.GOMAXPROCS`). Горутины запускаются на каждый вызов и только если
данных достаточно (горутины включаются с 32 КиБ для табличных и чужих шифров и безтабличной «Магмы», с 16 КиБ для
MGM и GHASH, с 8 КиБ для безтабличного «Кузнечика»); короткие сообщения
считаются в вызывающей горутине, поэтому накладных расходов на них нет.
Блочный шифр должен быть безопасен для одновременного использования -
шифры этого пакета такие. Сам режим по-прежнему не рассчитан на одновременные
вызовы: параллелизм внутри одного вызова.

Режимы с цепочкой через шифр (зашифрование CBC и CFB, OFB, MAC) распараллелить
нельзя, вариантов для них нет.

Параллельные варианты есть также у расшифрования CFB (`NewCFBDecrypterParallel`,
только для регистра, кратного блоку), CTR-ACPKM
(`NewCTRACPKMParallel`, `NewCTRACPKMParallelWith`), GCM-ACPKM
(`NewGCMACPKMParallel`, `NewGCMACPKMParallelWith`, шифрование и GHASH) и
режимов с мастер-ключом (`NewCTRACPKMMasterParallel`,
`NewGCMACPKMMasterParallel`, `NewCBCACPKMMasterDecrypterParallel`,
`NewCFBACPKMMasterDecrypterParallel`). Ключи секций выводятся
последовательно, поэтому выигрыш зависит от длины секции: при 4096 байтах вывод
ключей занимает около 5% времени CTR-ACPKM «Кузнечика», при коротких секциях
он становится главной статьёй расходов. Ускорение на нескольких ядрах не
измерялось (стенд одноядерный). OMAC-ACPKM-Master не распараллеливается.

Независимо от числа горутин, обычные конструкторы (`NewCTR`, `NewMGM`,
`NewECBEncrypter`, `NewCBCDecrypter`) обрабатывают несколько независимых
блоков за шаг: «Кузнечик» два, «Магма» четыре. Процессор при этом не простаивает
в ожидании таблиц, и скорость на одном ядре растёт (см. «Производительность»).
У безтабличных вариантов такого выигрыша нет.

### Безтабличный вариант

```go
block, err := kuznec.NewCipherConstantTime(key)
if err != nil {
	log.Fatal(err)
}
```

Он медленнее табличного, но не индексирует таблицы секретными данными:
S-блок вычисляется как битслайс-схема из логических операций, а
линейное преобразование - как умножение на двоичную матрицу с масками.

### CTR-ACPKM

```go
icn := make([]byte, 8) // 64-битный счётчик
if _, err := rand.Read(icn); err != nil {
	log.Fatal(err)
}

stream, err := kuznec.NewCTRACPKM(key, icn, 4096) // секция 4096 байт
if err != nil {
	log.Fatal(err)
}

ciphertext := make([]byte, len(message))
stream.XORKeyStream(ciphertext, message)
```

`sectionSize` задаётся в байтах и должен быть положительным кратным
`BlockSize`. ICN должен быть уникальным для каждого сообщения при одном
ключе. Для 128-битного блока его длина - от 4 до 12 байт.

Размер секции должен совпадать у обеих сторон. Реализация gost-engine
(OpenSSL 3) для «Кузнечика» использует секцию 4096 байт; с ней результаты
этого пакета совпадают, включая смены ключа на границах секций. Очень
малые секции (например, 32 байта в тестах) нужны только для проверки
механизма и сильно замедляют шифрование (см. «Производительность»).

`NewCTRACPKM` использует табличный `NewCipher`. Чтобы получить безтабличный
вариант, передайте конструктор в `NewCTRACPKMWith`:

```go
stream, err := kuznec.NewCTRACPKMWith(kuznec.NewCipherConstantTime, key, icn, 4096)
```

Для произвольного блочного шифра (например, AES при сверке с RFC 8645)
используйте `NewCTRACPKMWith`:

```go
stream, err := kuznec.NewCTRACPKMWith(aes.NewCipher, key, icn, 32)
```

Длина сообщения ограничена пределом стандарта `m_max = n·2^(c−1)` бит (ГОСТ
34.13, 5.7.1; RFC 8645, 6.2.2); при превышении поток паникует с
`ErrMessageTooLong`. Прежние версии допускали счётчик целиком; чтобы
расшифровать такие данные длиннее предела, есть `WithFullCounter()`
(стандарту это не соответствует):

```go
stream, err := kuznec.NewCTRACPKM(key, icn, 4096, kuznec.WithFullCounter())
```

### Параметр s: CTR, OFB, CFB

ГОСТ задаёт длину блока гаммы `s` (0 < s ≤ n). Обычные конструкторы
используют `s = n`. Меньшие значения, кратные 8 битам, дают `NewCTRSegment`,
`NewOFBSegment`, `NewCFBSegmentEncrypter` и `NewCFBSegmentDecrypter`; `s`
задаётся в байтах. Они вызывают шифр раз на `s` байт и соответственно
медленнее. Регистр CFB может иметь любую длину `m ≥ n`.

```go
stream, err := kuznec.NewCFBSegmentEncrypter(block, iv, 8) // s = 64 бита
```

### Внешняя смена ключа (RFC 8645, раздел 5)

```go
keys, err := kuznec.ExtParallelC(kuznec.NewCipher, key, 16)
keys, err = kuznec.ExtSerialH(sha256.New, key, []byte("label1"), []byte("label2"), 16)
```

Пример `ExtParallelC` в приложении A.1.1 RFC 8645 посчитан со счётчиком от
`Vec_n(1)`, а формула раздела 5.2.1 начинает с `Vec_n(0)`. Пакет следует
формуле. Перед обменом с другой реализацией проверьте, что делает она.

Дерево ключей (раздел 5.2.3): из одного корня выводится `W1*...*Wh` ключей
кадров, доступ к любому по номеру, промежуточные ключи кешируются.

```go
kdf := kuznec.NewHMACTreeKDF(newStreebog256, []byte("level1"), []byte("level2"), []byte("level3"))
tree, err := kuznec.NewKeyTree(root, []int{64, 64, 64}, kdf)
defer tree.Close()
key, err := tree.Key(1000) // K^1000
```

RFC оставляет функции уровней протоколу. `NewHMACTreeKDF` повторяет пример RFC на
`KDF_GOSTR3411_2012_256` (RFC 7836), но хеш-функцию передаёте вы: «Стрибога» в
пакете нет. Номер узла кодируется 8 байтами big-endian, это выбор пакета. Для
другой функции или кодирования задайте свою `TreeKDF`.

### MGM

```go
block, err := kuznec.NewCipher(key)
if err != nil {
	log.Fatal(err)
}
aead, err := kuznec.NewMGM(block, 16) // тег 16 байт
if err != nil {
	log.Fatal(err)
}

nonce := make([]byte, aead.NonceSize()) // старший бит должен быть 0
if _, err := rand.Read(nonce); err != nil {
	log.Fatal(err)
}
nonce[0] &= 0x7f

sealed := aead.Seal(nil, nonce, plaintext, additionalData)
plaintext, err = aead.Open(nil, nonce, sealed, additionalData)
```

`NewMGM` принимает блочный шифр с блоком 64 или 128 бит и размер тега от 4
байт до размера блока. Nonce должен быть уникальным для каждого сообщения.
Нельзя одновременно передавать пустые `plaintext` и `additionalData`:
`Seal` в этом случае паникует, а `Open` возвращает `ErrMGMOpen`.

### GCM-ACPKM

```go
aead, err := kuznec.NewGCMACPKM(key, 4096) // секция 4096 байт
if err != nil {
	log.Fatal(err)
}

nonce := make([]byte, aead.NonceSize()) // 12 байт
if _, err := rand.Read(nonce); err != nil {
	log.Fatal(err)
}

sealed := aead.Seal(nil, nonce, plaintext, additionalData)
plaintext, err = aead.Open(nil, nonce, sealed, additionalData)
```

GCM-ACPKM - это GCM с внутренним обновлением ключа через ACPKM (RFC 8645,
раздел 6.2.3). Поддерживаются блочные шифры с блоком 128 и 256 бит;
`sectionSize` задаётся в байтах. По умолчанию nonce - 12 байт, тег - 16 байт.
`NewGCMACPKMWith(newBlock, key, sectionSize, nonceSize, tagSize)` позволяет
задать длину nonce (8...12 байт), длину тега (4...16 байт) и конструктор блочного
шифра, например `kuznec.NewCipherConstantTime`; `NewGCMACPKM` по умолчанию
использует табличный `NewCipher`. Размер секции, как и в CTR-ACPKM, должен
совпадать у обеих сторон. При ошибке аутентификации `Open` возвращает
`ErrGCMACPKMOpen`.

С 256-битным шифром используйте `*With` или Master-конструктор: nonce от 16 до
24 байт (`c` от 64 до 128 бит), тег до 32 байт. OMAC-ACPKM-Master принимает
такой шифр через `MasterConfig.NewBlock`.

```go
aead, err := kuznec.NewGCMACPKMWith(newBlock256, key, 4096, 16, 32)
```

### Режимы с мастер-ключом (ACPKM-Master)

Режимы RFC 8645, раздел 6.3: исходный ключ служит только мастер-ключом, а
каждая секция сообщения шифруется собственным ключом, выведенным
преобразованием ACPKM-Master. В отличие от обычного ACPKM это даёт ещё и
обратную стойкость ключей секций. Параметры задаёт `MasterConfig` (размеры в
байтах, в RFC они в битах):

```go
cfg := kuznec.MasterConfig{
	SectionSize:  4096, // N: размер секции, кратен размеру блока
	KeyFrequency: 4096, // T*: период смены мастер-ключа, кратен блоку и размеру материала ключа
	// NewBlock: kuznec.NewCipherConstantTime, // по умолчанию NewCipher
}

stream, err := kuznec.NewCTRACPKMMaster(key, icn, cfg)          // CTR
aead, err := kuznec.NewGCMACPKMMaster(key, 12, 16, cfg)         // GCM (nonce 12, тег 16)
enc, err := kuznec.NewCBCACPKMMasterEncrypter(key, iv, cfg)     // CBC, IV ровно один блок
dec, err := kuznec.NewCBCACPKMMasterDecrypter(key, iv, cfg)
cfbE, err := kuznec.NewCFBACPKMMasterEncrypter(key, iv, cfg)    // CFB
cfbD, err := kuznec.NewCFBACPKMMasterDecrypter(key, iv, cfg)
mac, err := kuznec.NewOMACACPKMMaster(key, 8, cfg)              // OMAC, тег 8 байт
```

Для OMAC материал ключа секции - это ключ секции плюс блок подключа, поэтому
`KeyFrequency` должен быть кратен `len(key)+BlockSize` (для «Кузнечика» 48).
Пустое сообщение в OMAC-ACPKM-Master считается одним пустым дополненным
блоком. `ACPKMMaster(key, d, l, cfg)` выводит `l` порций ключевого материала
по `d` байт.

Параметры `SectionSize` и `KeyFrequency` должны совпадать у обеих сторон.
Мастер-ключ - от 16 до 64 байт, IV в CBC/CFB - ровно один блок.

### Имитовставка (MAC)

```go
h, err := kuznec.NewMAC(block, 8) // тег 8 байт
if err != nil {
	log.Fatal(err)
}
h.Write(data)
tag := h.Sum(nil)
```

`NewMAC` (псевдоним `NewCMAC`) возвращает `hash.Hash` с режимом выработки
имитовставки ГОСТ Р 34.13-2015 - это OMAC1/CMAC (RFC 4493). Поддерживаются
блоки 64 и 128 бит, размер тега - от 1 байта до размера блока. Для «Кузнечика»
стандарт обычно использует половину блока (8 байт), а RFC 4493 - полный блок.
`MACSum(block, data, tagSize)` считает имитовставку за один вызов.

### ECB, CBC, CFB, OFB и дополнение

```go
block, err := kuznec.NewCipher(key)
if err != nil {
	log.Fatal(err)
}

iv := make([]byte, block.BlockSize()) // для CBC IV должен быть случайным
if _, err := rand.Read(iv); err != nil {
	log.Fatal(err)
}
padded := kuznec.PadISO7816(message, block.BlockSize())

enc, err := kuznec.NewCBCEncrypter(block, iv)
if err != nil {
	log.Fatal(err)
}
ciphertext := make([]byte, len(padded))
enc.CryptBlocks(ciphertext, padded)

dec, err := kuznec.NewCBCDecrypter(block, iv)
if err != nil {
	log.Fatal(err)
}
plain := make([]byte, len(ciphertext))
dec.CryptBlocks(plain, ciphertext)
plain, err = kuznec.UnpadISO7816(plain, block.BlockSize())
```

IV не секретен: его передают вместе с шифртекстом.

Реализованы `NewECBEncrypter`/`NewECBDecrypter` (`cipher.BlockMode`),
`NewCBCEncrypter`/`NewCBCDecrypter` (`cipher.BlockMode`),
`NewCFBEncrypter`/`NewCFBDecrypter` и `NewOFB` (`cipher.Stream`). В
соответствии со стандартом IV в CBC, CFB и OFB может занимать несколько
блоков: он целиком задаёт начальное состояние регистра сдвига. ECB и CBC
не добавляют дополнение - длина данных должна быть кратна размеру блока.

Процедуры дополнения из ГОСТ Р 34.13-2015:

- `PadZero` - процедура 1 (нули; исходная длина должна быть известна);
- `PadISO7816` / `UnpadISO7816` - процедура 2 (`0x80` и нули);
- `PadAuto` - процедура 3 (без дополнения для кратной длины, иначе процедура 2).

`UnpadISO7816` просматривает последний блок без ветвлений и обращений к
памяти по данным: время просмотра зависит только от длины входа, а от
содержимого дополнения зависит лишь исход (успех или `ErrInvalidPadding`).
Это проверено valgrind и замером времени (раздел «Проверка»). От padding oracle
это само по себе не спасает: не сообщайте вызывающей стороне, почему
расшифрование не удалось, и проверяйте имитовставку до снятия дополнения
(encrypt-then-MAC).

### Потоковое шифрование файлов

```go
err := kuznec.EncryptFile("backup.kzs", "backup.sql", key, &kuznec.StreamOptions{Workers: -1})
err = kuznec.DecryptFile("backup.sql", "backup.kzs", key, nil)

// Произвольные io.Reader и io.Writer: чтение, шифрование и запись идут конвейером.
n, err := kuznec.EncryptStream(dst, src, key, nil)

w, err := kuznec.NewEncryptWriter(dst, key, nil) // обязателен Close
r, err := kuznec.NewDecryptReader(src, key, nil)
```

**Формат собственный, не из ГОСТ и не из RFC.** Данные делятся на куски (по
умолчанию 64 КиБ), каждый защищён MGM; ключ потока выводится из вашего ключа
(32 байта) и случайной соли. Обрезка, перестановка и изменение кусков
обнаруживаются. Другие программы этот формат не читают.

- `DecryptStream` и `NewDecryptReader` выдают только проверенные куски, но
  обрезка или искажение могут обнаружиться после начала вывода. При любой
  ошибке результат отбросьте. `DecryptFile` создаёт файл только после проверки
  всего потока.
- Если источник `EncryptWriter` оборвался, вызывайте `CloseWithError`: `Close`
  заверит неполные данные как целые.
- Файлы результата создаются с правами 0600.
- Скорость ограничена MGM: около 25-35 МБ/с на ядро Xeon 2,1 ГГц. `Workers`
  распределяет куски по ядрам; ускорение на нескольких ядрах не измерялось.

Для совместимого с ГОСТ потока без имитовставки есть `XORCopy(dst, src,
stream)`: конвейер поверх любого `cipher.Stream`, например CTR-ACPKM.
Целостность он **не проверяет**.

## Какой режим выбрать

Коротко: для новых систем почти всегда нужен **AEAD** (`GCM-ACPKM` или
`MGM`), потому что он одновременно шифрует и проверяет целостность. Режимы
без аутентификации (`ECB`, `CBC`, `CFB`, `OFB`, `CTR`, `CTR-ACPKM`) дают
только конфиденциальность: к ним нужно отдельно добавлять имитовставку.

| Режим | Что делает | IV / nonce | Дополнение | Параллельность | Когда выбирать и чего избегать |
|---|---|---|---|---|---|
| `ECB` | шифрование | не нужен | нужно | да | Только отдельные блоки и тестовые векторы. Одинаковые блоки дают одинаковый шифртекст, поэтому для сообщений длиннее блока не годится. |
| `CBC` | шифрование | уникальный IV, можно несколько блоков | нужно | шифрование - нет, дешифрование - да | Совместимость с существующими протоколами. Скрывает повторы, но уязвим к padding oracle, если ошибки расшифрования видны наружу. |
| `CFB` | шифрование (поток) | уникальный IV | не нужно | шифрование - нет, дешифрование - да | Когда нужен потоковый режим без дополнения. Ошибка в шифртексте портит ограниченный участок. Медленнее CTR. |
| `OFB` | шифрование (поток) | уникальный IV | не нужно | нет | Редко нужен; лучше CTR. Ошибки не распространяются, но режим строго последовательный. |
| `CTR` | шифрование (поток) | уникальный ICN/счётчик | не нужно | да | По умолчанию для потоковых данных и произвольного доступа. Быстрый, но полностью податлив к подмене. |
| `CTR-ACPKM` | шифрование (поток) + rekeying | уникальный ICN | не нужно | частично (внутри секции) | Длинные сообщения и потоки, где нужно ограничить объём данных на одном ключе. Дороже обычного CTR из-за ACPKM. |
| `ACPKM-Master` | Режимы CTR, GCM, CBC, CFB и OMAC (`CTR-ACPKM-Master` и т. д.), где ключ каждой секции выводится из мастер-ключа | как у базового режима (CBC/CFB - IV ровно один блок) | CBC - нужно | как у базового | Когда нужна обратная стойкость ключей секций и мастер-ключ нигде не используется для данных напрямую. Дороже обычного ACPKM. |
| `MGM` | AEAD | уникальный nonce размером с блок, старший бит 0 | не нужно | да (`NewMGMParallel`) | Шифрование + имитозащита, в том числе для 64-битного блока. Хороший выбор в ГОСТ-системах. |
| `GCM-ACPKM` | AEAD + rekeying | уникальный nonce 8...12 байт (по умолчанию 12) | не нужно | частично | Шифрование + имитозащита для 128-битного блока; GCM-профиль с обновлением ключа. |
| `MAC` / `CMAC` | имитовставка | - | - | - | Только целостность и аутентичность. Не шифрует; применяется вместе с режимом шифрования. |

### Если нужны и шифрование, и аутентификация

- `GCM-ACPKM` - если блок 128 бит и нужен GCM-профиль с периодическим
  обновлением ключа. Nonce по умолчанию 12 байт, тег 16 байт.
- `MGM` - если нужен AEAD для 64- или 128-битного блока, либо если MGM уже
  используется в протоколе.
- Для обычного GCM без ACPKM можно взять `cipher.NewGCM(block)` из
  `crypto/cipher`: шифр реализует `cipher.Block`.
- Nonce обязан быть уникальным для каждого сообщения при одном ключе.
  Повтор nonce в GCM/MGM/CTR/OFB ломает стойкость.

### Если нужно только шифрование

- `CTR` - основной выбор для потоковых данных и произвольного доступа.
- `CTR-ACPKM` - если сообщение или поток большой и нужно ограничить объём
  данных, обрабатываемых на одном ключе.
- `CBC` - если нужна совместимость с существующим протоколом. Обязательны
  уникальный IV и дополнение; при этом CBC не даёт аутентификации.
- `CFB` и `OFB` - прежде всего для совместимости со старыми системами.
  В новых системах обычно лучше `CTR` или AEAD.
- `ECB` - не использовать для данных длиннее одного блока.

### Если нужна только целостность

- `NewMAC` / `NewCMAC` - имитовставка OMAC1/CMAC. Для «Кузнечика» стандарт
  обычно использует тег 8 байт, для RFC 4493 - полный блок.
- При совместном использовании с шифрованием применяйте схему
  encrypt-then-MAC: сначала шифрование, затем MAC по IV, шифртексту и
  дополнительным данным; проверка MAC - до расшифрования.
- Для проверки тега используйте `crypto/subtle.ConstantTimeCompare`, чтобы
  не допустить атак по времени.

### Общие правила

- IV и nonce должны быть уникальными для каждого сообщения при одном ключе.
  Для CBC и CFB IV желательно делать ещё и непредсказуемым (случайным).
- Режимы без аутентификации не защищают от подмены: в CTR и OFB битовая
  ошибка в шифртексте даёт предсказуемое изменение открытого текста, а в CFB
  затрагивает ещё и следующий блок.
- ECB не скрывает структуру данных и не должен применяться к сообщениям
  длиннее блока.
- Если важна устойчивость к атакам по времени и кэшу, используйте
  `NewCipherConstantTime`; он медленнее табличного `NewCipher`.
- ACPKM-режимы (`CTR-ACPKM`, `GCM-ACPKM`) снижают риск, связанный с
  большим объёмом данных на одном ключе, но добавляют накладные расходы.
- Побочные каналы. Умножение в GF(2ⁿ) в MGM, GHASH, подключи CMAC и
  счётчики MGM обрабатываются без ветвлений по секретным данным, а
  безтабличные шифры не индексируют таблицы секретами (проверено valgrind,
  см. «Проверка»). Режимы используют тот шифр, который вы им передали:
  `NewCTRACPKM` и `NewGCMACPKM` по умолчанию берут табличный `NewCipher`.
  Для безтабличной работы передайте `NewCipherConstantTime` в
  `NewCTRACPKMWith` / `NewGCMACPKMWith`, а остальным режимам - готовый
  `cipher.Block`. Язык Go формально не гарантирует выполнение за постоянное
  время.

## API

| Имя | Описание |
|---|---|
| `BlockSize` | 16 |
| `KeySize` | 32 |
| `NewCipher(key []byte) (cipher.Block, error)` | быстрый табличный шифр; ошибка `KeySizeError`, если длина ключа не 32 |
| `NewCipherConstantTime(key []byte) (cipher.Block, error)` | безтабличный шифр с независимым от данных доступом к памяти |
| `NewCipherTableFree(key []byte) (cipher.Block, error)` | псевдоним `NewCipherConstantTime` |
| `MagmaBlockSize` | 8 |
| `MagmaKeySize` | 32 |
| `NewMagma(key []byte) (cipher.Block, error)` | «Магма» (ГОСТ Р 34.12-2015, раздел 5), табличный вариант; ошибка `KeySizeError`, если длина ключа не 32 |
| `NewMagmaConstantTime(key []byte) (cipher.Block, error)` | «Магма» без таблиц, доступ к памяти не зависит от данных |
| `KeySizeError` | тип ошибки, содержит фактическую длину ключа |
| `NewECBEncrypter(block cipher.Block) (cipher.BlockMode, error)` | ECB, шифрование |
| `NewECBDecrypter(block cipher.Block) (cipher.BlockMode, error)` | ECB, расшифрование |
| `NewCBCEncrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error)` | CBC, шифрование |
| `NewCBCDecrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error)` | CBC, расшифрование |
| `NewCFBEncrypter(block cipher.Block, iv []byte) (cipher.Stream, error)` | CFB, шифрование |
| `NewCFBDecrypter(block cipher.Block, iv []byte) (cipher.Stream, error)` | CFB, расшифрование |
| `NewOFB(block cipher.Block, iv []byte) (cipher.Stream, error)` | режим OFB |
| `NewCTR(block cipher.Block, icn []byte) (cipher.Stream, error)` | режим CTR ГОСТ Р 34.13-2015 |
| `NewCTRSegment`, `NewOFBSegment` `(block, iv []byte, s int)` | CTR и OFB с параметром `s` |
| `NewCFBSegmentEncrypter` / `NewCFBSegmentDecrypter` `(block, iv []byte, s int)` | CFB с параметром `s` |
| `ExtParallelC`, `ExtSerialC`, `ExtParallelH`, `ExtSerialH` | внешняя смена ключа, RFC 8645, раздел 5 |
| `NewKeyTree`, `ExtKeyTree`, `NewHMACTreeKDF`, `KDF256` | дерево ключей, RFC 8645, раздел 5.2.3 |
| `WithFullCounter() CTRACPKMOption` | снимает предел длины CTR-ACPKM (не по стандарту) |
| `NewCTRACPKM(key, icn []byte, sectionSize int, opts ...CTRACPKMOption) (cipher.Stream, error)` | CTR-ACPKM для «Кузнечика» |
| `NewCTRACPKMWith(newBlock func([]byte) (cipher.Block, error), key, icn []byte, sectionSize int, opts ...CTRACPKMOption) (cipher.Stream, error)` | CTR-ACPKM для произвольного блочного шифра |
| `WithRFC8645Limit() CTRACPKMOption` | предел `m_max = n·2^(c−1)`; действует по умолчанию |
| `ACPKM(block cipher.Block, key []byte) ([]byte, error)` | преобразование ключа ACPKM |
| `NewMGM(block cipher.Block, tagSize int) (cipher.AEAD, error)` | режим MGM |
| `NewMGMParallel(block cipher.Block, tagSize, workers int) (cipher.AEAD, error)` | MGM, большие сообщения считаются на нескольких горутинах |
| `NewCTRParallel(block cipher.Block, icn []byte, workers int) (cipher.Stream, error)` | CTR на нескольких горутинах |
| `NewECBEncrypterParallel` / `NewECBDecrypterParallel(block cipher.Block, workers int)` | ECB на нескольких горутинах |
| `NewCBCDecrypterParallel(block cipher.Block, iv []byte, workers int) (cipher.BlockMode, error)` | расшифрование CBC на нескольких горутинах |
| `NewGCMACPKM(key []byte, sectionSize int) (cipher.AEAD, error)` | GCM-ACPKM для «Кузнечика» |
| `NewGCMACPKMWith(newBlock func([]byte) (cipher.Block, error), key []byte, sectionSize, nonceSize, tagSize int) (cipher.AEAD, error)` | GCM-ACPKM для произвольного 128- или 256-битного шифра |
| `MasterConfig` | параметры ACPKM-Master: `SectionSize` (N), `KeyFrequency` (T*), `NewBlock` |
| `ACPKMMaster(key []byte, d, l int, cfg MasterConfig) ([]byte, error)` | вывод `l` порций ключевого материала по `d` байт |
| `NewCTRACPKMMaster(key, icn []byte, cfg MasterConfig) (cipher.Stream, error)` | CTR-ACPKM-Master |
| `NewGCMACPKMMaster(key []byte, nonceSize, tagSize int, cfg MasterConfig) (cipher.AEAD, error)` | GCM-ACPKM-Master |
| `NewCBCACPKMMasterEncrypter` / `NewCBCACPKMMasterDecrypter` `(key, iv []byte, cfg MasterConfig) (cipher.BlockMode, error)` | CBC-ACPKM-Master |
| `NewCFBACPKMMasterEncrypter` / `NewCFBACPKMMasterDecrypter` `(key, iv []byte, cfg MasterConfig) (cipher.Stream, error)` | CFB-ACPKM-Master |
| `NewOMACACPKMMaster(key []byte, tagSize int, cfg MasterConfig) (hash.Hash, error)` | OMAC-ACPKM-Master |
| `NewMAC(block cipher.Block, tagSize int) (hash.Hash, error)` | имитовставка OMAC1/CMAC |
| `NewCMAC(block cipher.Block, tagSize int) (hash.Hash, error)` | псевдоним `NewMAC` |
| `MACSum(block cipher.Block, data []byte, tagSize int) ([]byte, error)` | имитовставка за один вызов |
| `PadZero`, `PadISO7816`, `PadAuto`, `UnpadISO7816` | процедуры дополнения ГОСТ Р 34.13-2015 |
| `SectionSizeError`, `FrequencyError`, `ICNError`, `TagSizeError`, `IVSizeError`, `MACSizeError` | ошибки параметров режимов |
| `ErrMGMOpen`, `ErrGCMACPKMOpen`, `ErrInvalidPadding` | ошибки аутентификации и дополнения |
| `ErrCounterExhausted` | значение паники потоков CTR при исчерпании счётчика |
| `ErrMessageTooLong` | значение паники режимов ACPKM-Master при превышении `m_max` (RFC 8645, 6.3.1) |
| `EncryptStream`, `DecryptStream` `(dst, src, key, opts)` | конвейерное шифрование с проверкой целостности |
| `EncryptFile`, `DecryptFile` `(dst, src, key, opts)` | то же для файлов, результат появляется только при успехе |
| `NewEncryptWriter`, `NewDecryptReader` | обёртки `io.Writer` и `io.Reader` |
| `XORCopy(dst, src, stream)` | конвейер для `cipher.Stream`, без проверки целостности |

`Encrypt` и `Decrypt` паникуют, если `src` или `dst` короче блока. Это
требование интерфейса `cipher.Block`.

Шифр после создания не меняется, один экземпляр можно использовать из
нескольких горутин. Ключ копировать и хранить отдельно не нужно: `NewCipher`
и `NewCipherConstantTime` сразу разворачивают его в раундовые ключи.

Режимы CTR, CTR-ACPKM и CTR-ACPKM-Master не дают счётчику переполниться:
когда c-битный счётчик исчерпан (для ICN в 12 байт это 2³² блоков, около 64
ГиБ), `XORKeyStream` паникует значением `ErrCounterExhausted`, а не повторяет
гамму. Если сообщения могут быть такой длины, берите ICN короче.

Режимы с перешифровкой ключа (ACPKM, ACPKM-Master) затирают ключевое
расписание созданных ими самих шифров секций, как только переходят к
следующей секции; AEAD дополнительно затирают всё выведенное по окончании
каждого `Seal`/`Open` (OMAC - при смене секции и в `Reset`), а временные
буферы MGM, GCM и CMAC зануляются после использования. Поэтому
`NewBlock`/`newBlock` должен возвращать **новый** шифр при каждом вызове. Это best-effort: Go не гарантирует, что
копии значений не остались в стеке или у GC, а шифр, который вы создали сами
и передали в режим, затирать некому.

Потоки `cipher.Stream` и объекты `cipher.AEAD` не безопасны для
одновременного использования: для каждого сообщения создавайте новый
экземпляр.

## Как устроено

### Табличный шифр

Раунд шифрования `LSX` выполняется через таблицы: преобразования S и L
заранее сведены в 16 таблиц по 256 записей (по одной на позицию байта).
Для расшифрования используются две таблицы, а L⁻¹ заранее применяется к
раундовым ключам. Всего три таблицы, около 192 КиБ. Строятся один раз при
первом вызове `NewCipher` (`sync.Once`).

### Безтабличный шифр

S-блок задан логической схемой `bsSBox` (`bitslice_gen.go`): все 16 байт блока
раскладываются в восемь битовых плоскостей по 16 дорожек и подставляются
одновременно. Линейное преобразование L - это умножение на
двоичную матрицу 128×128; строки выбираются маской, а не по секретному
индексу. Ни одна таблица не индексируется ключом или открытым текстом.

Когда блоков несколько, безтабличные «Кузнечик» (от 10 блоков) и «Магма» (от 14 блоков)
считают их битовыми срезами: до 64 блоков разворачиваются в плоскости по
`uint64`, S-блоки и L вычисляются логическими операциями (`bitslice_gen.go`,
генератор `tools/genbitslice`). На одном ядре Xeon 2,1 ГГц это около 57 МБ/с у
«Кузнечика» и 123 МБ/с у «Магмы» на самом шифре, 45 и 98 МБ/с в CTR.

Ускоряются ECB, CTR, MGM, расшифрование CBC и CFB (s = n), CTR-ACPKM и
параллельные пути режимов с секциями. Режимы, где следующий блок зависит от
предыдущего (зашифрование CBC и CFB, OFB, имитовставка), а также
последовательные GCM-ACPKM и расшифрование Master-режимов считаются
поблочно: «Магма» - около 28 МБ/с, «Кузнечик» - около 8 МБ/с.

### Режимы

- **CTR** - счётчик `ICN || 0^c`, инкрементируется только младшие `c` бит.
- **CTR-ACPKM** - CTR, в котором ключ секции обновляется преобразованием
  ACPKM: `K' = MSB_k(E_K(D_1) | ... | E_K(D_J))`, где `D` - публичная
  константа `80 81 ... ff` (RFC 8645).
- **MGM** - аутентифицированное шифрование с счётчиками `Y_i` (инкремент
  правой половины) и `Z_i` (инкремент левой половины), умножением в
  GF(2¹²⁸) по модулю `w^128 + w^7 + w^2 + w + 1` (для 64-битного блока -
  в GF(2⁶⁴) по модулю `w^64 + w^4 + w^3 + w + 1`) и тегом
  `MSB_S(E_K(sum))` (RFC 9058).
- **GCM-ACPKM** - GCM, в котором ключ обновляется через ACPKM на границах
  секций; аутентификация - GHASH в GF(2¹²⁸) (RFC 8645).
- **MAC** - OMAC1/CMAC: цепочка CBC с подключами `K1`/`K2`, полученными
  сдвигом в GF(2^n) (RFC 4493).
- **Многоблочная обработка** - табличные шифры реализуют внутренний интерфейс
  `batchCipher` («Кузнечик» - два блока за шаг, «Магма» - четыре). ECB, CTR,
  расшифрование CBC и MGM пользуются им через `encryptBlocks`/`decryptBlocks`;
  шифры без такого интерфейса (в том числе чужие `cipher.Block`) идут по одному
  блоку.
- **Параллельные режимы** делят вход на куски по границам блоков. CTR и MGM
  начинают каждый кусок с собственного значения счётчика (`addCounter`), CBC -
  с копии предшествующих блоков шифртекста, снятой до записи (поэтому
  работает и на месте), частичные суммы тега MGM складываются XOR. Если
  счётчик CTR в этом вызове мог бы переполниться, блоки идут по одному, и
  поведение (в том числе `ErrCounterExhausted`) не отличается от
  последовательного. Паника в рабочей горутине передаётся вызывающей.
- **Секретные счётчики.** В MGM счётчики Y и Z получены шифрованием nonce на
  ключе, поэтому они увеличиваются функциями `incCounterCT` и `addCounterCT`,
  которые всегда обходят все байты. В CTR и GCM счётчик открыт, там быстрые
  `incCounter` и `addCounter`.
- **ECB, CBC, CFB, OFB** - режимы ГОСТ Р 34.13-2015; в CBC/CFB/OFB
  используется регистр сдвига, поэтому IV может задавать несколько его
  блоков.

Порядок байтов как в стандарте и RFC: нулевой байт блока это a₁₅, старший.
Ключ и тестовые векторы из RFC можно подставлять как есть.

## Проверка

Тесты сверяются с RFC 7801 (с учётом verified errata):

- S-блок и обратный S-блок;
- преобразования S, R, L (раздел 5.1-5.3);
- константы C₁...C₈ и все десять раундовых ключей (5.4);
- шифрование и расшифрование с проверкой каждого промежуточного состояния
  (5.5, 5.6).

Для безтабличного варианта отдельно проверяются S-блок, L, L⁻¹, умножение
в GF(2⁸), раундовые ключи и совпадение с эталонной реализацией на случайных
ключах и блоках.

«Магма» (`magma_test.go`): приложение А.2 ГОСТ Р 34.12-2015 (преобразования t
и g, 32 итерационных ключа, 31 промежуточное состояние шифрования и
расшифрования, шифртекст); сравнение обоих вариантов между собой и с
независимой реализацией по тексту стандарта на случайных ключах и блоках;
размеры ключа и буферов, работа на месте, обнуление ключа, конкурентное
использование; `FuzzMagmaRoundTrip`. Режимы поверх «Магмы» проверены в
разделах «Внешняя сверка» и «Официальные векторы».

Многоблочные и параллельные режимы (`batch_test.go`, `parallel_test.go`)
сверяются с эталоном на одиночных `Encrypt`/`Decrypt` для всех четырёх шифров,
0...1031 блока, нескольких значений `workers`, при дроблении на куски нечётного
размера, на месте и за несколько вызовов. Отдельно проверяются границы
счётчика, переход на поблочный путь у переполнения счётчика CTR, передача
паники из рабочей горутины и ошибки конструкторов. Параллельные тесты
прогоняются с `-race`.

Режимы проверяются по векторам:

- CTR-ACPKM - RFC 8645, приложение A.2.1 (пример с AES-256), включая
  промежуточные ключи K², K³, K⁴;
- GCM-ACPKM - пример с AES-128 и нулевым ключом (шифрование через границу
  секции), включая GHASH и K²;
- MGM - RFC 9058, приложение A.1.1 и A.1.2, включая промежуточные значения
  `Y_i`, `H_i` и суммы;
- MAC - RFC 4493 (AES-128) и тестовый пример ГОСТ Р 34.13-2015 для
  «Кузнечика», включая подключи `K1`, `K2`;
- ACPKM-Master (CTR, GCM, CBC, CFB, OMAC) - RFC 8645, приложение A.2.2
  (AES-256 и AES-192; ключевой материал и результаты всех пяти режимов,
  `rfc8645_master_test.go`). Дополнительно - векторы из
  `master_vectors_test.go`, сгенерированные независимым эталоном на Python
  (`testdata/gen_master_vectors.py`, по тексту RFC 8645, раздел 6.3, на пакете
  `cryptography`): AES-256, AES-128 и 3DES (блок 64 бита), сообщения разной
  длины, включая неполные блоки и пересечение границ секций и смен
  мастер-ключа;
- ECB, CBC, CFB, OFB - приложение A ГОСТ Р 34.13-2015 для «Кузнечика»;
- CFB и OFB «Магмы» - официальные векторы A.2.3 и A.2.5, случайные ключи, IV
  и сообщения против независимых `refCFB`/`refOFB` (`magma_feedback_test.go`) и
  96 векторов сторонней реализации `gostcrypto` 1.2.5
  (`magma_feedback_vectors_test.go`, генератор
  `testdata/gen_magma_feedback_vectors.py`);
- CTR - сравнение с независимой эталонной реализацией и с `crypto/cipher`;
- CBC, CFB, OFB - дополнительно сравнение с `crypto/cipher` на AES и DES.

Кроме векторов, в тестах есть отдельная реализация «по тексту стандарта»
(без таблиц, другой алгоритм умножения в GF(2⁸)), с которой сравниваются
результаты на случайных ключах и блоках. Плюс проверки GCM/CTR/CBC,
граничных случаев буферов, конкурентного первого вызова, подмены тегов и
fuzz-тест.

### Внешняя сверка

Режимы сверялись с независимыми реализациями на случайных данных:

- **«Кузнечик» и gost-engine 3.0.2 (OpenSSL 3.0.13)**, один раз, вне тестов
  репозитория: ECB, CBC, CFB, OFB и CTR на случайных ключах и данных, включая
  неполные последние блоки; CTR-ACPKM (секция 4096 байт, 40 000 байт, около
  10 смен ключа; при других размерах секции результат не совпадает); OMAC
  (`kuznyechik-mac`, сообщения 0...139 байт); MGM (`kuznyechik-mgm`, 200
  случаев); `NewCipherConstantTime` в ECB. MGM для 64-битного блока
  (`magma-mgm`, 150 случаев) сверялся с отдельной реализацией «Магмы».
- **GCM-ACPKM** сверялся с независимой реализацией на Python по тексту RFC 8645,
  раздел 6.2.3 (120 случаев, nonce 8...12 байт, секции 16...4096 байт): в
  gost-engine такого режима нет. Эта сверка тоже вне тестов репозитория.
- **«Магма» и gost-engine**, `gostengine_test.go` (входит в тесты, включается
  переменной окружения): ECB и CBC (1...40 блоков, оба варианта шифра), CTR
  (1...1500 байт, 32-битные nonce и счётчик, как в gost-engine; в том числе
  `NewCTRParallel`), CTR-ACPKM (секция 1024 байта подбирается по первому
  сообщению и должна совпасть на остальных), OMAC (`magma-mac`, сообщения
  0...149 байт, метка 8 и 4 байта), MGM (`magma-mgm`, 150 случаев, nonce 8
  байт, в том числе `NewMGMParallel`; через программу на C
  `testdata/mgm_engine_helper.c`). У gost-engine нет «Магмы» в OFB и CFB; эти
  режимы сверены со сторонней реализацией `gostcrypto` 1.2.5
  (`magma_feedback_vectors_test.go`) и с независимыми `refCFB`/`refOFB` на
  случайных данных (`magma_feedback_test.go`).

```sh
apt install openssl libengine-gost-openssl gcc libssl-dev   # Debian, Ubuntu
KUZNEC_GOST_ENGINE=1 go test -run GostEngine -v
```

`KUZNEC_OSSL_MODULES` задаёт каталог с `gostprov.so`, если он не найден
автоматически. Без `KUZNEC_GOST_ENGINE` тесты пропускаются. При
`KUZNEC_GOST_ENGINE=1` пропускаются и тесты, для которых нет окружения
(нет openssl, `gostprov.so` или gcc); при `KUZNEC_GOST_ENGINE=require` это
ошибка, так её запускают шаблоны CI, чтобы CI не был зелёным без сверки. Провайдер `gostprov.so` входит в gost-engine 3.x; если
`find / -name gostprov.so` ничего не находит, пакет `libengine-gost-openssl`
вашего дистрибутива старше или не установлен.

### Официальные векторы «Магмы»

`magma_vectors_test.go`: ГОСТ Р 34.13-2015, приложение А.2 (ECB, CTR, OFB, CBC с
m = 3n, CFB с m = 2n, MAC с s = 32) и RFC 9058, приложение А.2 (MGM, два
примера). Каждый вектор проходит через табличную и безтабличную реализации,
общий путь по одному блоку и, где есть, параллельный конструктор с
принудительно включённым параллелизмом; расшифрование и открытие проверяются в
обратную сторону.

CFB и OFB «Магмы» дополнительно проверяются по векторам сторонней реализации
`gostcrypto` 1.2.5 (`magma_feedback_vectors_test.go`): 96 векторов (два ключа,
IV длиной 1, 2 и 3 блока, сообщения длиной 0...40 байт, включая неполные
блоки), каждый - через табличную и безтабличную реализации и общий путь.
Генератор `testdata/gen_magma_feedback_vectors.py` перед генерацией проверяет,
что `gostcrypto` воспроизводит официальные векторы A.2.3 и A.2.5 с регистром
m = 2n. `TestMagmaFeedbackModesReference` сверяет CFB и OFB с независимыми
`refCFB`/`refOFB` на случайных ключах, IV и сообщениях, а
`TestMagmaFeedbackSplitAndInPlace` проверяет дробление входа и работу на месте.

### Постоянство времени: valgrind (ctgrind)

`tools/ctcheck` помечает секретные байты (ключ, блок, сообщение,
ассоциированные данные) в Valgrind Memcheck как «неопределённые». Memcheck
отслеживает неопределённость по каждой инструкции и сообщает о ветвлении или
условной пересылке, зависящих от секрета, и об обращении к памяти по адресу,
зависящему от секрета: это ровно те два способа утечки по времени (поток
управления и обращения к таблицам). Код без отчётов постоянен в этом смысле
при любом секрете, а не только для проверенных входов. Пометка делается
клиентским запросом Valgrind из Go-ассемблера (`valgrind_amd64.s`,
`valgrind_arm64.s`).

```sh
sh tools/ctcheck/run.sh                  # вся матрица, около двух минут
sh tools/ctcheck/run.sh magma-ct mgm     # одна проверка, подробно
sh tools/ctcheck/matrix.sh               # все установленные версии Go
GO=/usr/lib/go-1.23/bin/go sh tools/ctcheck/run.sh   # одна выбранная версия
```

Параллельные цели изредка дают ложные находки: так один раз сработала
`kuznechik-ct ctr-par`. Поэтому при находке параллельная цель запускается ещё
дважды, и ошибка засчитывается, только если находка повторилась; иначе
печатается предупреждение, а отчёт остаётся в выводе. Настоящая зависимость от
секрета заложена в машинном коде и повторяется. Последовательные цели не
перезапускаются. Для того случая сняты трассы команд и адресов (`valgrind
--tool=lackey`, Go 1.23.1, amd64): при разных секретах они совпадали с точностью
до разброса, который даёт и один и тот же секрет. Что именно увидел Memcheck, не
установлено.

Нужны Linux (под Windows - WSL2), valgrind 3.19 или новее (проверено на 3.19.0 и 3.22.0), python3 и Go;
проверено на amd64 (на arm64 клиентский запрос написан и собирается, но не
запускался). Go-рантайм под Valgrind сам порождает «неинициализированные»
значения и ложные «чтения ниже указателя стека», поэтому каждая проверка
выполняется дважды, с пометкой секрета и без неё, а находкой считается ошибка
вида `UninitCondition` или `UninitValue`, которой нет в прогоне без пометки, в
стеке которой есть функция пакета и самый внутренний кадр которой не в
`runtime`. Исход, который функция возвращает вызывающей стороне, рассекречивается
комментарием `ctcheck:public` в исходнике.

Результаты (68 проверок, все как ожидалось на каждой из шести версий Go):

| Что | Результат |
|---|---|
| `NewCipherConstantTime`, `NewMagmaConstantTime`: `Encrypt`, `Decrypt`, развёртывание ключа, секретные ключ и блок вместе | чисто |
| ECB, CBC (оба направления), CFB (оба), OFB, CTR, MAC, MGM поверх них, при секретных ключе и сообщении | чисто |
| параллельные пути с горутинами: `NewECBEncrypterParallel`, `NewCBCDecrypterParallel`, `NewCTRParallel`, `NewMGMParallel` на 32 КиБ секретных данных | чисто |
| `Open` у MGM и GCM-ACPKM | чисто, кроме одной строки исхода проверки тега (`ctcheck:public`) |
| ACPKM: преобразование ключа, CTR-ACPKM, GCM-ACPKM | чисто |
| ACPKM-Master: CTR, CBC, CFB, OMAC, GCM | чисто |
| `UnpadISO7816` | чисто, кроме двух строк исхода с `ctcheck:public` (верно ли дополнение и его длина) |
| `NewCipher` (табличный «Кузнечик») | утечка: `(*table).lookup`, `kuznec.go:223`, `:228`, в параллельных путях ещё `lookup2` |
| `NewMagma` (табличная «Магма») | утечка: `magmaT`, `magma.go:97-99`, в том числе в `NewMGMParallel`; развёртывание ключа чисто (таблиц нет) |

Утечки табличных шифров - контроль метода: он видит их и внутри горутин.
Чувствительность проверена мутациями: S-блок через таблицу и вызов под ветвью
по секретному полубайту ловятся.

Версии Go: 1.21.9, 1.22.2, 1.23.1, 1.24.13, 1.25.14 и 1.26.8 (пакеты
Ubuntu 24.04, valgrind 3.22.0, amd64). Те же 68 проверок подтверждены на
физической машине (Intel Xeon E3-1270 V2, Linux 6.1, Go 1.25.1, valgrind
3.19.0, amd64): `tools/ci.sh` проходит целиком, включая сборку под arm64 и
тесты с `-race`. Новая версия компилятора может сгенерировать другой код,
поэтому проверку нужно повторять на каждой версии (`tools/ctcheck/matrix.sh`,
шаблоны CI в каталоге `ci/`).

Найдено и исправлено: в MGM счётчики Y и Z секретны (шифрование nonce на
ключе), а `incCounter`/`addCounter` выходили из цикла на первом байте без
переноса. Теперь для них `incCounterCT`/`addCounterCT`; стоимость около 7%
скорости MGM «Магмы».

Не покрыто: запуск на arm64 и микроархитектурные каналы (SMT, общие буферы).
Маркер `ctcheck:public` допустим только там, где значение возвращается
вызывающей стороне.

### Постоянство времени: измерение

`timing_test.go` - статистический тест в духе dudect: два класса входов
(фиксированный и случайный) подаются в одну функцию в случайном порядке, времена
сравниваются t-критерием Уэлча, по срезам 100%, 99%, 95% и 90% берётся
наибольший |t|; |t| > 10 - утечка, > 4,5 - подозрительно. Мишень, превысившая
порог, измеряется заново, и тест падает, только если превышены обе серии.
Мишени: `Encrypt`/`Decrypt` безтабличных шифров (по данным), развёртывание ключа
(по ключу), `UnpadISO7816` (длина дополнения у верного блока, содержимое у
неверного). Табличные шифры измеряются как положительный контроль и не
влияют на результат.

```sh
sh tools/timing.sh                       # три прогона по 300000 выборок (CPU=3 закрепляет на ядре)
KUZNEC_TIMING=1 go test -run TimingLeak -v -timeout 30m
```

```powershell
$env:KUZNEC_TIMING=1; $env:KUZNEC_TIMING_N=300000
go test -count=1 -run TimingLeak -v -timeout 60m
```

`KUZNEC_TIMING_N` - число выборок (по умолчанию 100000), `KUZNEC_TIMING_T` -
порог |t| (по умолчанию 10). Измерение нужно запускать на тихой машине: на
виртуальной или загруженной оно шумит; подготовка описана в заголовке
`tools/timing.sh`, скрипт печатает модель процессора и режим частоты.

Результаты на физической машине (Intel Xeon E3-1270 V2 3,5 ГГц, 8 потоков,
Linux 6.1, governor `schedutil`, без виртуализации, Go 1.25.1): две сессии по три
прогона по 300 тысяч выборок на безтабличную мишень, без закрепления на ядре.
В таблице диапазон \|t\| за все шесть прогонов:

| Мишень | \|t\| за шесть прогонов | Вывод |
|---|---|---|
| контроль: арифметика, не зависящая от входа | 0,6-2,8 | шум стенда |
| `kuznechik-ct`: Encrypt, Decrypt, ключ | 0,6-2,6 | утечки нет |
| `magma-ct`: Decrypt, ключ | 0,2-2,7 | утечки нет |
| `magma-ct`: Encrypt | 0,5-2,5, один выброс 13,0 (повтор 7,2) | утечки нет |
| `UnpadISO7816`, верный блок (длина дополнения) | 0,9-2,2, один выброс 18,7 (повтор 3,5) | утечки нет |
| `UnpadISO7816`, неверный блок (содержимое) | 0,5-2,1 | утечки нет |
| табличный «Кузнечик»: Encrypt, Decrypt, ключ | 8-426 | утечка видна (контроль) |
| табличная «Магма»: Decrypt | 6,9-18,9, выше 4,5 во всех шести | утечка видна |
| табличная «Магма»: Encrypt | 0,6-13,5, выше 4,5 в четырёх из шести | видна не всегда |
| табличная «Магма»: ключ | 1,0-2,1 | утечки нет: в развёртывании ключа нет таблиц |

Два выброса безтабличных мишеней (13,0 и 18,7) были в первом прогоне первой
сессии; при повторном измерении они упали до 7,2 и 3,5, а в остальных пяти
прогонах этих мишеней их нет. Устойчивой утечки нет: она повторялась бы в
каждом прогоне, как у `Decrypt` табличной «Магмы», а valgrind на этих участках
ничего не находит. Частота ядра при `schedutil` не зафиксирована, поэтому для
вердикта запускайте `CPU=2 sh tools/timing.sh` с governor `performance`. На
виртуальной машине табличная «Магма» (таблицы 4 КиБ помещаются в L1) не видна
вовсе, а на физической `Decrypt` виден всегда, `Encrypt` не всегда, поэтому
основной способ для неё и для режимов: valgrind.

### Fuzz и покрытие

`FuzzParallelModes` (`fuzz_parallel_test.go`) сравнивает ECB, CTR,
расшифрование CBC (IV из 1...3 блоков, два вызова, второй на месте) и MGM
параллельных и пакетных путей с вычислением по одному блоку для произвольных
ключей, данных, длин, числа горутин и мест разбиения вызова.

```sh
go test ./...
go test -race ./...
go test -run '^$' -bench . ./...
go test -run '^$' -fuzz FuzzRoundTrip -fuzztime 30s
go test -run '^$' -fuzz FuzzConstantTimeRoundTrip -fuzztime 30s
go test -run '^$' -fuzz FuzzMagmaRoundTrip -fuzztime 30s
go test -run '^$' -fuzz FuzzParallelModes -fuzztime 30s
go test -count=1 -coverprofile=cover.out ./... && go tool cover -func=cover.out
go tool cover -html=cover.out         # отчёт в браузере
```

Покрытие операторов полным набором (`go test ./...`, около 42 с, без тестов,
включаемых переменными окружения): **99,0%**. Непокрыты только защитные ветви:
повторная проверка размера секции в `NewGCMACPKMMaster`, `newCBCMaster` и
`newCFBMaster` (её уже выполняет `MasterConfig.check`) и недостижимые ошибки
`kdf.next()` и `newCTRACPKMStream` в `newMasterKDF`. Остальной код, включая
шифры, режимы и достижимые ветви ошибок конструкторов, покрыт полностью.

### CI

`tools/ci.sh` выполняет проверки для CI: формат, `go vet`, тесты с `-race` и
проверку valgrind; `tools/ci.sh full` добавляет сверку с gost-engine (без окружения
печатает «ПРОПУЩЕНА»; `REQUIRE_ENGINE=1` делает это ошибкой) и тест
времени (последний - только на выделенном раннере). Шаблоны в каталоге `ci/`:

- `ci/gitlab-ci.yml` - GitLab CI;
- `ci/github-actions.yml` - GitHub Actions и Gitea Actions.

В обоих: формат, `go vet`, тесты с `-race` и проверка valgrind на каждой из
шести версий Go (1.21-1.26), сверка с gost-engine и замер времени на
выделенном раннере (GitLab: по расписанию, тег `dedicated`; GitHub: вручную).
Окружение шаблонов совпадает с тем, в котором проверялась матрица: Ubuntu
24.04, Go из пакетов `golang-<версия>-go`.

Если своих машин нет, а gost-engine локально негде поставить, достаточно
`ci/github-actions.yml`: скопируйте его в `.github/workflows/ci.yml`. Все
задания, кроме `timing`, идут на раннерах, которые предоставляет GitHub (для
публичного репозитория бесплатно), в том числе сверка с gost-engine; задание
`timing` нужно запускать только при наличии выделенного раннера. Синтаксис
YAML проверен, а те же шаги выполнены в Ubuntu 24.04; на самом GitHub и GitLab
шаблоны не запускались.

### Материалы для сертификации

В каталоге [`certification/`](certification/README.md) собраны описание состава
и происхождения кода, отчёт о покрытии с машинным профилем и результаты
проверок. Сертификации у пакета нет: материалы не являются заключением ФСБ
России и не заменяют оценку соответствия.

## Производительность

На одном ядре x86-64 (машина разработки, цифры ориентировочные):

```text
BenchmarkNewCipher             ~1.0 µs/op
BenchmarkEncrypt               ~179 ns/op   ~90 MB/s
BenchmarkDecrypt               ~193 ns/op   ~83 MB/s
BenchmarkEncryptConstantTime   ~11.8 µs/op  ~1.4 MB/s
BenchmarkDecryptConstantTime   ~11.7 µs/op  ~1.4 MB/s
BenchmarkMagmaEncrypt          ~160 ns/op   ~50 MB/s
BenchmarkMagmaEncryptConstantTime ~10.7 µs/op ~0.75 MB/s
BenchmarkGCMSeal1K             ~22 µs/op    ~46 MB/s
BenchmarkCTRACPKM1K            ~64 µs/op    ~16 MB/s
BenchmarkMGMSeal1K             ~44 µs/op    ~23 MB/s
BenchmarkECB1K                 ~11 µs/op    ~90 MB/s
BenchmarkCBC1K                 ~14 µs/op    ~75 MB/s
BenchmarkCFB1K                 ~14 µs/op    ~72 MB/s
BenchmarkOFB1K                 ~13 µs/op    ~77 MB/s
BenchmarkMAC1K                 ~18 µs/op    ~57 MB/s
BenchmarkGCMACPKMSeal1K        ~73 µs/op    ~14 MB/s
```

Режимы на 1 МиБ, одно ядро (облачная машина, `BenchmarkMode`):

```text
                      блок за раз   пакетно
Кузнечик ECB            ~83 MB/s    ~123 MB/s   (по 2 блока)
Кузнечик CTR            ~81 MB/s    ~110 MB/s
Кузнечик MGM Seal       ~29 MB/s     ~35 MB/s
Магма    ECB            ~78 MB/s    ~198 MB/s   (по 4 блока)
```

«Магма» чередует четыре блока (она работает на 32-битных словах, и все они
помещаются в регистры), «Кузнечик» - два: четыре уже не помещаются. Выигрыш
зависит от процессора: на Ryzen 5 4600H пакетная обработка даёт у «Кузнечика»
около +35...50%, у «Магмы» на двух блоках +43% (с четырьмя блоками на этой
машине не измерялось).

MGM после выравнивания порогов (`-bench 'Threshold/.*/MGM'`, тот же
процессор), `auto` относительно `sequential`:

```text
16 КиБ                -cpu 2      -cpu 4      -cpu 8
kuznechik            1,1-1,2x    1,5-1,9x    2,8-2,9x
kuznechik-ct            1,6x        2,5x    3,5x
magma-ct                1,0x    1,7-1,8x    2,5x
```

Замедления нет ни на одном размере; у `magma-ct` на 2 потоках разница не
больше 3%. На 1 МиБ при `-cpu 8` ускорение 3,7-4,8 раза.

Режимы с секциями и расшифрование CFB (`BenchmarkSectionModes`, Xeon E3-1270
V2, 4 ядра, 8 потоков, секция 4096 байт, `-cpu 8`), МБ/с:

```text
                  32 КиБ seq -> auto     1 МиБ seq -> auto
CTR-ACPKM            69 -> 130              72 -> 210
GCM-ACPKM            29 ->  66              30 -> 109
CTR-Master           71 -> 134              70 -> 231
GCM-Master           28 ->  65              29 -> 108
CBC-Master-dec       58 -> 123              66 -> 224
CFB-Master-dec       69 -> 138              76 -> 249
CFB-dec              78 -> 144              75 -> 328
```

На 1 МиБ `auto` быстрее `sequential` в 2,9-4,4 раза, на 32 КиБ - в 1,8-2,3
раза. Переход последовательных режимов на пакетное шифрование ускорил их на
этой машине в 1,25-1,8 раза. GCM упирается в GHASH и после 4 потоков почти не растёт.

Длина секции (CTR-ACPKM, 1 МиБ, МБ/с, `sequential` -> `auto`):

```text
section     -cpu 2        -cpu 4        -cpu 8
  512      51 ->  48     56 ->  51     55 -> 105
 1024      64 ->  79     60 ->  86     58 -> 156
 2048      64 -> 108     66 -> 156     69 -> 201
```

При секциях короче 1024 байт данные между горутинами не делятся. Значения
между 512 и 1024 не измерялись.

Масштабирование по ядрам, 16 МиБ, AMD Ryzen 5 4600H (6 ядер, 12 потоков),
`BenchmarkParallel`, МБ/с:

```text
                     workers=1    2      4      8     auto(12)   ускорение
Кузнечик ECB            130      253    455    604     736       5,7x
Кузнечик CBC-dec        109      221    409    541     672       6,2x
Кузнечик CTR            116      223    392    508     616       5,3x
Кузнечик MGM Seal        34       64    113    143     182       5,3x
Магма    ECB             88      171    315    543     636       7,2x
Магма    CBC-dec         86      171    320    536     709       8,2x
Магма    CTR             83      161    306    484     661       8,0x
Магма    MGM Seal        30       56     98    145     183       6,1x
```

Рост почти линейный до числа физических ядер; потоки SMT добавляют ещё
30-50%. У «Магмы» ускорение выше, потому что её последовательный вариант
хуже загружает ядро.

Порог параллелизма (`BenchmarkThreshold`, Xeon E3-1270 V2, 4 ядра, 8 потоков).
Замеры при порогах 8 КиБ (ECB, CBC-dec, CTR) и 2 КиБ (MGM) на горутину
показали, где запуск горутин не окупается:

- ECB, CBC-dec, CTR: на 16 КиБ `auto` медленнее `sequential` на 5-35%, на
  32 КиБ быстрее в 1,3-2,1 раза;
- MGM: на 4 и 8 КиБ медленнее до 2,2 раза (кроме 8 КиБ Seal при `-cpu 4`, где
  разница в пределах 10%), на 16 КиБ быстрее в 1,25-1,75 раза;
- на 1 МиБ при восьми потоках ускорение около 4 раз.

Отсюда размеры, с которых включаются горутины: 32 КиБ и 16 КиБ соответственно.
У безтабличного «Кузнечика» на 16 КиБ ускорение 1,5-3,6 раза (ECB, CBC-dec,
CTR, MGM), замедления нет нигде. `-bench 'Grain/'`, временно опускающий пороги,
показал: на 8 КиБ горутины ускоряют его в 1,1-2,0 раза, на 4 КиБ замедляют.
Поэтому для него порог включения - 8 КиБ.

Безтабличная «Магма» (`-bench 'Grain/magma-ct'`) втрое быстрее, и горутины
окупаются позже: на 8 и 16 КиБ при `-cpu 2` ECB, CBC и CTR замедлялись (на 16
КиБ на 33-37%), хотя на 4 и 8 потоках 16 КиБ давали 1,2-2 раза. Порог для неё -
32 КиБ (на 32 КиБ ECB, CBC и CTR быстрее в 1,2-2,4 раза), для MGM поверх неё
- 16 КиБ (там на 16 КиБ при 2 потоках разница не больше 7%, а на
4 и 8 потоках ускорение 1,7-2,6 раза).

### Бенчмарки

Набор в `bench_test.go`. Имена иерархические, поэтому запускать можно любую
часть:

```bash
go test -run '^$' -bench 'Block/' -benchmem              # один блок: Encrypt, Decrypt
go test -run '^$' -bench 'KeySetup'                      # развёртывание ключа
go test -run '^$' -bench 'Batch/'                        # блок за раз и пакетно
go test -run '^$' -bench 'Mode/kuznechik/CTR'            # режим на 64 Б, 1, 64 КиБ, 1 МиБ
go test -run '^$' -bench 'Parallel/' -cpu 1,2,4,8        # масштабирование по ядрам, 16 МиБ
go test -run '^$' -bench 'Threshold/'                    # с какого размера окупаются горутины
```

- `Block`, `KeySetup` - сам шифр: «Кузнечик», «Магма» и безтабличные варианты.
- `Batch` - одиночные вызовы `Encrypt` против пакетной обработки 64 блоков.
  Строки `single` - скорость до чередования блоков.
- `Mode` - ECB, CBC, CFB, OFB, CTR, MAC и MGM (`MGM-seal`, `MGM-open`)
  на коротких и длинных сообщениях с `-benchmem`. У безтабличных шифров
  данных в 64 раза меньше, иначе прогон длится минуты.
- `Parallel` - параллельные конструкторы на 16 МиБ при `workers=1, 2, 4, 8, auto`.
  `auto` следует за `GOMAXPROCS`, который задаёт флаг `-cpu`; так видно, как
  скорость растёт с числом ядер.
- `Threshold` - последовательный и автоматический параллельный режим на
  сообщениях от 4 КиБ до 1 МиБ. Показывает, где горутины начинают окупаться
  (пороги - в `batch.go`). На одном ядре обе строки совпадают.

Сравнение двух ревизий:

```bash
go test -run '^$' -bench . -count 10 > old.txt   # затем меняете код
go test -run '^$' -bench . -count 10 > new.txt
benchstat old.txt new.txt                        # golang.org/x/perf/cmd/benchstat
```

### Проверка регрессий

`tools/benchcheck.sh` сравнивает рабочий код с базовой ревизией на наборе
`BenchmarkCI` (`bench_ci_test.go`: один поток, только публичный API), прогоняя
обе по очереди. `benchstat` печатает отчёт, а `tools/benchgate` завершает
проверку с ошибкой, если:

- скорость упала больше чем на 10% и разница статистически значима;
- число выделений памяти выросло хотя бы на одно и больше чем на 5%;
- выделяемый объём вырос больше чем на 10% и 64 байта.

```bash
go install golang.org/x/perf/cmd/benchstat@v0.0.0-20261117185222-4febdb082b2c
sh tools/benchcheck.sh origin/main        # или BASE_DIR=../old sh tools/benchcheck.sh
```

`COUNT`, `BENCHTIME` и `MAX_SLOWDOWN` меняют число прогонов, их длительность и
допуск. Параллельные режимы в набор не входят: на общих раннерах они слишком
шумят. В CI проверка идёт только для pull request.

Тест `TestModesDoNotAllocate` следит, чтобы ECB, CBC-расшифрование и CTR не
выделяли память на повторных вызовах.

Аллокаций на блок у блочного шифра нет. Безтабличный вариант заметно
медленнее - это плата за независимый от данных доступ к памяти.

Бенчмарки `CTRACPKM1K` и `GCMACPKMSeal1K` используют секцию 32 байта, то
есть смену ключа каждые два блока. Это наихудший случай. На секции 4096
байт (`BenchmarkCTRACPKMSection4096_64K`, `BenchmarkGCMACPKMSection4096_64K`)
CTR-ACPKM работает почти так же быстро, как обычный CTR, и примерно в
четыре раза быстрее, чем при секции 32 байта; GCM-ACPKM - примерно в
2-3 раза быстрее.

## Ограничения

- `NewCipher` табличный: индексы таблиц зависят от секретных данных,
  поэтому он не защищён от атак по времени и кэшу. Для случаев, где это
  важно, используйте `NewCipherConstantTime`.
- `NewCipherConstantTime` существенно медленнее табличного варианта.
- `NewMagma` тоже табличный (байтовые таблицы S-блоков индексируются секретными
  данными); для атак по кэшу есть `NewMagmaConstantTime`.
- `NewCTRACPKM`, `NewGCMACPKM` и их `*Master`-варианты по умолчанию строятся
  на табличном «Кузнечике»; для «Магмы» и безтабличных шифров вызывайте
  конструкторы `*With` (GCM-ACPKM - для 128- и 256-битных шифров).
- Режимы ECB и CBC не добавляют дополнение: вызывающий код должен сам
  привести длину к кратному размеру блока (`PadZero`, `PadISO7816` или
  `PadAuto`). ECB не следует использовать для данных длиннее одного блока.
- GCM-ACPKM, как и любой AEAD,
  требует уникального nonce для каждого сообщения при одном ключе.
- Из внешних механизмов RFC 8645 официальным вектором проверен только
  `ExtParallelC`; `ExtSerialC`, `ExtParallelH` и `ExtSerialH` сверены с
  независимой реализацией на Python. Дерево ключей проверено по формулам RFC;
  с настоящим «Стрибогом» оно не запускалось.
- Режимы с блоком 256 бит (GCM-ACPKM, GCM-ACPKM-Master, OMAC-ACPKM-Master)
  работают только с чужим шифром: ни ГОСТ, ни этот пакет 256-битного шифра не
  содержат. Для них нет официальных векторов; они сверены с независимой
  реализацией на Python. Порядок бит в GF(2^256) взят по аналогии с GCM, как
  сказано в RFC; с другими реализациями совместимость не проверялась. GHASH
  для 256 бит не распараллелен.
- Параметры `s` стандарта задаются только целыми байтами, как и длина
  имитовставки.
- Режимы ACPKM-Master (CTR, CBC, CFB, OMAC) ограничивают длину сообщения по
  RFC 8645, раздел 6.3.1: суммарный ключевой материал не больше
  n·2^(n/2−1) бит, то есть половина пространства счётчика генератора ключей.
  При превышении `panic(ErrMessageTooLong)`; для «Кузнечика» граница
  недостижима, для «Магмы» это 2^29 секций (при ключе 256 бит). Граница
  данных у CTR-Master (n·2^c бит) по-прежнему даёт `ErrCounterExhausted`;
  GCM-ACPKM-Master проверяет длину строже RFC (2^(c−1)−2 блоков).
- Постоянное время в `NewCipherConstantTime` и `NewMagmaConstantTime`, включая
  параллельные режимы и ACPKM, подтверждено valgrind (список версий и проверок -
  в разделе «Постоянство времени: valgrind (ctgrind)») и тестом времени, но это
  не доказательство: Go формально постоянного времени не гарантирует, код
  другой версии компилятора может отличаться, arm64 не проверялся.
- Сертификации у пакета нет; материалы для подготовки - в
  [`certification/`](certification/README.md).

## План развития

Только то, что ещё не сделано.

### Скорость

- [ ] Умножение в GF(2ⁿ) для MGM и GCM: сейчас оно побитовое и занимает основное
  время MGM (около 34 МБ/с против 130 МБ/с у ECB). Множитель H_i секретен,
  поэтому таблицы, индексируемые им, недопустимы: нужны окна или битовые срезы
  без обращений к памяти по секретным индексам.
- [ ] Безтабличный «Кузнечик» на одиночном блоке (около 8 МБ/с): S и L занимают
  примерно поровну. Заметный дальнейший выигрыш для L требует векторных
  инструкций (ассемблер для amd64 и arm64).
- [ ] Ассемблер и SIMD (AVX2, GFNI на amd64, NEON на arm64) для
  L-преобразования «Кузнечика» и умножения в поле: с тегами сборки и чистым Go
  как запасным путём; усложняет проверку и сертификацию.

### Функциональность

- [ ] Выработка и защита ключа по Р 1323565.1.017-2018 (KExp15, KImp15) и KDF:
  нужна хеш-функция «Стрибог», которой в пакете нет, поэтому отдельный пакет
  или зависимость.

### Процесс и сопровождение

- [ ] Теги версий (`v0.x`, затем `v1`).

## Лицензия

Пакет распространяется по открытой лицензии (статья 1286.1 ГК РФ), см. файл
[LICENSE.md](LICENSE.md). Коротко: использовать, изменять и распространять код, в том
числе в коммерческих продуктах, можно безвозмездно; нужно сохранить
уведомление об авторских правах и указать разработчика - Куприянова Р.Б.
(в продукте, в его документации и, если изделие подаётся на сертификацию, в
документах для сертификации). О подаче заявки на сертификацию и о получении
сертификата нужно уведомить правообладателя. Добровольное вознаграждение
приветствуется, но не является условием лицензии.

### Текст лицензии и зависимости

Проверка от 21.12.2026 (не юридическое заключение) не выявила противоречий в
`LICENSE.md`: лицензия построена по статье 1286.1 ГК РФ, включая программы для
ЭВМ; условия акцепта, срока, территории, безвозмездности и одностороннего
отказа согласованы между собой. Требования о лицензировании шифровальных
средств и сертификации в лицензию не входят и вынесены в предупреждение выше.

Пакет и `tools/ctcheck` используют только стандартную библиотеку Go
(BSD-3-Clause); внешних модулей в `go.mod` нет. Генераторы векторов требуют
`gostcrypto` 1.2.5 (MIT) и `cryptography` (Apache-2.0 OR BSD-3-Clause), но
сами пакеты в репозиторий не входят. `gost-engine`/OpenSSL и Valgrind -
внешние инструменты необязательных проверок, с библиотекой они не линкуются.
Лицензии перечисленных зависимостей разрешительные и совместимы с
`LICENSE.md`; их код в составе репозитория не распространяется.
