# kuznec

Реализация блочного шифра «Кузнечик» (ГОСТ Р 34.12-2015, RFC 7801) и
режимов ГОСТ Р 34.13-2015 на Go. Блок 128 бит, ключ 256 бит. Только
стандартная библиотека, без `unsafe` и cgo. Требуется Go 1.21 или новее.

Шифр отдаётся как `cipher.Block`, поэтому работает с любыми режимами из
`crypto/cipher` (GCM, CTR, CBC и т.д.). Дополнительно реализованы режимы
ГОСТ Р 34.13-2015: ECB, CBC, CFB, OFB, CTR, CTR-ACPKM (RFC 8645), MGM
(RFC 9058), GCM-ACPKM (RFC 8645), режимы RFC 8645 с мастер-ключом
(CTR-, GCM-, CBC-, CFB-, OMAC-ACPKM-Master) и выработка имитовставки
(MAC/CMAC), а также процедуры дополнения из стандарта.

Есть два варианта шифра:

- `NewCipher` — быстрый табличный;
- `NewCipherConstantTime` (он же `NewCipherTableFree`) — безтабличный,
  с независимым от данных шаблоном доступа к памяти.

## Правовой статус

Этот пакет — **учебно-исследовательская реализация** блочного шифра
«Кузнечик» (ГОСТ Р 34.12-2015, RFC 7801) и режимов ГОСТ Р 34.13-2015 на
языке Go. Он создан для изучения устройства шифра, сверки с тестовыми
векторами из RFC и работы с интерфейсом `crypto/cipher`. Не является
товаром, продуктом или услугой.

- **Лицензируемая деятельность** — разработка, производство, **распространение**
  шифровальных (криптографических) средств, а также работы и услуги в области
  шифрования — лицензируется ФСБ России по постановлению Правительства РФ от
  16.04.2012 № 313. Лицензия нужна тому, кто **передаёт** шифровальное средство
  третьим лицам или оказывает услуги шифрования, а не тому, кто пишет код для
  себя.
- **Для собственных нужд** — исключение прямо названо в самом Положении № 313:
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

Если коротко: писать и держать этот код у себя — законно; продавать,
передавать третьим лицам или встраивать в продукт для рынка без лицензии
ФСБ — нельзя; использовать как средство защиты в системах, где закон требует
сертифицированных СЗИ, — нельзя.

## Подключение как библиотеки

Модуль называется `github.com/saaremaa/kuznec-gost`, пакет — `kuznec`.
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

Путь после `=` — каталог с `go.mod` пакета, относительный или абсолютный.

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
   `error`; ошибки аутентификации — `ErrMGMOpen`, `ErrGCMACPKMOpen`.
   Нарушение контракта при работе (неверная длина nonce, слишком короткий
   буфер, исчерпание счётчика) — паника, как в стандартной библиотеке.

Шифр после создания неизменяем и безопасен для одновременного использования
из нескольких горутин; потоки, `BlockMode` и `hash.Hash` — нет.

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

### Безтабличный вариант

```go
block, err := kuznec.NewCipherConstantTime(key)
if err != nil {
	log.Fatal(err)
}
```

Он медленнее табличного, но не индексирует таблицы секретными данными:
S-блок вычисляется как битслайс-схема в алгебраической нормальной форме, а
линейное преобразование — как умножение на двоичную матрицу с масками.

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
ключе. Для 128-битного блока его длина — от 4 до 12 байт.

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

GCM-ACPKM — это GCM с внутренним обновлением ключа через ACPKM (RFC 8645,
раздел 6.2.3). Поддерживаются только блочные шифры со 128-битным блоком;
`sectionSize` задаётся в байтах. По умолчанию nonce — 12 байт, тег — 16 байт.
`NewGCMACPKMWith(newBlock, key, sectionSize, nonceSize, tagSize)` позволяет
задать длину nonce (8…12 байт), длину тега (4…16 байт) и конструктор блочного
шифра, например `kuznec.NewCipherConstantTime`; `NewGCMACPKM` по умолчанию
использует табличный `NewCipher`. Размер секции, как и в CTR-ACPKM, должен
совпадать у обеих сторон. При ошибке аутентификации `Open` возвращает
`ErrGCMACPKMOpen`.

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

Для OMAC материал ключа секции — это ключ секции плюс блок подключа, поэтому
`KeyFrequency` должен быть кратен `len(key)+BlockSize` (для «Кузнечика» 48).
Пустое сообщение в OMAC-ACPKM-Master считается одним пустым дополненным
блоком. `ACPKMMaster(key, d, l, cfg)` выводит `l` порций ключевого материала
по `d` байт.

Параметры `SectionSize` и `KeyFrequency` должны совпадать у обеих сторон.
Мастер-ключ — от 16 до 64 байт, IV в CBC/CFB — ровно один блок.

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
имитовставки ГОСТ Р 34.13-2015 — это OMAC1/CMAC (RFC 4493). Поддерживаются
блоки 64 и 128 бит, размер тега — от 1 байта до размера блока. Для «Кузнечика»
стандарт обычно использует половину блока (8 байт), а RFC 4493 — полный блок.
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
не добавляют дополнение — длина данных должна быть кратна размеру блока.

Процедуры дополнения из ГОСТ Р 34.13-2015:

- `PadZero` — процедура 1 (нули; исходная длина должна быть известна);
- `PadISO7816` / `UnpadISO7816` — процедура 2 (`0x80` и нули);
- `PadAuto` — процедура 3 (без дополнения для кратной длины, иначе процедура 2).

`UnpadISO7816` просматривает последний блок без ветвлений и обращений к
памяти по данным: время работы зависит только от длины входа. От padding
oracle это само по себе не спасает: не сообщайте вызывающей стороне, почему
расшифрование не удалось, и проверяйте имитовставку до снятия дополнения
(encrypt-then-MAC).

## Какой режим выбрать

Коротко: для новых систем почти всегда нужен **AEAD** (`GCM-ACPKM` или
`MGM`), потому что он одновременно шифрует и проверяет целостность. Режимы
без аутентификации (`ECB`, `CBC`, `CFB`, `OFB`, `CTR`, `CTR-ACPKM`) дают
только конфиденциальность: к ним нужно отдельно добавлять имитовставку.

| Режим | Что делает | IV / nonce | Дополнение | Параллельность | Когда выбирать и чего избегать |
|---|---|---|---|---|---|
| `ECB` | шифрование | не нужен | нужно | да | Только отдельные блоки и тестовые векторы. Одинаковые блоки дают одинаковый шифртекст, поэтому для сообщений длиннее блока не годится. |
| `CBC` | шифрование | уникальный IV, можно несколько блоков | нужно | шифрование — нет, дешифрование — да | Совместимость с существующими протоколами. Скрывает повторы, но уязвим к padding oracle, если ошибки расшифрования видны наружу. |
| `CFB` | шифрование (поток) | уникальный IV | не нужно | шифрование — нет, дешифрование — да | Когда нужен потоковый режим без дополнения. Ошибка в шифртексте портит ограниченный участок. Медленнее CTR. |
| `OFB` | шифрование (поток) | уникальный IV | не нужно | нет | Редко нужен; лучше CTR. Ошибки не распространяются, но режим строго последовательный. |
| `CTR` | шифрование (поток) | уникальный ICN/счётчик | не нужно | да | По умолчанию для потоковых данных и произвольного доступа. Быстрый, но полностью податлив к подмене. |
| `CTR-ACPKM` | шифрование (поток) + rekeying | уникальный ICN | не нужно | частично (внутри секции) | Длинные сообщения и потоки, где нужно ограничить объём данных на одном ключе. Дороже обычного CTR из-за ACPKM. |
| `ACPKM-Master` | Режимы CTR, GCM, CBC, CFB и OMAC (`CTR-ACPKM-Master` и т. д.), где ключ каждой секции выводится из мастер-ключа | как у базового режима (CBC/CFB — IV ровно один блок) | CBC — нужно | как у базового | Когда нужна обратная стойкость ключей секций и мастер-ключ нигде не используется для данных напрямую. Дороже обычного ACPKM. |
| `MGM` | AEAD | уникальный nonce размером с блок, старший бит 0 | не нужно | частично | Шифрование + имитозащита, в том числе для 64-битного блока. Хороший выбор в ГОСТ-системах. |
| `GCM-ACPKM` | AEAD + rekeying | уникальный nonce 8…12 байт (по умолчанию 12) | не нужно | частично | Шифрование + имитозащита для 128-битного блока; GCM-профиль с обновлением ключа. |
| `MAC` / `CMAC` | имитовставка | — | — | — | Только целостность и аутентичность. Не шифрует; применяется вместе с режимом шифрования. |

### Если нужны и шифрование, и аутентификация

- `GCM-ACPKM` — если блок 128 бит и нужен GCM-профиль с периодическим
  обновлением ключа. Nonce по умолчанию 12 байт, тег 16 байт.
- `MGM` — если нужен AEAD для 64- или 128-битного блока, либо если MGM уже
  используется в протоколе.
- Для обычного GCM без ACPKM можно взять `cipher.NewGCM(block)` из
  `crypto/cipher`: шифр реализует `cipher.Block`.
- Nonce обязан быть уникальным для каждого сообщения при одном ключе.
  Повтор nonce в GCM/MGM/CTR/OFB ломает стойкость.

### Если нужно только шифрование

- `CTR` — основной выбор для потоковых данных и произвольного доступа.
- `CTR-ACPKM` — если сообщение или поток большой и нужно ограничить объём
  данных, обрабатываемых на одном ключе.
- `CBC` — если нужна совместимость с существующим протоколом. Обязательны
  уникальный IV и дополнение; при этом CBC не даёт аутентификации.
- `CFB` и `OFB` — прежде всего для совместимости со старыми системами.
  В новых системах обычно лучше `CTR` или AEAD.
- `ECB` — не использовать для данных длиннее одного блока.

### Если нужна только целостность

- `NewMAC` / `NewCMAC` — имитовставка OMAC1/CMAC. Для «Кузнечика» стандарт
  обычно использует тег 8 байт, для RFC 4493 — полный блок.
- При совместном использовании с шифрованием применяйте схему
  encrypt-then-MAC: сначала шифрование, затем MAC по IV, шифртексту и
  дополнительным данным; проверка MAC — до расшифрования.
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
- Побочные каналы. Умножение в GF(2ⁿ) в MGM, GHASH и подключи CMAC
  вычисляются без ветвлений по секретным данным, а `NewCipherConstantTime`
  не индексирует таблицы секретами. Но режимы используют тот шифр, который
  вы им передали: `NewCTRACPKM` и `NewGCMACPKM` по умолчанию берут табличный
  `NewCipher`. Для безтабличной работы передайте `NewCipherConstantTime`
  в `NewCTRACPKMWith` / `NewGCMACPKMWith`, а остальным режимам — готовый
  `cipher.Block`. Язык Go формально не гарантирует выполнение за постоянное
  время, а замеров времени работы в проекте не проводилось.

## API

| Имя | Описание |
|---|---|
| `BlockSize` | 16 |
| `KeySize` | 32 |
| `NewCipher(key []byte) (cipher.Block, error)` | быстрый табличный шифр; ошибка `KeySizeError`, если длина ключа не 32 |
| `NewCipherConstantTime(key []byte) (cipher.Block, error)` | безтабличный шифр с независимым от данных доступом к памяти |
| `NewCipherTableFree(key []byte) (cipher.Block, error)` | псевдоним `NewCipherConstantTime` |
| `KeySizeError` | тип ошибки, содержит фактическую длину ключа |
| `NewECBEncrypter(block cipher.Block) (cipher.BlockMode, error)` | ECB, шифрование |
| `NewECBDecrypter(block cipher.Block) (cipher.BlockMode, error)` | ECB, расшифрование |
| `NewCBCEncrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error)` | CBC, шифрование |
| `NewCBCDecrypter(block cipher.Block, iv []byte) (cipher.BlockMode, error)` | CBC, расшифрование |
| `NewCFBEncrypter(block cipher.Block, iv []byte) (cipher.Stream, error)` | CFB, шифрование |
| `NewCFBDecrypter(block cipher.Block, iv []byte) (cipher.Stream, error)` | CFB, расшифрование |
| `NewOFB(block cipher.Block, iv []byte) (cipher.Stream, error)` | режим OFB |
| `NewCTR(block cipher.Block, icn []byte) (cipher.Stream, error)` | режим CTR ГОСТ Р 34.13-2015 |
| `NewCTRACPKM(key, icn []byte, sectionSize int) (cipher.Stream, error)` | CTR-ACPKM для «Кузнечика» |
| `NewCTRACPKMWith(newBlock func([]byte) (cipher.Block, error), key, icn []byte, sectionSize int) (cipher.Stream, error)` | CTR-ACPKM для произвольного блочного шифра |
| `ACPKM(block cipher.Block, key []byte) ([]byte, error)` | преобразование ключа ACPKM |
| `NewMGM(block cipher.Block, tagSize int) (cipher.AEAD, error)` | режим MGM |
| `NewGCMACPKM(key []byte, sectionSize int) (cipher.AEAD, error)` | GCM-ACPKM для «Кузнечика» |
| `NewGCMACPKMWith(newBlock func([]byte) (cipher.Block, error), key []byte, sectionSize, nonceSize, tagSize int) (cipher.AEAD, error)` | GCM-ACPKM для произвольного 128-битного шифра |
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
каждого `Seal`/`Open` (OMAC — при смене секции и в `Reset`), а временные
буфера MGM, GCM и CMAC зануляются после использования. Поэтому `NewBlock`/`newBlock` должен возвращать
**новый** шифр при каждом вызове. Это best-effort: Go не гарантирует, что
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

S-блок представлен в алгебраической нормальной форме: для каждого выходного
бита хранится список мономов, а все 16 байт блока обрабатываются как восемь
16-битных битовых плоскостей. Линейное преобразование L — это умножение на
двоичную матрицу 128×128; строки выбираются маской, а не по секретному
индексу. Ни одна таблица не индексируется ключом или открытым текстом.

### Режимы

- **CTR** — счётчик `ICN || 0^c`, инкрементируется только младшие `c` бит.
- **CTR-ACPKM** — CTR, в котором ключ секции обновляется преобразованием
  ACPKM: `K' = MSB_k(E_K(D_1) | ... | E_K(D_J))`, где `D` — публичная
  константа `80 81 ... ff` (RFC 8645).
- **MGM** — аутентифицированное шифрование с счётчиками `Y_i` (инкремент
  правой половины) и `Z_i` (инкремент левой половины), умножением в
  GF(2¹²⁸) по модулю `w^128 + w^7 + w^2 + w + 1` (для 64-битного блока —
  в GF(2⁶⁴) по модулю `w^64 + w^4 + w^3 + w + 1`) и тегом
  `MSB_S(E_K(sum))` (RFC 9058).
- **GCM-ACPKM** — GCM, в котором ключ обновляется через ACPKM на границах
  секций; аутентификация — GHASH в GF(2¹²⁸) (RFC 8645).
- **MAC** — OMAC1/CMAC: цепочка CBC с подключами `K1`/`K2`, полученными
  сдвигом в GF(2^n) (RFC 4493).
- **ECB, CBC, CFB, OFB** — режимы ГОСТ Р 34.13-2015; в CBC/CFB/OFB
  используется регистр сдвига, поэтому IV может задавать несколько его
  блоков.

Порядок байтов как в стандарте и RFC: нулевой байт блока это a₁₅, старший.
Ключ и тестовые векторы из RFC можно подставлять как есть.

## Проверка

Тесты сверяются с RFC 7801 (с учётом verified errata):

- S-блок и обратный S-блок;
- преобразования S, R, L (раздел 5.1-5.3);
- константы C₁…C₈ и все десять раундовых ключей (5.4);
- шифрование и расшифрование с проверкой каждого промежуточного состояния
  (5.5, 5.6).

Для безтабличного варианта отдельно проверяются S-блок, L, L⁻¹, умножение
в GF(2⁸), раундовые ключи и совпадение с эталонной реализацией на случайных
ключах и блоках.

Режимы проверяются по векторам:

- CTR-ACPKM — RFC 8645, приложение A.2.1 (пример с AES-256), включая
  промежуточные ключи K², K³, K⁴;
- GCM-ACPKM — пример с AES-128 и нулевым ключом (шифрование через границу
  секции), включая GHASH и K²;
- MGM — RFC 9058, приложение A.1.1 и A.1.2, включая промежуточные значения
  `Y_i`, `H_i` и суммы;
- MAC — RFC 4493 (AES-128) и тестовый пример ГОСТ Р 34.13-2015 для
  «Кузнечика», включая подключи `K1`, `K2`;
- ACPKM-Master (CTR, GCM, CBC, CFB, OMAC) — RFC 8645, приложение A.2.2
  (AES-256 и AES-192; ключевой материал и результаты всех пяти режимов,
  `rfc8645_master_test.go`). Дополнительно — векторы из
  `master_vectors_test.go`, сгенерированные независимым эталоном на Python
  (`testdata/gen_master_vectors.py`, по тексту RFC 8645, раздел 6.3, на пакете
  `cryptography`): AES-256, AES-128 и 3DES (блок 64 бита), сообщения разной
  длины, включая неполные блоки и пересечение границ секций и смен
  мастер-ключа;
- ECB, CBC, CFB, OFB — приложение A ГОСТ Р 34.13-2015 для «Кузнечика»;
- CTR — сравнение с независимой эталонной реализацией и с `crypto/cipher`;
- CBC, CFB, OFB — дополнительно сравнение с `crypto/cipher` на AES и DES.

Кроме векторов, в тестах есть отдельная реализация «по тексту стандарта»
(без таблиц, другой алгоритм умножения в GF(2⁸)), с которой сравниваются
результаты на случайных ключах и блоках. Плюс проверки GCM/CTR/CBC,
граничных случаев буферов, конкурентного первого вызова, подмены тегов и
fuzz-тест.

### Внешняя сверка

Отдельно от `go test`, один раз и на случайных данных, режимы сверялись с
независимыми реализациями:

- **gost-engine 3.0.2 (OpenSSL 3.0.13)**: ECB, CBC, CFB, OFB и CTR на
  случайных ключах и данных, включая неполные последние блоки; CTR-ACPKM
  (секция 4096 байт, 40 000 байт, около 10 смен ключа; при других размерах
  секции результат не совпадает); OMAC (`kuznyechik-mac`, сообщения длиной
  0…139 байт); MGM для «Кузнечика» (`kuznyechik-mgm`, 200 случаев) и для
  64-битного блока (`magma-mgm`, 150 случаев, с отдельной реализацией
  Magma); `NewCipherConstantTime` в режиме ECB;
- **GCM-ACPKM**: в gost-engine такого режима нет, поэтому результаты
  сверялись с независимой реализацией на Python, написанной по тексту
  RFC 8645, раздел 6.2.3 (120 случаев, nonce 8…12 байт, секции 16…4096
  байт).

Эти проверки не входят в тесты репозитория: им нужны OpenSSL с gost-engine
и Python.

```
go test ./...
go test -race ./...
go test -run '^$' -bench . ./...
go test -run '^$' -fuzz FuzzRoundTrip -fuzztime 30s
go test -run '^$' -fuzz FuzzConstantTimeRoundTrip -fuzztime 30s
```

## Производительность

На одном ядре x86-64 (машина разработки, цифры ориентировочные):

```
BenchmarkNewCipher             ~1.0 µs/op
BenchmarkEncrypt               ~179 ns/op   ~90 MB/s
BenchmarkDecrypt               ~193 ns/op   ~83 MB/s
BenchmarkEncryptConstantTime   ~11.8 µs/op  ~1.4 MB/s
BenchmarkDecryptConstantTime   ~11.7 µs/op  ~1.4 MB/s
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

Аллокаций на блок у блочного шифра нет. Безтабличный вариант заметно
медленнее — это плата за независимый от данных доступ к памяти.

Бенчмарки `CTRACPKM1K` и `GCMACPKMSeal1K` используют секцию 32 байта, то
есть смену ключа каждые два блока. Это наихудший случай. На секции 4096
байт (`BenchmarkCTRACPKMSection4096_64K`, `BenchmarkGCMACPKMSection4096_64K`)
CTR-ACPKM работает почти так же быстро, как обычный CTR, и примерно в
четыре раза быстрее, чем при секции 32 байта; GCM-ACPKM — примерно в
2–3 раза быстрее.

## Ограничения

- `NewCipher` табличный: индексы таблиц зависят от секретных данных,
  поэтому он не защищён от атак по времени и кэшу. Для случаев, где это
  важно, используйте `NewCipherConstantTime`.
- `NewCipherConstantTime` существенно медленнее табличного варианта.
- Режимы ECB и CBC не добавляют дополнение: вызывающий код должен сам
  привести длину к кратному размеру блока (`PadZero`, `PadISO7816` или
  `PadAuto`). ECB не следует использовать для данных длиннее одного блока.
- GCM-ACPKM поддерживает только 128-битные блочные шифры; как и любой AEAD,
  он требует уникального nonce для каждого сообщения при одном ключе.
- `NewCTRACPKM` и `NewGCMACPKM` по умолчанию используют табличный шифр;
  безтабличный вариант подключается через `NewCTRACPKMWith` и
  `NewGCMACPKMWith`.
- Не реализованы внешние механизмы RFC 8645 (раздел 5: ExtParallel*,
  ExtSerial*, дерево ключей) и режимы с блоком 256 бит (GCM, OMAC).
- Режимы ACPKM-Master не проверяют верхнюю границу длины сообщения `m_max` из
  RFC отдельно: ограничением служит счётчик (`ErrCounterExhausted`).
- `UnpadISO7816` не выполняется за постоянное время (см. выше).
- Выполнение за постоянное время в `NewCipherConstantTime` обеспечено
  структурой кода, но Go формально его не гарантирует, а измерения времени
  не проводились.
- Сертификации у пакета нет.
