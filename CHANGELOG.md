# Изменения

## Не выпущено

### Несовместимые изменения

- CTR-ACPKM по умолчанию ограничивает сообщение пределом стандарта
  `n·2^(c−1)` бит и паникует с `ErrMessageTooLong`. Для данных длиннее,
  зашифрованных прежней версией, есть `WithFullCounter()`.
- `MGM.Open` при nonce с установленным старшим битом возвращает `ErrMGMOpen`
  вместо паники. `Seal` паникует, как раньше.
- `NewCFBEncrypter` и `NewCFBDecrypter` принимают IV любой длины не меньше
  блока (раньше только кратной блоку).

### Добавлено

- Потоковый API: `EncryptStream`, `DecryptStream`, `EncryptFile`,
  `DecryptFile`, `NewEncryptWriter`, `NewDecryptReader` (собственный формат на
  MGM, не из ГОСТ) и `XORCopy`.
- Умножение на матрицу L в безтабличном «Кузнечике» быстрее в 1,8 раза.
- Безтабличный «Кузнечик» на одиночном блоке (режимы с цепочкой) и выработка
  его ключей быстрее примерно вчетверо: S-блок считается схемой `bsSBox`.
- Безтабличная «Магма» считает S-блоки раунда одновременно: одиночный блок (а
  значит, и режимы с цепочкой) быстрее примерно в 35 раз.
- Битовые срезы на 64 блока для `NewCipherConstantTime` и
  `NewMagmaConstantTime`: в пакетных режимах быстрее в десятки раз.
- Параллельные варианты расшифрования CFB, CTR-ACPKM, GCM-ACPKM и режимов
  ACPKM-Master (кроме OMAC и режимов зашифрования с цепочкой).
- `NewCTRSegment`, `NewOFBSegment`, `NewCFBSegmentEncrypter`,
  `NewCFBSegmentDecrypter`: параметр `s` из ГОСТ 34.13.
- `ExtParallelC`, `ExtSerialC`, `ExtParallelH`, `ExtSerialH` (RFC 8645).
- Тест на контрольный пример А.2.8 ГОСТ 34.13-2018 (CTR-ACPKM).
- Сборка под Linux, Windows и macOS (amd64, arm64) в CI; `SECURITY.md`.

### Внутреннее

- XOR внутренних буферов переведён на `subtle.XORBytes`.
- Общие `checkGCMParams` и `ghashUpdate` вместо повторяющегося кода.
- Исправлено описание `workers = 0` в README: это последовательный режим.
- Размер пакета режимов увеличен с 32 до 64 блоков.
