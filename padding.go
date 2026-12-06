package kuznec

import (
	"crypto/subtle"
	"errors"
)

// ErrInvalidPadding возвращается UnpadISO7816, когда входные данные не
// заканчиваются корректным дополнением ISO/IEC 7816-4.
var ErrInvalidPadding = errors.New("kuznec: invalid padding")

// padSize возвращает число байт, необходимое для достижения кратности blockSize.
func padSize(n, blockSize int) int {
	if n%blockSize == 0 {
		return 0
	}
	return blockSize - n%blockSize
}

func checkBlockSize(blockSize int) {
	if blockSize <= 0 {
		panic("kuznec: padding: block size must be positive")
	}
}

// PadZero реализует процедуру дополнения 1 по ГОСТ Р 34.13-2015: добавляет
// нулевые байты, пока длина не станет кратной blockSize. Входные данные, длина
// которых уже кратна blockSize, возвращаются без изменений.
//
// Дополнение нулями само по себе необратимо: исходная длина должна быть
// известна получателю.
func PadZero(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	n := padSize(len(data), blockSize)
	if n == 0 {
		return data
	}
	out := make([]byte, len(data)+n)
	copy(out, data)
	return out
}

// PadISO7816 реализует процедуру дополнения 2 по ГОСТ Р 34.13-2015 (также
// известную как ISO/IEC 7816-4): добавляет байт 0x80, а затем нулевые байты,
// пока длина не станет кратной blockSize.
func PadISO7816(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	n := padSize(len(data)+1, blockSize)
	out := make([]byte, len(data)+1+n)
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// PadAuto реализует процедуру дополнения 3 по ГОСТ Р 34.13-2015: оставляет
// данные без изменений, если их длина уже кратна blockSize, иначе применяет
// PadISO7816.
func PadAuto(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	if len(data)%blockSize == 0 {
		return data
	}
	return PadISO7816(data, blockSize)
}

// UnpadISO7816 удаляет дополнение процедуры 2. Возвращает ErrInvalidPadding,
// если len(data) не является положительным кратным blockSize или последний
// блок не содержит корректного дополнения 0x80 || 0...0.
//
// Последний блок исследуется без ветвлений и обращений к памяти, зависящих от
// данных, поэтому время работы этого сканирования зависит только от len(data)
// и blockSize, но не от дополнения. Дополнение влияет только на результат:
// при успехе возвращается укороченный срез, при неудаче - ошибка, о которой
// вызывающий всё равно узнаёт. Измерения времени (timing_test.go) не показывают
// зависимости от длины дополнения для корректного входа или от содержимого
// для некорректного. Этого само по себе недостаточно для защиты от атак
// padding-oracle: не раскрывайте причину ошибки расшифрования и проверяйте MAC
// перед удалением дополнения.
func UnpadISO7816(data []byte, blockSize int) ([]byte, error) {
	checkBlockSize(blockSize)
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, ErrInvalidPadding
	}
	last := data[len(data)-blockSize:]

	var (
		done    int // 1, как только маркер 0x80 был встречен
		invalid int // 1, если после позиции маркера встречается байт, отличный от 0x00
		idx     int // индекс маркера внутри последнего блока
	)
	for i := blockSize - 1; i >= 0; i-- {
		is80 := subtle.ConstantTimeByteEq(last[i], 0x80)
		isZero := subtle.ConstantTimeByteEq(last[i], 0x00)
		active := 1 ^ done // всё ещё сканируем хвост из нулей
		idx = subtle.ConstantTimeSelect(active&is80, i, idx)
		invalid |= active & (1 ^ (is80 | isZero))
		done |= is80
	}
	if subtle.ConstantTimeEq(int32(done&(1^invalid)), 1) != 1 { // ctcheck:public возвращается результат проверки
		return nil, ErrInvalidPadding
	}
	return data[:len(data)-blockSize+idx], nil // ctcheck:public длина дополнения - это длина результата
}
