package kuznec

import "crypto/cipher"

// Параллельные варианты режимов, блоки которых независимы друг от друга:
// ECB, CTR, расшифрование CBC и MGM (режимы с секциями - в parallel_sections.go). Они дают ровно тот же результат, что и
// последовательные конструкторы, и отличаются только скоростью.
//
// Аргумент workers каждого конструктора - максимальное число горутин,
// используемых в одном вызове: отрицательное значение означает по одной на
// CPU (runtime.GOMAXPROCS), а 0 или 1 - последовательный режим. Горутины
// запускаются на каждый вызов и только для достаточно больших входных данных,
// чтобы окупить затраты (пороги по скорости шифра - в batch.go); более короткие входные
// данные обрабатываются в вызывающей горутине. Независимо от числа рабочих
// потоков даже последовательные конструкторы обрабатывают несколько блоков за
// шаг, что быстрее обработки блок за блоком.
//
// Переданный блочный шифр должен быть безопасен при конкурентном
// использовании. Шифры этого пакета таковы: после создания они неизменяемы.
// Сам режим по-прежнему небезопасен при конкурентном использовании, как и его
// последовательный аналог; параллелизм находится внутри одного вызова.
//
// Режимы с цепочкой через шифр (шифрование CBC и CFB, OFB, MAC) нельзя
// распараллелить, и вариантов для них здесь нет.

func normWorkers(workers int) int {
	if workers == 0 {
		return 1
	}
	return workers
}

// NewCTRParallel подобен NewCTR, но распределяет вычисление ключевого потока
// больших вызовов XORKeyStream между не более чем workers горутинами. Выходные
// данные идентичны результату NewCTR, включая поведение при исчерпании
// счётчика.
func NewCTRParallel(block cipher.Block, icn []byte, workers int) (cipher.Stream, error) {
	s, err := NewCTR(block, icn)
	if err != nil {
		return nil, err
	}
	s.(*ctrStream).workers = normWorkers(workers)
	return s, nil
}

// NewECBEncrypterParallel подобен NewECBEncrypter, но большие вызовы
// CryptBlocks распределяются между не более чем workers горутинами. dst и src
// должны быть одним и тем же срезом или не пересекаться.
func NewECBEncrypterParallel(block cipher.Block, workers int) (cipher.BlockMode, error) {
	m, err := NewECBEncrypter(block)
	if err != nil {
		return nil, err
	}
	m.(*ecb).workers = normWorkers(workers)
	return m, nil
}

// NewECBDecrypterParallel - аналог NewECBEncrypterParallel для расшифрования.
func NewECBDecrypterParallel(block cipher.Block, workers int) (cipher.BlockMode, error) {
	m, err := NewECBDecrypter(block)
	if err != nil {
		return nil, err
	}
	m.(*ecb).workers = normWorkers(workers)
	return m, nil
}

// NewCBCDecrypterParallel подобен NewCBCDecrypter, но большие вызовы
// CryptBlocks распределяются между не более чем workers горутинами. Шифрование
// CBC по своей природе последовательно, поэтому аналога для шифрования нет.
func NewCBCDecrypterParallel(block cipher.Block, iv []byte, workers int) (cipher.BlockMode, error) {
	m, err := NewCBCDecrypter(block, iv)
	if err != nil {
		return nil, err
	}
	m.(*cbc).workers = normWorkers(workers)
	return m, nil
}

// NewMGMParallel подобен NewMGM, но распределяет вычисление ключевого потока
// и тега в Seal и Open для больших сообщений между не более чем workers
// горутинами. Результат идентичен результату NewMGM. Оба направления
// распараллеливаются: тег - это сумма независимых произведений.
func NewMGMParallel(block cipher.Block, tagSize, workers int) (cipher.AEAD, error) {
	a, err := NewMGM(block, tagSize)
	if err != nil {
		return nil, err
	}
	a.(*mgm).workers = normWorkers(workers)
	return a, nil
}
