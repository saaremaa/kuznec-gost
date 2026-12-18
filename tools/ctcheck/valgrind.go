//go:build amd64 || arm64

package main

import (
	"os"
	"unsafe"
)

// vgRequest выполняет клиентский запрос Valgrind (реализация в
// valgrind_amd64.s и valgrind_arm64.s). Вне Valgrind это пустая операция.
func vgRequest(req, a1, a2 uint64) uint64

// Клиентские запросы Memcheck (VG_USERREQ_TOOL_BASE('M','C') = 0x4d430000).
const (
	vgMakeMemUndefined = 0x4d430001
	vgMakeMemDefined   = 0x4d430002
)

// baselineRun задаётся через CTCHECK_BASELINE=1: та же программа, но ничего не
// помечено секретным. Её ошибки - собственный шум среды выполнения Go под
// Valgrind; находками считаются ошибки, появляющиеся только когда данные
// секретны.
var baselineRun = os.Getenv("CTCHECK_BASELINE") != ""

// markSecret сообщает Memcheck, что байты неопределены: с этого момента любой
// зависящий от них переход или адрес памяти будет отмечен.
func markSecret(b []byte) {
	if len(b) > 0 && !baselineRun {
		vgRequest(vgMakeMemUndefined, uint64(uintptr(unsafe.Pointer(&b[0]))), uint64(len(b)))
	}
}

// markPublic снова объявляет байты определёнными (после шифрования или
// хеширования результаты открыты, и программа их разбирает).
func markPublic(b []byte) {
	if len(b) > 0 {
		vgRequest(vgMakeMemDefined, uint64(uintptr(unsafe.Pointer(&b[0]))), uint64(len(b)))
	}
}
