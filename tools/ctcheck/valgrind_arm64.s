#include "textflag.h"

// func vgRequest(req, a1, a2 uint64) uint64
//
// Клиентский запрос Valgrind для arm64: та же последовательность команд, что у
// VALGRIND_DO_CLIENT_REQUEST_EXPR в valgrind.h (arm64): четыре ror регистра x12
// (3+13+51+61 = 128, два полных оборота по 64 бита, x12 не меняется), затем
// "orr x10, x10, x10". Адрес массива запроса передаётся в x4, ответ по
// умолчанию в x3, результат возвращается в x3. На настоящем процессоре
// последовательность ничего не делает; под Valgrind она распознаётся.
//
// Массив запроса лежит в глобальной переменной, чтобы не зависеть от
// устройства кадра стека. ctcheck однопоточна в этом месте.
TEXT ·vgRequest(SB), NOSPLIT, $0-32
	MOVD	req+0(FP), R0
	MOVD	a1+8(FP), R1
	MOVD	a2+16(FP), R2
	MOVD	$·vgArgs(SB), R4
	MOVD	R0, 0(R4)
	MOVD	R1, 8(R4)
	MOVD	R2, 16(R4)
	MOVD	ZR, 24(R4)
	MOVD	ZR, 32(R4)
	MOVD	ZR, 40(R4)
	MOVD	ZR, R3
	ROR	$3, R12, R12
	ROR	$13, R12, R12
	ROR	$51, R12, R12
	ROR	$61, R12, R12
	ORR	R10, R10, R10
	MOVD	R3, ret+24(FP)
	RET
