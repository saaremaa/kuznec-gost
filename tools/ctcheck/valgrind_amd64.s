#include "textflag.h"

// func vgRequest(req, a1, a2 uint64) uint64
//
// Клиентский запрос Valgrind, та же последовательность инструкций, что
// VALGRIND_DO_CLIENT_REQUEST_EXPR в valgrind.h для amd64. На реальном CPU
// четыре вращения (3+13+61+51 = 128, два полных оборота 64 бит) оставляют RDI
// без изменений, а XCHG RBX, RBX ничего не делает; под Valgrind эта
// последовательность распознаётся, запрос в массиве по RAX выполняется, и
// результат возвращается в RDX.
TEXT ·vgRequest(SB), NOSPLIT, $48-32
	MOVQ req+0(FP), CX
	MOVQ CX, 0(SP)
	MOVQ a1+8(FP), CX
	MOVQ CX, 8(SP)
	MOVQ a2+16(FP), CX
	MOVQ CX, 16(SP)
	MOVQ $0, 24(SP)
	MOVQ $0, 32(SP)
	MOVQ $0, 40(SP)
	MOVQ SP, AX
	XORQ DX, DX
	ROLQ $3, DI
	ROLQ $13, DI
	ROLQ $61, DI
	ROLQ $51, DI
	XCHGQ BX, BX
	MOVQ DX, ret+24(FP)
	RET
