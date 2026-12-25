// The sequences an arm64 kernel inlines, as clang lays them out in a GKI 5.15 and a 6.12 kernel,
// and beside them code that has the same shape and is something else. `idioms-arm64.o` is made
// from it with `llvm-mc -triple=aarch64-linux-gnu -mattr=+lse -filetype=obj`.
	.text

	.macro function name
	.p2align 4
	.globl \name
	.type \name, %function
\name:
	.endm

	function atomic_add
	prfm	pstl1strm, [x0]
1:	ldxr	w8, [x0]
	add	w8, w8, #5
	stxr	w9, w8, [x0]
	cbnz	w9, 1b
	ret
	.size atomic_add, . - atomic_add

	function compare_exchange
	prfm	pstl1strm, [x0]
1:	ldaxr	x8, [x0]
	eor	x9, x8, x1
	cbnz	x9, 2f
	stlxr	w9, x2, [x0]
	cbnz	w9, 1b
2:	mov	x0, x8
	ret
	.size compare_exchange, . - compare_exchange

	// atomic_inc_not_zero(&users), which reads the global twice.
	function add_unless_zero
	adrp	x9, users
	add	x9, x9, :lo12:users
	ldr	w8, [x9]
	cbz	w8, 2f
	add	w11, w8, #1
	prfm	pstl1strm, [x9]
1:	ldxr	w10, [x9]
	eor	w12, w10, w8
	cbnz	w12, 2f
	stlxr	w12, w11, [x9]
	cbnz	w12, 1b
	mov	w0, #1
	ret
2:	mov	w0, wzr
	ret
	.size add_unless_zero, . - add_unless_zero

	// How often it tried is part of the result.
	function count_tries
	mov	w10, wzr
1:	ldxr	w8, [x0]
	add	w10, w10, #1
	stxr	w9, w8, [x0]
	cbnz	w9, 1b
	mov	w0, w10
	ret
	.size count_tries, . - count_tries

	function store_once
	ldxr	w8, [x0]
	add	w8, w8, #5
	stxr	w9, w8, [x0]
	cbnz	w9, 1f
	mov	w0, wzr
	ret
1:	mov	w0, #-11
	ret
	.size store_once, . - store_once

	// put_user(value in w0, address in x1), of a kernel that switches page tables where
	// cpu_hwcaps has no bit 24.
	.macro stores_to_user name, task="mrs x10, SP_EL0", bit=24, mask="msr DAIFSet, #3", table=8, unless="and w11, w9, #0x80", kernel="mov x12, x10", empty="sub x10, x9, #1, lsl #12"
	function \name
	\task
	adrp	x8, cpu_hwcaps
	ldr	w8, [x8, :lo12:cpu_hwcaps]
	tbnz	w8, #\bit, 2f
	mrs	x9, DAIF
	\unless
	cbnz	w11, 1f
	\mask
1:	add	x10, x10, #\table
	ldar	x10, [x10]
	\kernel
	mrs	x11, TTBR1_EL1
	bfxil	x12, x11, #0, #48
	msr	TTBR1_EL1, x12
	isb
	msr	TTBR0_EL1, x10
	isb
	msr	DAIF, x9
2:	sttr	w0, [x1]
	mrs	x8, DAIF
	msr	DAIFSet, #3
	mrs	x9, TTBR1_EL1
	and	x9, x9, #0xffffffffffff
	\empty
	msr	TTBR0_EL1, x10
	msr	TTBR1_EL1, x9
	isb
	msr	DAIF, x8
	mov	w0, wzr
	ret
	.size \name, . - \name
	.endm

	stores_to_user store_to_user
	// The table of a task that is passed in.
	stores_to_user store_to_other_task, "mov x10, x2"
	stores_to_user store_unless_other_bit, bit=3
	stores_to_user store_with_interrupts, mask="nop"
	stores_to_user store_unless_told, unless="mov w11, w2"
	stores_to_user store_to_other_field, table=2000
	stores_to_user store_with_other_kernel_table, kernel="mov x12, x2"
	stores_to_user store_and_open_other_table, empty="add x10, x9, #1, lsl #12"
	// As a 5.10 kernel has it.
	stores_to_user store_to_user_before_5_15, bit=4, mask="msr DAIFSet, #2", table=16

	// One of the two tables only.
	function switch_mm
	mrs	x8, DAIF
	msr	DAIFSet, #3
	ldr	x9, [x0, #8]
	msr	TTBR0_EL1, x9
	isb
	msr	DAIF, x8
	ret
	.size switch_mm, . - switch_mm

	// cmpxchg(p, *p, new).
	function exchange_what_was_read
	ldr	w8, [x0]
1:	ldxr	w9, [x0]
	eor	w10, w9, w8
	cbnz	w10, 2f
	stlxr	w10, w1, [x0]
	cbnz	w10, 1b
2:	ret
	.size exchange_what_was_read, . - exchange_what_was_read

	// *x18++ = x30, where x18 is a register like any other.
	function stores_through_x18
	str	x30, [x18], #8
	ret
	.size stores_through_x18, . - stores_through_x18

	function with_shadow_call_stack
	str	x30, [x18], #8
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	bl	fill
	ldp	x29, x30, [sp], #16
	ldr	x30, [x18, #-8]!
	ret
	.size with_shadow_call_stack, . - with_shadow_call_stack

	.section .data..read_mostly,"aw",%progbits
	.globl cpu_hwcaps
	.type cpu_hwcaps, %object
	.p2align 3
cpu_hwcaps:
	.xword 0
	.size cpu_hwcaps, 8

	.globl users
	.type users, %object
users:
	.word 0
	.size users, 4
