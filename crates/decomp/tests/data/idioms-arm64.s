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

	function with_shadow_call_stack
	str	x30, [x18], #8
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	bl	fill
	ldp	x29, x30, [sp], #16
	ldr	x30, [x18, #-8]!
	ret
	.size with_shadow_call_stack, . - with_shadow_call_stack

	.macro protected name, slot, store, local, load, place="mrs x8, SP_EL0"
	function \name
	sub	sp, sp, #48
	str	x30, [x18], #8
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	str	x8, [sp, #24]
	\store
	add	x0, sp, #\local
	bl	fill
	\load
	\place
	ldr	x8, [x8, #1504]
	ldr	x9, [sp, #\slot]
	cmp	x8, x9
	b.ne	1f
	ldp	x29, x30, [sp, #32]
	ldr	x30, [x18, #-8]!
	add	sp, sp, #48
	ret
1:	bl	__stack_chk_fail
	.size \name, . - \name
	.endm

	protected with_canary, 24, "", 8, "ldr w0, [sp, #8]"
	// A value of the canary's size right below it, whose address is taken.
	protected value_below_canary, 24, "sdiv x1, x1, x2; str x1, [sp, #16]", 16, "ldr x0, [sp, #16]"
	// What it compares is not what it saved.
	protected other_slot, 16, "", 8, "ldr w0, [sp, #8]"
	// What it compares with is not where the canary came from.
	protected other_source, 24, "", 8, "ldr w0, [sp, #8]", "adrp x8, table; ldr x8, [x8, :lo12:table]"
	// buffer[16] = 0, of 16 bytes, and out[0] = buffer[16].
	protected writes_past_buffer, 24, "", 8, "strb wzr, [sp, #24]"
	protected reads_past_buffer, 24, "ldr w9, [sp, #24]; str w9, [x0]", 8, ""
	protected passes_canary, 24, "", 24, ""
	// long buffer[2] = {0}, then buffer[fill(buffer)].
	protected indexes_buffer, 24, "stp xzr, xzr, [sp, #8]", 8, "add x8, sp, #8; ldr x0, [x8, x0, lsl #3]"
	// kept = buffer + 16.
	protected keeps_address, 24, "", 8, "adrp x9, kept; add x10, sp, #24; str x10, [x9, :lo12:kept]"
	// *(int *)((x0 ? buffer : x1) + 16) = 0.
	protected writes_past_either, 24, "add x9, sp, #8; cmp x0, #0; csel x9, x9, x1, ne; str wzr, [x9, #16]", 8, ""
	// for (p = buffer; p != buffer + 16; p += 4), whose end is where the canary is.
	protected ends_at_canary, 24, "", 8, "add x19, sp, #8; add x20, sp, #24; 2: mov x0, x19; bl fill; add x19, x19, #4; cmp x19, x20; b.ne 2b"

	// if (x1 == 5) leads to the branch of the check too.
	function shared_branch
	sub	sp, sp, #48
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	mov	x19, x1
	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	str	x8, [sp, #24]
	add	x0, sp, #8
	bl	fill
	cbz	w0, 4f
	cmp	x19, #5
	b	5f
4:	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	ldr	x9, [sp, #24]
	cmp	x8, x9
5:	b.ne	1f
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
1:	bl	__stack_chk_fail
	.size shared_branch, . - shared_branch

	function one_return_unchecked
	sub	sp, sp, #48
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	str	x8, [sp, #24]
	cbz	x1, 3f
	add	x0, sp, #8
	bl	fill
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
3:	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	ldr	x9, [sp, #24]
	cmp	x8, x9
	b.ne	1f
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
1:	bl	__stack_chk_fail
	.size one_return_unchecked, . - one_return_unchecked

	// As GCC has it, which clears the register of the canary before the function returns.
	.macro protected_by_gcc name, last, load, place="mrs x0, SP_EL0", offset=1384
	function \name
	sub	sp, sp, #48
	\place
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	ldr	x2, [x0, #\offset]
	str	x2, [sp, #24]
	mov	x2, #0
	add	x0, sp, #8
	bl	fill
	\last
	\place
	ldr	x2, [sp, #24]
	ldr	x1, [x0, #\offset]
	subs	x2, x2, x1
	mov	x1, #0
	b.ne	1f
	\load
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
1:	stp	x19, x20, [sp, #32]
	bl	__stack_chk_fail
	.size \name, . - \name
	.endm

	protected_by_gcc with_gcc_canary, "", "ldr w0, [sp, #8]"
	protected_by_gcc returns_nothing, "bl compare_exchange", ""
	// Outside a kernel the canary is a variable, whose address the global offset table holds.
	protected_by_gcc returns_nothing_either, "bl compare_exchange", "", "adrp x0, table; ldr x0, [x0, :lo12:table]", 0

	// The zero that clears the register is also what the function returns.
	function returns_the_zero
	sub	sp, sp, #48
	mrs	x3, SP_EL0
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	mov	w4, w0
	ldr	x0, [x3, #1384]
	str	x0, [sp, #24]
	mov	x0, #0
	cbz	w4, 2f
	add	x0, sp, #8
	bl	fill
	// A check whose failure comes right after it.
	mrs	x0, SP_EL0
	ldr	x2, [sp, #24]
	ldr	x1, [x0, #1384]
	subs	x2, x2, x1
	mov	x1, #0
	b.eq	3f
	bl	__stack_chk_fail
3:	mov	w0, #1
	// The address of the task moves once more.
2:	mrs	x1, SP_EL0
	mov	x3, x1
	ldr	x2, [sp, #24]
	ldr	x1, [x3, #1384]
	subs	x2, x2, x1
	mov	x1, #0
	b.ne	1f
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
1:	bl	__stack_chk_fail
	.size returns_the_zero, . - returns_the_zero

	.section .data..read_mostly,"aw",%progbits
	.globl cpu_hwcaps
	.type cpu_hwcaps, %object
	.p2align 3
cpu_hwcaps:
	.xword 0
	.size cpu_hwcaps, 8

table:
	.xword guard
guard:
	.xword 0

	.globl kept
	.type kept, %object
kept:
	.xword 0
	.size kept, 8

	.globl users
	.type users, %object
users:
	.word 0
	.size users, 4
