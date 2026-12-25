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
	// What it compares is not what it saved.
	protected other_slot, 16, "", 8, "ldr w0, [sp, #8]"
	// What it compares with is not where the canary came from.
	protected other_source, 24, "", 8, "ldr w0, [sp, #8]", "adrp x8, table; ldr x8, [x8, :lo12:table]"
	// buffer[16] = 0, of 16 bytes.
	protected writes_past_buffer, 24, "", 8, "strb wzr, [sp, #24]"
	// buffer[0] = 0 after the last call, which only the failure can read.
	protected writes_last, 24, "", 8, "str wzr, [sp, #8]"
	protected passes_canary, 24, "", 24, ""
	// long buffer[2], whose element x1 is set.
	protected indexes_buffer, 24, "stp xzr, xzr, [sp, #8]; add x9, sp, #8; str x0, [x9, x1, lsl #3]", 8, ""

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

	protected_by_gcc returns_nothing, "bl compare_exchange", ""
	// A call comes after the check, with what the check left in x2.
	protected_by_gcc calls_after_check, "", "ldr x0, [sp, #8]; bl fill"
	// Outside a kernel the canary is a variable, whose address the global offset table holds.
	protected_by_gcc returns_nothing_either, "bl compare_exchange", "", "adrp x0, table; ldr x0, [x0, :lo12:table]", 0

	.macro bug flags
9:	brk	#0x800
	.pushsection __bug_table,"aw",%progbits
	.word	9b - .
	.word	0
	.hword	0
	.hword	\flags
	.popsection
	.endm

	// if (WARN_ON(!p)) return -22; return *p.
	function warns
	cbz	x0, 1f
	ldr	w0, [x0]
	ret
1:	bug	1
	mov	w0, #-22
	ret
	.size warns, . - warns

	// BUG_ON(!p), after a buffer is cleared that only the trap can read.
	function stops
	sub	sp, sp, #32
	stp	x29, x30, [sp, #16]
	add	x0, sp, #8
	bl	fill
	str	wzr, [sp, #8]
	cbz	w0, 1f
	ldp	x29, x30, [sp, #16]
	add	sp, sp, #32
	ret
1:	bug	0
	.size stops, . - stops

	// users.counter = 1; WARN(); users.counter = 2.
	function warns_between_writes
	adrp	x8, users
	mov	w9, #1
	str	w9, [x8, :lo12:users]
	bug	1
	mov	w9, #2
	str	w9, [x8, :lo12:users]
	ret
	.size warns_between_writes, . - warns_between_writes

	// A trap that no table lists, which may be either.
	function traps
	cbz	x0, 1f
	ret
1:	brk	#0x800
	.size traps, . - traps

	// (*p)(), where kCFI checks the type of what it calls, and then a trap of the check's that
	// stands before no call.
	.macro checked name, call
	function \name
	stp	x29, x30, [sp, #-16]!
	ldr	x8, [x0]
	ldur	w16, [x8, #-4]
	movk	w17, #0xf7b9
	movk	w17, #0x3df8, lsl #16
	cmp	w16, w17
	b.eq	1f
	brk	#0x8228
1:	\call
	ldp	x29, x30, [sp], #16
	ret
	.size \name, . - \name
	.endm

	checked calls_checked, "blr x8"
	checked checks_no_call, "nop"

	function traps_of_clang
	cbz	x0, 1f
	cbz	x1, 2f
	ret
1:	brk	#1
2:	brk	#0x5512
	.size traps_of_clang, . - traps_of_clang

	// Something reads what the check leaves: the value of the slot, or the flags.
	.macro protected_and_read name, compare, after
	function \name
	sub	sp, sp, #48
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	str	x8, [sp, #24]
	mov	x19, x0
	add	x0, sp, #8
	bl	fill
	mrs	x8, SP_EL0
	ldr	x8, [x8, #1504]
	ldr	x1, [sp, #24]
	cmp	x8, x1
	\compare
	b.ne	1f
	\after
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
1:	bl	__stack_chk_fail
	.size \name, . - \name
	.endm

	protected_and_read reads_slot_after, "", "str x1, [x19]"
	protected_and_read reads_flags_after, "cset w0, eq", ""

	// One way out jumps to a function that returns a value, and the other has x0 from the check.
	function hands_on
	sub	sp, sp, #48
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	adrp	x8, table
	ldr	x8, [x8, :lo12:table]
	ldr	x9, [x8]
	str	x9, [sp, #24]
	mov	x19, x0
	add	x0, sp, #8
	bl	fill
	cbz	x19, 2f
	adrp	x0, table
	ldr	x0, [x0, :lo12:table]
	ldr	x2, [sp, #24]
	ldr	x1, [x0]
	subs	x2, x2, x1
	mov	x1, #0
	b.ne	1f
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
2:	mov	x0, x19
	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	b	compare_exchange
1:	bl	__stack_chk_fail
	.size hands_on, . - hands_on

	// The result of a hypercall is not what `x0` held before it, and nothing reads `x2`.
	function hypercall
	mov	w0, #27
	mov	x1, xzr
	hvc	#0
	cbnz	x0, 1f
	mov	x0, x1
	ret
1:	mov	x0, #-22
	ret
	.size hypercall, . - hypercall

	// `x4` only helps to compute `x1`, and `x5` holds something for later.
	function hypercall_after_scratch
	ldr	x4, [x0, #8]
	mov	w5, #99
	add	x1, x4, #16
	mov	w0, #27
	hvc	#0
	str	w5, [x4]
	ret
	.size hypercall_after_scratch, . - hypercall_after_scratch

	// The hypervisor writes its answer to a buffer.
	function hypercall_with_buffer
	sub	sp, sp, #16
	mov	w9, #5
	str	w9, [sp, #8]
	add	x1, sp, #8
	mov	w0, #27
	hvc	#0
	ldr	w0, [sp, #8]
	add	sp, sp, #16
	ret
	.size hypercall_with_buffer, . - hypercall_with_buffer

	// Like `queued_spin_lock` of a global.
	function lock_global
	adrp	x8, users
	add	x8, x8, :lo12:users
	mov	w10, wzr
	mov	w11, #1
	prfm	pstl1strm, [x8]
1:	ldaxr	w0, [x8]
	eor	w9, w0, w10
	cbnz	w9, 2f
	stxr	w9, w11, [x8]
	cbnz	w9, 1b
2:	cbnz	w0, 3f
	ret
3:	b	wait_for_lock
	.size lock_global, . - lock_global

	function wait_for_lock
	str	w0, [x1]
	ret
	.size wait_for_lock, . - wait_for_lock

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

	.globl users
	.type users, %object
users:
	.word 0
	.size users, 4
