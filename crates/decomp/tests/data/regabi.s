# The source of regabi.elf, which tests/debug_types.rs reads: what a Go compiler makes of
#   func pick(xs []string, i int) (string, bool) { if uint(i) >= uint(len(xs)) { return "", false }; return xs[i], true }
#   func first(xs []string) string { s, ok := pick(xs, 0); if !ok { return "none" }; return s }
#   func apply(f func(int) int, x int) int { return f(x) + 1 }
#   func table(i int) [2]int { last = i; return [2]int{i, i} }
#   func keep(p **uint8, v *uint8) { *p = v }
#   func name(p *string) { *p = "some" }
#   func same(n int, a, b *uint8) bool { return memequal(a, b, n) }
#   type tail struct { n int; b uint8 }
#   func pads(p *tail, v tail) { *p = v }
#   func calls(f func(tail) (int, bool), v tail) int { n, _ := f(v); return n }
#   func imaginary(c complex128) float64 { return imag(c) }
#   func packed(a, b, c, d, e, f, g, h, i int, x, y uint8) uint8 { return x + y }
#   func boxes(p *any) { *p = "none" }
#   func clear(p *string) { log(nil, 0); *p = "" }
#   func reads(r interface{ read(int) (int, *uint8) }, n int) int { m, bad := r.read(n); if bad != nil { return 0 }; return m }
#   func boxed() any { return struct{ s string; p *uint64; n int }{"some", &number, 3} }
#   func both[T any](x T) (T, int) { return x, 1 }
#   func wrapped(n int) int { return n }
# called with its argument on the stack, and `reports`, of C, which calls
#   func log(b *_Ctype_char, n int) {}
# with the debug information it writes for them.
#   as -o regabi.o regabi.s && ld --build-id=none -e first -o regabi.elf regabi.o
    .intel_syntax noprefix
    .text
    .globl first
    .type main.wrapped.abi0, @function
    .type reports, @function
    .type runtime.vgetrandom1, @function
    .type runtime.rodata, @object
    .type runtime.erodata, @object
pick:
    cmp rbx, rdi
    jbe 1f
    shl rdi, 4
    mov rbx, [rax + rdi + 8]
    mov rax, [rax + rdi]
    mov ecx, 1
    ret
1:  xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    ret
pick_end:
first:
    push rbp
    mov rbp, rsp
    xor edi, edi
    call pick
    test cl, cl
    jne 1f
    lea rax, .Lnone[rip]
    mov ebx, 4
    pop rbp
    ret
1:  pop rbp
    ret
first_end:
apply:
    push rbp
    mov rbp, rsp
    mov rcx, [rax]
    mov rdx, rax
    mov rax, rbx
    call rcx
    inc rax
    pop rbp
    ret
apply_end:
table:
    mov last[rip], rax
    mov [rsp + 8], rax
    mov [rsp + 16], rax
    ret
table_end:
keep:
    cmp dword ptr barrier[rip], 0
    je 1f
    call wrote
    mov [r11], rbx
    mov rcx, [rax]
    mov [r11 + 8], rcx
1:  mov [rax], rbx
    ret
keep_end:
same:
    push rbp
    mov rbp, rsp
    mov rdx, rax
    mov rax, rbx
    mov rbx, rcx
    mov rcx, rdx
    call equal
    pop rbp
    ret
same_end:
name:
    mov qword ptr [rax + 8], 4
    lea rcx, .Lsome[rip]
    mov [rax], rcx
    ret
name_end:
pads:
    mov [rax], rbx
    mov [rax + 8], cl
    ret
pads_end:
calls:
    push rbp
    mov rbp, rsp
    mov rdx, rax
    mov rsi, [rax]
    mov rax, rbx
    mov ebx, ecx
    call rsi
    pop rbp
    ret
calls_end:
imaginary:
    movaps xmm0, xmm1
    ret
imaginary_end:
packed:
    movzx eax, byte ptr [rsp + 8]
    add al, [rsp + 9]
    ret
packed_end:
boxes:
    lea rcx, word_type[rip]
    mov [rax], rcx
    lea rcx, header[rip]
    mov [rax + 8], rcx
    ret
boxes_end:
boxed:
    sub rsp, 8
    call allocated
    mov qword ptr [rax + 8], 4
    lea rcx, .Lsome[rip]
    mov [rax], rcx
    lea rcx, number[rip]
    mov [rax + 16], rcx
    mov qword ptr [rax + 24], 3
    mov rbx, rax
    lea rax, word_type[rip]
    add rsp, 8
    ret
boxed_end:
clear:
    sub rsp, 8
    mov [rsp + 16], rax
    xor eax, eax
    xor ebx, ebx
    call log
    mov rax, [rsp + 16]
    movups [rax], xmm15
    add rsp, 8
    ret
clear_end:
reads:
    sub rsp, 8
    mov rdx, [rax + 24]
    mov rax, rbx
    mov rbx, rcx
    call rdx
    test rbx, rbx
    je 1f
    xor eax, eax
1:  add rsp, 8
    ret
reads_end:
both_int:
    mov ebx, 1
    ret
both_int_end:
both_string:
    mov ecx, 1
    ret
both_string_end:
main.wrapped.abi0:
wrapped:
    mov rax, [rsp + 8]
    mov [rsp + 16], rax
    ret
wrapped_end:
log:
    ret
log_end:
reports:
    sub rsp, 8
    lea rax, full[rip]
    mov ebx, 3
    call log
    add rsp, 8
    ret
    .file 1 "asm_amd64.s"
wrote:
    .loc 1 1
    lea r11, buffer[rip]
    ret
wrote_end:
runtime.vgetrandom1:
random:
    sub rsp, 8
    mov rdi, rbx
    mov rsi, rax
    mov rdx, rcx
    call qword ptr buffer[rip]
    add rsp, 8
    ret
random_end:
allocated:
    lea rax, buffer[rip]
    ret
allocated_end:
equal:
    cmp rax, rbx
    sete al
    ret
equal_end:
    .bss
    .balign 8
barrier: .zero 8
buffer: .zero 16
last: .zero 8
    .section .rodata
runtime.rodata:
word_type:
    .quad 0
header:
    .quad .Lnone, 4
    # The address of `none` is `A!@` and zeros.
    .org 0x141
"go:string.*":
.Lnone:
    .ascii "none"
.Lsome:
    .ascii "some of the strings that follow"
"runtime.gcbits.*":
number:
    .ascii "XWVUTSRQ"
    .balign 8
    .quad apply, table, keep, same, name, pads, calls, imaginary, packed, boxes, boxed, clear, reads, both_int, both_string, wrapped, reports
runtime.erodata:
full:
    .asciz "the disk is nearly full"
    .section .go.buildinfo, "aw"
    .balign 16
    .ascii "\377 Go buildinf:\010\002"

    .section .debug_abbrev, "", @progbits
    .macro abbrev code, tag, children, rest:vararg
    .uleb128 \code, \tag
    .byte \children
    .uleb128 \rest, 0, 0
    .endm
    # name 3, byte_size 0xb, stmt_list 0x10, inline 0x20, abstract_origin 0x31, decl_file 0x3a, low_pc 0x11, high_pc 0x12, language 0x13, producer 0x25, count 0x37,
    # data_member_location 0x38, encoding 0x3e, type 0x49, variable_parameter 0x4b
    abbrev 1, 0x11, 1, 0x25, 8, 0x13, 11, 0x10, 0x17
    abbrev 2, 0x24, 0, 3, 8, 0xb, 11, 0x3e, 11
    abbrev 3, 0x0f, 0, 3, 8, 0x49, 0x13
    abbrev 4, 0x13, 1, 3, 8, 0xb, 11
    abbrev 5, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 11
    abbrev 6, 0x15, 1, 3, 8, 0xb, 11
    abbrev 7, 0x05, 0, 3, 8, 0x4b, 12, 0x49, 0x13
    abbrev 8, 0x2e, 1, 3, 8, 0x11, 1, 0x12, 7
    abbrev 9, 1, 1, 3, 8, 0xb, 11, 0x49, 0x13
    abbrev 10, 0x21, 0, 0x37, 11
    abbrev 11, 0x2e, 1, 3, 8, 0x20, 11
    abbrev 12, 0x2e, 1, 0x31, 0x13, 0x11, 1, 0x12, 7
    abbrev 13, 0x05, 0, 0x31, 0x13
    abbrev 14, 0x2e, 0, 3, 8, 0x11, 1, 0x12, 7, 0x3a, 11
    abbrev 15, 0x0f, 0, 3, 8
    abbrev 16, 0x16, 0, 3, 8, 0x49, 0x13
    .byte 0

    .section .debug_line, "", @progbits
lines:

    .section .debug_info, "", @progbits
    .macro named code, name
    .uleb128 \code
    .asciz "\name"
    .endm
    .macro function name, start
    named 8, "\name"
    .quad \start, \start\()_end - \start
    .endm
    .macro assembly name, start
    named 14, "\name"
    .quad \start, \start\()_end - \start
    .byte 1
    .endm
    .macro parameter name, result, type
    named 7, "\name"
    .byte \result
    .4byte \type - info
    .endm
    .macro member name, type, offset
    named 5, "\name"
    .4byte \type - info
    .byte \offset
    .endm
info:
    .4byte info_end - 1f
1:  .2byte 4
    .4byte 0
    .byte 8
    named 1, "Go cmd/compile go1.27.4; regabi"
    .byte 0x16
    .4byte lines
int:
    named 2, "int"
    .byte 8, 5
bool:
    named 2, "bool"
    .byte 1, 2
uint8:
    named 2, "uint8"
    .byte 1, 7
bytes:
    named 3, "*uint8"
    .4byte uint8 - info
pointers:
    named 3, "**uint8"
    .4byte bytes - info
string:
    named 4, "string"
    .byte 16
    member "str", bytes, 0
    member "len", int, 8
    .byte 0
strings:
    named 3, "*string"
    .4byte string - info
slice:
    named 4, "[]string"
    .byte 24
    member "array", strings, 0
    member "len", int, 8
    member "cap", int, 16
    .byte 0
callback:
    named 6, "func(int) int"
    .byte 8
    parameter "", 0, int
    parameter "", 1, int
    .byte 0
pair:
    named 9, "[2]int"
    .byte 16
    .4byte int - info
    .uleb128 10
    .byte 2
    .byte 0
tail:
    named 4, "main.tail"
    .byte 16
    member "n", int, 0
    member "b", uint8, 8
    .byte 0
tails:
    named 3, "*main.tail"
    .4byte tail - info
splitter:
    named 6, "func(main.tail) (int, bool)"
    .byte 8
    parameter "", 0, tail
    parameter "", 1, int
    parameter "", 1, bool
    .byte 0
float64:
    named 2, "float64"
    .byte 8, 4
complex128:
    named 2, "complex128"
    .byte 16, 3
char:
    named 2, "_Ctype_char"
    .byte 1, 6
chars:
    named 3, "*_Ctype_char"
    .4byte char - info
pointer:
    named 15, "unsafe.Pointer"
any:
    named 4, "interface {}"
    .byte 16
    member "_type", bytes, 0
    member "data", pointer, 8
    .byte 0
anys:
    named 3, "*interface {}"
    .4byte any - info
    function "main.pick", pick
    parameter "xs", 0, slice
    parameter "i", 0, int
    parameter "~r0", 1, string
    parameter "~r1", 1, bool
    .byte 0
first_inlined:
    named 11, "main.first"
    .byte 1
first_xs:
    parameter "xs", 0, slice
    .byte 0
    .uleb128 12
    .4byte first_inlined - info
    .quad first, first_end - first
    .uleb128 13
    .4byte first_xs - info
    parameter "~r0", 1, string
    .byte 0
    function "main.apply", apply
    parameter "f", 0, callback
    parameter "x", 0, int
    parameter "~r0", 1, int
    .byte 0
    function "main.table", table
    parameter "i", 0, int
    parameter "~r0", 1, pair
    .byte 0
    function "main.keep", keep
    parameter "p", 0, pointers
    parameter "v", 0, bytes
    .byte 0
    function "main.same", same
    parameter "n", 0, int
    parameter "a", 0, bytes
    parameter "b", 0, bytes
    parameter "~r0", 1, bool
    .byte 0
    function "main.name", name
    parameter "p", 0, strings
    .byte 0
    function "main.pads", pads
    parameter "p", 0, tails
    parameter "v", 0, tail
    .byte 0
    function "main.calls", calls
    parameter "f", 0, splitter
    parameter "v", 0, tail
    parameter "~r0", 1, int
    .byte 0
    function "main.imaginary", imaginary
    parameter "c", 0, complex128
    parameter "~r0", 1, float64
    .byte 0
    function "main.packed", packed
    .irp name, a, b, c, d, e, f, g, h, i
    parameter "\name", 0, int
    .endr
    parameter "x", 0, uint8
    parameter "y", 0, uint8
    parameter "~r0", 1, uint8
    .byte 0
    function "main.boxes", boxes
    parameter "p", 0, anys
    .byte 0
    function "main.boxed", boxed
    parameter "~r0", 1, any
    .byte 0
    function "main.clear", clear
    parameter "p", 0, strings
    .byte 0
    function "main.reads", reads
    parameter "r", 0, any
    parameter "n", 0, int
    parameter "~r0", 1, int
    .byte 0
    .macro both type, start
    function "main.both[\type]", \start
1:  named 16, ".param0"
    .4byte \type - info
    parameter "x", 0, 1b
    parameter "~r0", 1, 1b
    parameter "~r1", 1, int
    .byte 0
    .endm
    both int, both_int
    both string, both_string
    function "main.wrapped", wrapped
    parameter "n", 0, int
    parameter "~r0", 1, int
    .byte 0
    function "main.log", log
    parameter "b", 0, chars
    parameter "n", 0, int
    .byte 0
    assembly "runtime.gcWriteBarrier2", wrote
    assembly "runtime.memequal", equal
    assembly "runtime.vgetrandom1", random
    assembly "runtime.newobject", allocated
    .byte 0
info_end:
