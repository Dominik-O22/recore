# The source of regabi.elf, which tests/debug_types.rs reads: what a Go compiler makes of
#   func pick(xs []string, i int) (string, bool) { if uint(i) >= uint(len(xs)) { return "", false }; return xs[i], true }
#   func first(xs []string) string { s, ok := pick(xs, 0); if !ok { return "none" }; return s }
#   func apply(f func(int) int, x int) int { return f(x) + 1 }
#   func table(i int) [2]int { return [2]int{i, i} }
#   func keep(p **uint8, v *uint8) { *p = v }
#   func name(p *string) { *p = "some" }
#   func same(n int, a, b *uint8) bool { return memequal(a, b, n) }
# with the debug information it writes for them.
#   as -o regabi.o regabi.s && ld --build-id=none -e first -o regabi.elf regabi.o
    .intel_syntax noprefix
    .text
    .globl first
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
    lea rax, none[rip]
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
    lea rcx, some[rip]
    mov [rax], rcx
    ret
name_end:
    .file 1 "asm_amd64.s"
wrote:
    .loc 1 1
    lea r11, buffer[rip]
    ret
wrote_end:
equal:
    cmp rax, rbx
    sete al
    ret
equal_end:
    .bss
    .balign 8
barrier: .zero 8
buffer: .zero 16
    .section .rodata
none:
    .ascii "none"
some:
    .ascii "some of the strings that follow"
    .balign 8
    .quad apply, table, keep, same, name
    .section .gopclntab, "a"
    .quad 0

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
    assembly "runtime.gcWriteBarrier2", wrote
    assembly "runtime.memequal", equal
    .byte 0
info_end:
