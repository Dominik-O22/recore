@ The source of pool-arm.so, which tests/session.rs of the server reads: position-independent
@ code, whose literal pool holds the offset of `text` from the PC, and a number that four
@ instructions load.
@   clang --target=armv7-linux-gnueabihf -c pool-arm.s && ld.lld -shared -s -o pool-arm.so pool-arm.o
    .syntax unified
    .arm
    .text
    .globl greet
    .type greet, %function
greet:
    ldr r0, .Loffset
.Lpc:
    add r0, pc, r0
    ldr r1, .Lnumber
    ldr r2, .Lnumber
    ldr r3, .Lnumber
    ldr ip, .Lnumber
    add r1, r1, r2
    add r1, r1, r3
    add r1, r1, ip
    str r1, [r0]
    bx lr
.Loffset:
    .word text - (.Lpc + 8)
.Lnumber:
    .word 0x12345
    .size greet, .-greet

    .data
text:
    .asciz "Host"
    .balign 4
slot:
    .word text
