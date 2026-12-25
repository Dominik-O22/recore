// The source of shadow_stack.elf, which tests/isolate.rs reads: arm64 code as a kernel is built, with
// the shadow call stack in x18 and without vector registers.
//   clang --target=aarch64-linux-gnu -O2 -mgeneral-regs-only -ffixed-x18 -fsanitize=shadow-call-stack
//     -fno-stack-protector -fno-asynchronous-unwind-tables -c shadow_stack.c
//   ld.lld -static -s -e forwards shadow_stack.o -o shadow_stack.elf
#include <stdarg.h>

#define FUNCTION __attribute__((noinline)) int

volatile int cell;

FUNCTION step(int value) {
    cell += value;
    return cell;
}

FUNCTION first_of(const int *pair) {
    return step(pair[0]) + 1;
}

int forwards(const int *pair) {
    return first_of(pair) + 2;
}

FUNCTION format(char *buffer, long size, const char *text, va_list arguments) {
    long at = 0;
    for (; text[at] && at < size; at++) buffer[at] = text[at] == '%' ? va_arg(arguments, int) : text[at];
    return step(at);
}

FUNCTION print(char *buffer, long size, const char *text, ...) {
    va_list arguments;
    va_start(arguments, text);
    int written = format(buffer, size, text, arguments);
    va_end(arguments);
    return written;
}

int shows(const int *pair, char *buffer) {
    return print(buffer, 4096, "value", pair[1]) + 3;
}
