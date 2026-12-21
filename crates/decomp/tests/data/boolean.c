// The source of boolean.elf, which tests/debug_types.rs reads: a parameter of a typedef that has
// the name of a type the engine has from the start.
//   gcc -std=c11 -g -O1 -nostdlib -static -fno-stack-protector -fno-asynchronous-unwind-tables -ffile-prefix-map=$PWD=. -Wl,--build-id=none -Wl,-e,start -o boolean.elf boolean.c
typedef _Bool bool;

__attribute__((noinline)) long pick(bool second, const long *pair) {
    return pair[second];
}

void start(void) {
    long pair[2] = {1, 2};
    pick(1, pair);
    for (;;) {}
}
