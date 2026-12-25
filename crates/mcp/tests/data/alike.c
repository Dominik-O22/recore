// The source of alike.elf, alike-switched.elf and alike-moved.elf, which tests/session.rs reads:
// two parts, each with its own static `count`. `next` uses the one of the first part, and in
// alike-switched.elf the one of the second. In alike-moved.elf the second part comes first.
//   build() { gcc -O2 -fno-ipa-ra -static -nostdlib -no-pie -fno-pic -fno-stack-protector -fcf-protection=none -fno-asynchronous-unwind-tables -Wl,--build-id=none "$@"; }
//   build -c -DFIRST -DNEXT -o first.o alike.c && build -c -o second.o alike.c && build -o alike.elf first.o second.o && build -o alike-moved.elf second.o first.o
//   build -c -DFIRST -o first.o alike.c && build -c -DNEXT -o second.o alike.c && build -o alike-switched.elf first.o second.o
static int count;

#ifdef FIRST
__attribute__((noinline)) int first(int by) { return count += by * 3; }
#endif

#ifdef NEXT
__attribute__((noinline)) int next(int by) {
    if (by > 10) count = by;
    return count;
}
#endif

#ifndef FIRST
int first(int by), next(int by);
__attribute__((noinline)) int second(int by) { return count += by * 5; }
void _start(void) {
    *(volatile int *)0x500000 = first(1) + next(2) + second(3);
    for (;;) {}
}
#endif
