// The source of split.so, which tests/debug_types.rs reads: a function whose cold part the compiler
// moves away, so that DWARF gives its code as two ranges, and one in a single piece.
//   gcc -O2 -g -shared -fPIC -nostdlib -ffile-prefix-map=$PWD=. -Wl,--build-id=none -o split.so split.c
// split-cold-first.so is the same, but lists the cold part first, as clang can: its two entries after
// .LLRL0 in the output of `gcc -S` changed places.
extern __attribute__((cold, noreturn)) void fail(int code);

int whole(int a) { return a + 1; }

int split(int a, int b) {
    if (__builtin_expect(a > b, 0)) {
        volatile int code = a * b;
        fail(code + 1);
    }
    return a - b;
}
