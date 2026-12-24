// The source of unnamed.elf, which tests/debug_types.rs and tests/session.rs of the server read: a
// struct with unnamed ones inside, and a table of functions that points to stubs before them, as
// the jump tables of Clang's CFI make a kernel's.
//   clang --target=aarch64-linux-gnu -g -O1 -ffile-compilation-dir=. -c -o unnamed.o unnamed.c && ld.lld -e start -o unnamed.elf unnamed.o
struct request {
    int id;
    struct {
        int pad;
        union {
            struct { int first, second; };
            long both;
        };
    };
    int (*done)(struct request *request, unsigned status);
};

__attribute__((noinline)) int sums(struct request *request) { return request->second + request->id; }
__attribute__((noinline)) int hands_on(void *at, int by) { return *(volatile int *)at + by; }
__attribute__((noinline)) int passes(struct request *request) { return hands_on(&request->first, request->id) + 1; }

int sums_stub(struct request *request);
int passes_stub(struct request *request);
__asm__(".globl sums_stub\nsums_stub: hint #34\n b sums\n.globl passes_stub\npasses_stub: hint #34\n b passes\n");

int (*const handlers[])(struct request *request) = { sums_stub, passes_stub, sums };

int start(struct request *request, unsigned which) { return handlers[which](request) + passes(request); }
