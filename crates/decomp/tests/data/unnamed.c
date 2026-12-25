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

struct flags {
    int id;
    struct {
        int pad;
        struct { unsigned kind : 3, state : 5; };
    };
};
struct packet {
    int id;
    union {
        struct { int length; unsigned type : 3, sent : 1; };
        struct { int length; unsigned bits; } headers;
    };
};
struct user_or_kernel {
    union { int *kernel; long user; };
    int is_kernel;
};

__attribute__((noinline)) int sets(struct flags *flags) { flags->state = 9; return flags->kind; }
__attribute__((noinline)) int reads(struct user_or_kernel from) { return from.is_kernel ? *from.kernel : (int)from.user; }
__attribute__((noinline)) int marks(struct packet *packet) { packet->sent = 1; return packet->type; }

int start(struct request *request, unsigned which) { return handlers[which](request) + passes(request) + sets((struct flags *)request) + reads((struct user_or_kernel){ { &request->id }, which }) + marks((struct packet *)request); }
