// The source of ops.o, which tests/session.rs reads: a kernel module, by its `.modinfo`, with a
// table of functions that leaves most slots empty and takes some from the kernel, one of which
// the module also calls, and right behind it a table only `other` refers to.
//   clang --target=x86_64-linux-gnu -O2 -c -fno-asynchronous-unwind-tables -o ops.o ops.c && llvm-strip --strip-unneeded ops.o
typedef int call(int);
struct ops {
    void *owner;
    call *open, *read, *write, *slots[8], *notify;
    long flags;
    void *reserved[33];
};
static const char modinfo[] __attribute__((section(".modinfo"), used)) = "license=GPL";
extern call seq_read, seq_release;
extern void add(const struct ops *);
extern int owner;

static int first(int value) { return value + 1; }
static int last(int value) { return seq_release(value) * 3; }

static const struct ops table = { .owner = &owner, .open = first, .read = seq_read, .write = seq_release, .notify = last, .flags = 6 };
static const struct ops second = { .open = last };

// Reads a field of the table it registers, which does not end the table there.
int init_module(void) {
    add(&table);
    return *(volatile const long *)&table.flags;
}
void other(void) { add(&second); }
