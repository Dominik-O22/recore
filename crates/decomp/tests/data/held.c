// The source of held.o, which tests/debug_types.rs reads: a register that holds a pointer to a
// struct, the pointer to its first member it came from, and the parameter of a function inlined
// there, and a pointer to another member that is in no register as itself.
//   clang --target=aarch64-linux-gnu -O2 -g -c -o held.o held.c
typedef struct { long next, prev; } entry;
struct owner { entry list; long count, total; };
extern void use(long value);

static inline long take(const struct owner *from) {
    use(from->count);
    return from->total;
}

long walk(entry *at) {
    struct owner *owner = (struct owner *)at;
    long *count = &owner->count;
    long total = take(owner);
    use(*count);
    return total;
}
