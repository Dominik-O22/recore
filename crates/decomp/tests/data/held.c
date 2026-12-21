// The source of held.o, which tests/debug_types.rs reads: a register that holds a pointer to a
// struct, the pointer to its first member it came from, and the parameter of a function inlined
// there, a pointer to another member that is in no register as itself, and a pointer to a struct
// that is a register less the offset of a member.
//   clang --target=aarch64-linux-gnu -O2 -g -ffile-compilation-dir=. -c -o held.o held.c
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

struct node { long key; entry link; long value; };

long around(entry *link) {
    struct node *node = (struct node *)((char *)link - 8);
    return node->key + node->value;
}
