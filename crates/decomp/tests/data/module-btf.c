// A kernel module with BTF split from its kernel's, as the kernel's build leaves it: without
// DWARF, and with none of the types and names its kernel has too. With KERNEL defined, that kernel.
//   F="--target=aarch64-linux-gnu -c -O2 -g -fno-pic -mgeneral-regs-only -fsanitize=kcfi -fno-asynchronous-unwind-tables"
//   clang $F -DKERNEL module-btf.c -o kernel.o && pahole --btf_encode_detached=kernel.btf kernel.o
//   clang $F module-btf.c -o module-btf.o && pahole -J --btf_base=kernel.btf module-btf.o
//   llvm-strip --strip-debug --keep-section=.BTF module-btf.o
//   llvm-objcopy --redefine-sym state_show_2=state_show module-btf.o
// The same for x86_64-linux-gnu, up to the renaming, makes module-btf-x86.o.
struct platform_device {
    const char *name;
    int id;
};
typedef unsigned int u32;
typedef unsigned long size_t;
// The module is of a kernel of another configuration, so it holds these of its own, whose
// names and first members the kernel has too.
struct device {
    void *parent;
#ifndef KERNEL
    u32 own_mode;
#endif
};
struct kobject;
struct kobj_attribute {
    int mode;
#ifndef KERNEL
    int own_order;
#endif
};
// So are these, of which one is a struct without a name of its own.
#ifdef KERNEL
typedef unsigned long fmode_t;
typedef struct { void *owner; } rwlock_t;
#else
typedef u32 fmode_t;
typedef struct { void *owner; u32 own_count; } rwlock_t;
#endif

#ifdef KERNEL
int platform_get_irq(struct platform_device *pdev, u32 index) { return pdev->id + index; }
int request(struct platform_device **pdevs, unsigned long flags) { return pdevs[flags]->id; }
void *parent(struct device *dev) { return dev->parent; }
int locked(rwlock_t *lock, fmode_t mode) { return lock->owner && mode; }
_Bool bytes(size_t length, unsigned char byte) { return length == byte; }
int half(unsigned short value, short bits, unsigned long long flags) { return value + bits + flags; }
struct kobject { const char *name; };
long shown(struct kobject *kobj, struct kobj_attribute *attr) { return attr->mode + *kobj->name; }
#else
static const char license[] __attribute__((section(".modinfo"), used)) = "license=GPL";

struct widget {
    struct platform_device *pdev;
    u32 brightness;
    u32 steps[];
};

extern struct widget *found(void);

// The kernel has `pdev`, and not the other two names.
__attribute__((noinline)) int widget_set(struct widget *widget, struct platform_device *pdev, u32 level) {
    widget->pdev = pdev;
    widget->brightness = level;
    return pdev->id;
}

// Its hash is in the decompiler's table of the kernel's function types, and says what the type
// is that `widget_set` takes second.
int widget_probe(struct platform_device *pdev) { return widget_set(found(), pdev, 3); }

int widget_mode(struct device *dev) { return dev->own_mode; }

// It leaves `x0` as it came. No hash in the table is of a function that takes a `widget`.
unsigned long widget_level(unsigned long level, struct widget *widget) { return level; }

int widget_locked(rwlock_t *lock) { return lock->own_count; }

// Two files of a driver can each have a `state_show`, and an older pahole lists one for both. Here
// the second gets the name once the BTF is made.
static long state_show(struct kobject *kobj, struct kobj_attribute *attr, char *text) { return attr->own_order; }
static long state_show_2(struct kobject *kobj, struct kobj_attribute *attr, char *text) { return attr->own_order + 1; }

enum widget_state { WIDGET_OFF, WIDGET_FIRST = WIDGET_OFF, WIDGET_ON };
void widget_switch(struct widget *widget, enum widget_state state, fmode_t mode) { widget->brightness = state == WIDGET_ON ? mode : 0; }

// It tests a bit of the size, and hands it on in the register it came in to a function of the
// kernel's that reads all of it.
extern void gen_pool_free_owner(void *pool, unsigned long addr, size_t size, void *owner);
void widget_free(struct widget *widget, unsigned long at, size_t bytes_held) {
    if (!(bytes_held & 1)) gen_pool_free_owner(widget, at, bytes_held, 0);
}

// Between `ready` and the next member is room for six bytes, which is all the module says of the
// size of a `bool`.
struct gauge {
    unsigned char low, high;
    _Bool ready;
    struct widget *widget;
    _Bool (*poll)(struct gauge *gauge);
};
_Bool gauge_ready(struct gauge *gauge) { return gauge->ready; }
int gauge_poll(struct gauge *gauge) { return gauge->poll(gauge) ? 3 : 4; }

// The module says no size of the last four types. The function reads a byte of the first, two of the
// next, a bit of the third, and two bytes of the last, of which `widget_free` hands on all eight.
void widget_request(struct widget *widget, char request, unsigned short value, short flags, unsigned long at) {
    widget->steps[0] = request;
    widget->steps[1] = value;
    if (flags & 8) widget->steps[2] = (unsigned short)at;
}

// One bit is all that is read of the flags, and the highest of a byte. x86-64 tests a byte's sign.
__attribute__((noinline)) void widget_flag(struct widget *widget, unsigned long long flags) {
    if (flags & 0x80) widget->brightness = 1;
}
void widget_flags(struct widget *widget) { widget_flag(widget, 0x12380); }

int (*const probes[])(struct platform_device *) __attribute__((used)) = {widget_probe};
int (*const modes[])(struct device *) __attribute__((used)) = {widget_mode};
int (*const locks[])(rwlock_t *) __attribute__((used)) = {widget_locked};
long (*const shows[])(struct kobject *, struct kobj_attribute *, char *) __attribute__((used)) = {state_show, state_show_2};
#endif
